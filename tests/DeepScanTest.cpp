#include "TestSupport.hpp"

#include "core/DeepScanSupport.hpp"
#include "core/Report.hpp"
#include "core/SafetyGuard.hpp"
#include "modules/HomeDeepScanModule.hpp"
#include "modules/SystemDeepScanModule.hpp"

#include <algorithm>
#include <array>
#include <mutex>
#include <vector>

using namespace syssweeper;
namespace fs = std::filesystem;
using testing::MiB;

namespace {
const ScanItem* find(const ScanResult& result, const fs::path& path) {
	for (const auto& item : result) {
		if (item.path == path) return &item;
	}
	return nullptr;
}
std::size_t count(const ScanResult& result, const fs::path& path) {
	return static_cast<std::size_t>(std::ranges::count(result, path, &ScanItem::path));
}
bool mentions(const ScanItem* item, const char* text) {
	return item != nullptr && item->description.find(text) != std::string::npos;
}
} // namespace

int main() {
	const auto root = testing::makeRoot("deep");
	const auto home = root / "home";
	::unsetenv("XDG_DATA_HOME");
	::unsetenv("XDG_CACHE_HOME");
	::setenv("HOME", home.c_str(), 1);

	// caches: only the cache parts of ~/.cargo, never the whole folder (it holds cargo itself)
	testing::writeText(home / ".cargo/bin/cargo", "#!/bin/sh\n");
	CHECK(testing::writeFile(home / ".cargo/registry/cache/archive.bin", 3 * MiB));
	CHECK(testing::writeFile(home / ".cache/appcache/blob.bin", 12 * MiB));
	CHECK(testing::writeFile(home / ".cache/pip/wheel.bin", 2 * MiB));
	// 200 tiny documents nobody touched for 100 days: age alone must not make them findings
	for (int index = 0; index < 200; ++index) {
		const auto file = home / "Documents" / ("doc" + std::to_string(index) + ".txt");
		testing::writeText(file, "tiny " + std::to_string(index));
		testing::setAge(file, std::chrono::hours(24 * 100));
	}
	CHECK(testing::writeFile(home / "Documents/video.mkv", 2 * MiB));
	CHECK(testing::writeFile(home / "Downloads/old.iso", 2 * MiB));
	CHECK(testing::writeFile(home / "Downloads/fresh.iso", 2 * MiB));
	CHECK(testing::writeFile(home / "Downloads/notes.log", 64 * 1024));
	CHECK(testing::writeFile(home / "Downloads/backup.zip", MiB + MiB / 2));
	for (const auto* name : {"Documents/video.mkv", "Downloads/old.iso", "Downloads/backup.zip"})
		testing::setAge(home / name, std::chrono::hours(24 * 100));
	testing::setAge(home / "Downloads/notes.log", std::chrono::hours(24 * 200));
	// project folders are one unit, their files are not listed one by one
	CHECK(testing::writeFile(home / "project/node_modules/pkg/large.js", 2 * MiB));
	for (int index = 0; index < 50; ++index)
		testing::writeText(home / "project/node_modules/pkg" / ("f" + std::to_string(index) + ".js"), "module");
	testing::writeText(home / "project/Cargo.toml", "[package]\n");
	CHECK(testing::writeFile(home / "project/target/debug/big.bin", 2 * MiB));
	testing::writeText(home / "project/.venv/pyvenv.cfg", "home = /usr/bin\n");
	CHECK(testing::writeFile(home / "project/.venv/lib/lib.bin", 2 * MiB));
	// credentials are never offered, even when large
	testing::writeText(home / ".ssh/id_ed25519", "private key");
	CHECK(testing::writeFile(home / ".ssh/huge_old_key_backup", 2 * MiB));
	testing::setAge(home / ".ssh/huge_old_key_backup", std::chrono::hours(24 * 300));
	// broken link and a Trash with a file and a folder
	fs::create_directories(home / ".local");
	CHECK(::symlink((home / ".local/missing").c_str(), (home / ".local/broken").c_str()) == 0);
	const auto trash = home / ".local/share/Trash";
	CHECK(testing::writeFile(trash / "files/old.cache", MiB));
	CHECK(testing::writeFile(trash / "files/dir/nested.bin", MiB));
	testing::writeText(trash / "info/old.cache.trashinfo", "[Trash Info]\nPath=/tmp/old.cache\n");
	testing::writeText(trash / "info/dir.trashinfo", "[Trash Info]\nPath=/tmp/dir\n");
	// leftovers of an app that is not installed (the folder itself looks untouched for 90 days)
	CHECK(testing::writeFile(home / ".config/zz-removed-app-9876/data.bin", 2 * MiB));
	testing::setAge(home / ".config/zz-removed-app-9876", std::chrono::hours(24 * 90));

	HomeDeepScanModule module;
	std::mutex logMutex;
	std::vector<std::string> logLines;
	ScanOptions options;
	options.deep = true;
	options.minSizeBytes = MiB;
	options.moduleName = module.name();
	options.stats = std::make_shared<ScanStats>();
	options.log = [&](LogLevel, const std::string&, const std::string& message) {
		const std::scoped_lock lock(logMutex);
		logLines.push_back(message);
	};
	const auto scanned = module.scan(options);
	CHECK(scanned.has_value());
	if (!scanned) return testing::finish("deep-scan");
	const auto& found = *scanned;

	// ~/.cargo is not offered as a whole; its cache parts are
	CHECK(find(found, home / ".cargo") == nullptr || !find(found, home / ".cargo")->selectable); // at most a size row
	CHECK(find(found, home / ".cargo/bin/cargo") == nullptr);
	const auto* registry = find(found, home / ".cargo/registry");
	CHECK(registry != nullptr && registry->risk == RiskLevel::Safe && registry->selectable && !registry->checkedByDefault);
	const auto* archive = find(found, home / ".cargo/registry/cache/archive.bin");
	CHECK(archive != nullptr && archive->risk == RiskLevel::Safe && archive->checkedByDefault);
	const auto* appCache = find(found, home / ".cache/appcache");
	CHECK(appCache != nullptr && appCache->risk == RiskLevel::Safe && appCache->selectable);
	CHECK(count(found, home / ".cache/pip") == 1); // covered by the developer caches, not listed twice

	// age alone is not a reason to list a file
	CHECK(std::ranges::none_of(found, [&](const ScanItem& item) {
		return item.path.parent_path() == home / "Documents" && item.bytes < MiB;
	}));
	CHECK(find(found, home / "Downloads/notes.log") == nullptr);
	const auto* oldIso = find(found, home / "Downloads/old.iso");
	CHECK(oldIso != nullptr && oldIso->risk == RiskLevel::Caution && oldIso->selectable && !oldIso->checkedByDefault);
	CHECK(mentions(oldIso, "not opened"));
	CHECK(find(found, home / "Documents/video.mkv") != nullptr);
	CHECK(mentions(find(found, home / "Downloads/fresh.iso"), "review"));

	// credentials are neither offered nor cleanable
	CHECK(find(found, home / ".ssh/id_ed25519") == nullptr);
	CHECK(find(found, home / ".ssh/huge_old_key_backup") == nullptr);
	CHECK(!module.clean(std::array{home / ".ssh/id_ed25519"}, true).has_value());

	// project folders are listed as a unit
	CHECK(find(found, home / "project/node_modules") != nullptr);
	CHECK(find(found, home / "project/node_modules/pkg/large.js") == nullptr);
	CHECK(find(found, home / "project/target") != nullptr);
	CHECK(find(found, home / "project/.venv") != nullptr);
	CHECK(find(found, home / "project/.venv/lib/lib.bin") == nullptr);
	CHECK(find(found, home / ".local/broken") != nullptr);

	// the Trash lists what a file manager shows: its top-level items, once each
	const auto* trashHeader = find(found, trash / "files");
	CHECK(trashHeader != nullptr && !trashHeader->selectable);
	const auto* trashedFile = find(found, trash / "files/old.cache");
	const auto* trashedDir = find(found, trash / "files/dir");
	CHECK(trashedFile != nullptr && trashedFile->selectable && trashedFile->permanent && !trashedFile->checkedByDefault);
	CHECK(trashedDir != nullptr && trashedDir->selectable && trashedDir->permanent);
	CHECK(find(found, trash / "files/dir/nested.bin") == nullptr);

	// leftovers of uninstalled apps (only when the installed apps could be listed)
	const bool appsListed = std::ranges::none_of(logLines, [](const std::string& line) {
		return line.find("Could not read the list of installed apps") != std::string::npos;
	});
	if (appsListed) CHECK(find(found, home / ".config/zz-removed-app-9876") != nullptr);

	// informational rows are never selectable, and nothing is listed twice
	const auto* overview = find(found, home);
	CHECK(overview != nullptr && !overview->selectable);
	for (const auto& item : found) CHECK(count(found, item.path) == 1);

	// live progress: log lines and counters were produced while scanning
	CHECK(!logLines.empty());
	CHECK(std::ranges::any_of(logLines, [](const std::string& line) { return line.find("Walking") != std::string::npos; }));
	CHECK(options.stats->entries.load() > 250);
	CHECK(options.stats->bytes.load() >= 20 * MiB);

	// cleaning: Trash items are deleted for good together with their record, the Trash itself is refused
	std::vector<CleanEvent> events;
	CleanOptions cleanOptions;
	cleanOptions.dryRun = false;
	cleanOptions.onResult = [&](const CleanEvent& event) { events.push_back(event); };
	const std::array trashRequest{trash / "files/old.cache", trash / "files/dir", trash / "files", home / "Downloads/old.iso",
		fs::path("/etc/hostname")};
	const auto outcome = module.clean(trashRequest, cleanOptions);
	CHECK(!outcome.has_value());                       // some requests were refused ...
	CHECK(events.size() == trashRequest.size());       // ... but every path was answered
	const auto accepted = [&](const fs::path& path) {
		for (const auto& event : events) if (event.path == path) return event.ok;
		return false;
	};
	CHECK(accepted(trash / "files/old.cache") && !fs::exists(trash / "files/old.cache") && !fs::exists(trash / "info/old.cache.trashinfo"));
	CHECK(accepted(trash / "files/dir") && !fs::exists(trash / "files/dir") && !fs::exists(trash / "info/dir.trashinfo"));
	CHECK(!accepted(trash / "files") && fs::exists(trash / "files"));
	CHECK(accepted(home / "Downloads/old.iso") && !fs::exists(home / "Downloads/old.iso"));   // moved to the Trash
	CHECK(!accepted("/etc/hostname"));

	// a bigger scan size reports more: with a tight limit the scan says it is incomplete
	{
		HomeDeepScanModule limitedModule;
		std::vector<std::string> limitedLog;
		ScanOptions limited = options;
		limited.limits.maxEntries = 40;
		limited.stats = std::make_shared<ScanStats>();
		limited.log = [&](LogLevel, const std::string&, const std::string& message) { limitedLog.push_back(message); };
		const auto limitedScan = limitedModule.scan(limited);
		CHECK(limitedScan.has_value());
		CHECK(std::ranges::any_of(limitedLog, [](const std::string& line) { return line.find("scan size limit") != std::string::npos; }));
	}

	// archives are reported when they are old, even below the large-file size
	{
		HomeDeepScanModule archiveModule;
		ScanOptions archiveOptions = options;
		archiveOptions.minSizeBytes = 4 * MiB;
		archiveOptions.log = {};
		const auto archiveScan = archiveModule.scan(archiveOptions);
		CHECK(archiveScan.has_value());
		if (archiveScan) {
			CHECK(mentions(find(*archiveScan, home / "Downloads/backup.zip"), "archive"));
			CHECK(find(*archiveScan, home / "Downloads/fresh.iso") == nullptr);   // new, so not "old"
			CHECK(find(*archiveScan, home / "Documents/video.mkv") == nullptr);   // not an archive type
		}
	}

	// walker: entry limit, depth limit, stop request, size tally
	{
		const auto tree = root / "walk";
		for (int dir = 0; dir < 3; ++dir)
			for (int file = 0; file < 100; ++file)
				testing::writeText(tree / ("d" + std::to_string(dir)) / ("f" + std::to_string(file)), "x");
		testing::writeText(tree / "d0/deep/deeper/file", "x");
		ScanOptions walkOptions;
		std::size_t seen = 0;
		auto result = deep_scan::walk(tree, walkOptions, [&](const deep_scan::Entry&) { ++seen; return false; });
		CHECK(!result.truncated && seen > 300);
		walkOptions.limits.maxEntries = 100;
		seen = 0;
		result = deep_scan::walk(tree, walkOptions, [&](const deep_scan::Entry&) { ++seen; return false; });
		CHECK(result.truncated && seen == 100);
		walkOptions.limits = ScanLimits::forScale(ScanScale::Exhaustive);
		seen = 0;
		result = deep_scan::walk(tree, walkOptions, [&](const deep_scan::Entry&) { ++seen; return false; });
		CHECK(!result.truncated && seen > 300);
		walkOptions.limits.maxDepth = 1;
		bool sawDeepFile = false;
		result = deep_scan::walk(tree, walkOptions, [&](const deep_scan::Entry& entry) {
			sawDeepFile = sawDeepFile || entry.path.filename() == "deeper";
			return false;
		});
		CHECK(result.depthLimited && !sawDeepFile);
		std::stop_source stop;
		stop.request_stop();
		ScanOptions stopped;
		stopped.stopToken = stop.get_token();
		result = deep_scan::walk(tree, stopped, [](const deep_scan::Entry&) { return false; });
		CHECK(result.stopped && result.entries == 0);

		ScanOptions tallyOptions;
		deep_scan::TreeTally tally(tree, 2, 10);
		deep_scan::walk(tree, tallyOptions, [&](const deep_scan::Entry& entry) { tally.onEntry(entry); return false; });
		tally.finish();
		CHECK(tally.total() == deep_scan::treeSize(tree, tallyOptions).bytes);
		CHECK(!tally.largest().empty());
	}

	// system scan: never the folders themselves, never files in use by the desktop
	{
		SystemDeepScanModule systemModule;
		CleanEvent rejected;
		CleanOptions dryRun;
		dryRun.dryRun = true;
		dryRun.onResult = [&](const CleanEvent& event) { rejected = event; };
		const std::array systemRoot{fs::path("/tmp")};
		CHECK(!systemModule.clean(systemRoot, dryRun).has_value() && !rejected.ok);
		CHECK(!systemModule.clean(std::array{fs::path("/var/log")}, true).has_value());

		if (fs::temp_directory_path().string() == "/tmp") {
			const auto mine = fs::path("/tmp") / ("syssweeper-sys-" + std::to_string(::getpid()));
			const auto stale = mine / "stale.dat";
			const auto fresh = mine / "fresh.dat";
			const auto lock = mine / "app.lock";
			const auto xLock = fs::path("/tmp") / (".X99-lock");
			CHECK(testing::writeFile(stale, 4096));
			CHECK(testing::writeFile(fresh, 4096));
			CHECK(testing::writeFile(lock, 4096));
			testing::setAge(stale, std::chrono::hours(24 * 10));
			testing::setAge(lock, std::chrono::hours(24 * 10));
			const bool hadXLock = fs::exists(xLock);
			if (!hadXLock) {
				testing::writeText(xLock, "1234\n");
				testing::setAge(xLock, std::chrono::hours(24 * 10));
			}
			ScanOptions systemOptions;
			systemOptions.deep = true;
			const auto systemScan = systemModule.scan(systemOptions);
			CHECK(systemScan.has_value());
			if (systemScan) {
				CHECK(find(*systemScan, stale) != nullptr);
				CHECK(find(*systemScan, fresh) == nullptr);
				CHECK(find(*systemScan, lock) == nullptr);
				CHECK(find(*systemScan, xLock) == nullptr);
				CHECK(find(*systemScan, fs::path("/tmp")) != nullptr && !find(*systemScan, fs::path("/tmp"))->selectable);
				CHECK(!systemModule.clean(std::array{fresh}, true).has_value()); // does not match the rules
				CHECK(systemModule.clean(std::array{stale}, true).has_value());   // dry run of a real finding
			}
			if (!hadXLock) fs::remove(xLock);
			fs::remove_all(mine);
		}
	}

	fs::remove_all(root);
	return testing::finish("deep-scan");
}
