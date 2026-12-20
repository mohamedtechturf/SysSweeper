#include "TestSupport.hpp"

#include "core/DeepScanSupport.hpp"
#include "core/Engine.hpp"
#include "core/TrashManager.hpp"
#include "modules/BtrfsModule.hpp"
#include "modules/FlatpakModule.hpp"
#include "modules/JournalModule.hpp"
#include "modules/PacmanModule.hpp"
#include "modules/RulesModule.hpp"
#include "modules/SteamModule.hpp"

#include <algorithm>
#include <array>
#include <mutex>
#include <stdexcept>
#include <thread>

using namespace syssweeper;
namespace fs = std::filesystem;
using testing::MiB;

namespace {
class ThrowingModule final : public IModule {
public:
	using IModule::clean;
	using IModule::scan;
	std::string name() const override { return "throwing"; }
	bool isAvailable(const SystemCapabilities&) const override { return true; }
	bool requiresRoot() const override { return false; }
	std::expected<ScanResult, Error> scan(const ScanOptions&) const override { throw std::runtime_error("boom"); }
	std::expected<void, Error> clean(std::span<const fs::path>, const CleanOptions&) const override { return {}; }
};

class ChattyModule final : public IModule {
public:
	using IModule::clean;
	using IModule::scan;
	std::string name() const override { return "chatty"; }
	std::string title() const override { return "Chatty title"; }
	bool isAvailable(const SystemCapabilities&) const override { return true; }
	bool requiresRoot() const override { return false; }
	std::expected<ScanResult, Error> scan(const ScanOptions& options) const override {
		options.note(LogLevel::Info, "first message");
		deep_scan::countFile(options, 1234);
		for (int step = 0; step < 100 && !options.stopped(); ++step) std::this_thread::sleep_for(std::chrono::milliseconds(10));
		options.note(LogLevel::Info, "second message");
		return ScanResult{ScanItem("/tmp/chatty-item", 10, RiskLevel::Safe, "x")};
	}
	std::expected<void, Error> clean(std::span<const fs::path>, const CleanOptions&) const override { return {}; }
};

std::string slurp(const fs::path& path) {
	std::ifstream input(path);
	return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}
} // namespace

int main() {
	const auto root = testing::makeRoot("cleaning");
	const auto home = root / "home";
	fs::create_directories(home);
	::unsetenv("XDG_DATA_HOME");
	::setenv("HOME", home.c_str(), 1);

	// ---- rules: parsing, de-duplication, safe paths --------------------------------------------
	const auto rules = root / "rules";
	testing::writeText(rules / "test.json", R"({"rules":[
		{"name":"Test cache","path":"${HOME}/.cache/test-app","risk":"safe","description":"Test cache folder"},
		{"name":"Same again","path":"$HOME/.cache/test-app","risk":"safe"},
		{"name":"Cookies","path":"${HOME}/.config/test/Cookies","risk":"caution"},
		{"name":"Relative","path":"relative/dir"},
		{"name":"Whole home","path":"${HOME}"},
		{"name":"Malformed","path":123},
		{"name":"Missing","path":"${HOME}/.cache/not-there"}]})");
	testing::writeText(rules / "broken.json", "{ this is not json");
	for (int index = 0; index < 3; ++index)
		CHECK(testing::writeFile(home / ".cache/test-app" / ("blob" + std::to_string(index)), MiB));
	testing::writeText(home / ".config/test/Cookies", std::string(100, 'c'));

	RulesModule module({rules});
	ScanOptions options;
	options.stats = std::make_shared<ScanStats>();
	const auto scanned = module.scan(options);
	CHECK(scanned.has_value());
	if (!scanned) return testing::finish("cleaning");
	CHECK(scanned->size() == 2); // one malformed rule, relative path, HOME itself, duplicate and missing target are all skipped
	const ScanItem* cache = nullptr;
	const ScanItem* cookies = nullptr;
	for (const auto& item : *scanned) {
		if (item.path == home / ".cache/test-app") cache = &item;
		if (item.path == home / ".config/test/Cookies") cookies = &item;
	}
	CHECK(cache != nullptr && cookies != nullptr);
	if (cache == nullptr || cookies == nullptr) return testing::finish("cleaning");
	CHECK(cache->bytes == 3 * MiB);
	CHECK(cache->label == "Test cache" && cache->risk == RiskLevel::Safe && cache->checkedByDefault && !cache->permanent);
	CHECK(cookies->risk == RiskLevel::Caution);
	CHECK(options.stats->bytes.load() >= 3 * MiB);

	// without a home folder, rules that start from it are dropped instead of pointing at "/.cache/..."
	{
		const std::string savedHome = home.string();
		::unsetenv("HOME");
		RulesModule homeless({rules});
		const auto noHome = homeless.scan(options);
		CHECK(noHome.has_value() && noHome->empty());
		::setenv("HOME", savedHome.c_str(), 1);
	}

	// ---- cleaning continues after a refused path, and reports sizes ----------------------------
	const ScanItem bogus("/etc/hostname", 5, RiskLevel::Safe, "not a rule target");
	const std::vector<const ScanItem*> request{&bogus, cache};
	Engine engine;
	CleanOptions dry;
	dry.dryRun = true;
	auto preview = engine.clean(module, request, dry);
	CHECK(preview.items.size() == 2);
	CHECK(fs::exists(home / ".cache/test-app/blob0")); // a dry run changes nothing

	std::vector<CleanEvent> events;
	CleanOptions real;
	real.dryRun = false;
	real.onResult = [&](const CleanEvent& event) { events.push_back(event); };
	const auto report = engine.clean(module, request, real);
	CHECK(report.items.size() == 2 && events.size() == 2);
	CHECK(!report.error.empty());
	CHECK(!report.items[0].ok && report.items[0].path == "/etc/hostname");
	CHECK(report.items[1].ok && report.items[1].bytes == 3 * MiB && !report.items[1].permanent);
	CHECK(fs::exists("/etc/hostname"));
	CHECK(!fs::exists(home / ".cache/test-app"));

	const auto trashRoot = home / ".local/share/Trash";
	CHECK(TrashManager::homeTrashRoot() == trashRoot);
	std::size_t trashed = 0;
	for (const auto& entry : fs::directory_iterator(trashRoot / "files")) {
		++trashed;
		CHECK(entry.path().filename().string().starts_with("test-app.syssweeper-"));
		const auto info = slurp(trashRoot / "info" / (entry.path().filename().string() + ".trashinfo"));
		CHECK(info.starts_with("[Trash Info]\nPath="));
		CHECK(info.find("Path=" + (home / ".cache/test-app").string()) != std::string::npos);
		CHECK(info.find("\nDeletionDate=") != std::string::npos);
	}
	CHECK(trashed == 1);

	// ---- the Trash follows XDG_DATA_HOME, where file managers look for it ------------------------
	const auto dataHome = root / "xdg";
	::setenv("XDG_DATA_HOME", dataHome.c_str(), 1);
	testing::writeText(home / "moved.txt", "bye");
	CHECK(TrashManager::homeTrashRoot() == dataHome / "Trash");
	CHECK(TrashManager::moveToTrash(home / "moved.txt").has_value());
	CHECK(fs::exists(dataHome / "Trash/files") && !fs::exists(home / "moved.txt"));
	CHECK(!TrashManager::moveToTrash(home / "does-not-exist").has_value());
	::unsetenv("XDG_DATA_HOME");

	// ---- every module refuses paths outside its own territory, even in a dry run ------------------------
	const auto accepts = [](const IModule& source, const fs::path& path) {
		bool ok = false;
		CleanOptions preview;
		preview.dryRun = true;
		preview.onResult = [&](const CleanEvent& event) { ok = event.ok; };
		const std::array request{path};
		const auto outcome = source.clean(request, preview);
		return ok && outcome.has_value();
	};
	for (const char* stranger : {"/etc/passwd", "/usr/bin", "/home", "/"}) {
		CHECK(!accepts(PacmanModule{}, stranger));
		CHECK(!accepts(JournalModule{}, stranger));
		CHECK(!accepts(BtrfsModule{}, stranger));
		CHECK(!accepts(FlatpakModule{}, stranger));
		CHECK(!accepts(SteamModule{}, stranger));
		CHECK(!accepts(module, stranger));
	}
	CHECK(!accepts(JournalModule{}, "/var/log/journal/../../../etc")); // lexical tricks do not work either
	testing::writeText(home / ".var/app/com.example.App/cache/x", "cache");
	testing::writeText(home / ".var/app/com.example.App/data/save.dat", "precious");
	testing::writeText(home / ".local/share/Steam/steamapps/shadercache/1/x", "shader");
	testing::writeText(home / ".local/share/Steam/steamapps/common/Game/game.exe", "game");
	CHECK(accepts(FlatpakModule{}, home / ".var/app/com.example.App/cache"));
	CHECK(!accepts(FlatpakModule{}, home / ".var/app/com.example.App/data"));          // app data is never touched
	CHECK(!accepts(FlatpakModule{}, home / ".var/app/com.example.App"));
	CHECK(accepts(SteamModule{}, home / ".local/share/Steam/steamapps/shadercache"));
	CHECK(!accepts(SteamModule{}, home / ".local/share/Steam/steamapps/common"));       // installed games are never touched
	CHECK(!accepts(SteamModule{}, home / ".local/share/Steam"));

	// ---- the engine: live logging, counters, crashes and cancellation -----------------------------
	engine.addModule(std::make_unique<ThrowingModule>());
	engine.addModule(std::make_unique<ChattyModule>());
	const std::vector<std::string> names{"throwing", "chatty"};

	std::mutex logMutex;
	std::vector<std::pair<std::string, std::string>> lines;
	ScanOptions engineOptions;
	engineOptions.stats = std::make_shared<ScanStats>();
	engineOptions.log = [&](LogLevel, const std::string& module, const std::string& message) {
		const std::scoped_lock lock(logMutex);
		lines.emplace_back(module, message);
	};
	const auto reports = engine.scan(engineOptions, names);
	CHECK(reports.size() == 2);
	for (const auto& entry : reports) {
		if (entry.name == "throwing") {
			CHECK(!entry.result.has_value() && entry.result.error().message == "boom"); // a failing module does not take the app down
		} else {
			CHECK(entry.name == "chatty" && entry.result.has_value() && entry.result->size() == 1);
			CHECK(entry.title == "Chatty title");
			CHECK(!entry.cancelled);
		}
	}
	const auto sawLine = [&](const std::string& module, const std::string& text) {
		return std::ranges::any_of(lines, [&](const auto& line) { return line.first == module && line.second.find(text) != std::string::npos; });
	};
	CHECK(sawLine("chatty", "first message"));
	CHECK(sawLine("chatty", "second message"));
	CHECK(sawLine("chatty", "Scanning: Chatty title"));
	CHECK(sawLine("chatty", "Finished in"));
	CHECK(sawLine("throwing", "Failed after"));
	CHECK(engineOptions.stats->entries.load() == 1 && engineOptions.stats->bytes.load() == 1234);

	// stopping while a module works: it returns early and the report says so
	std::stop_source stop;
	ScanOptions stoppable;
	stoppable.stopToken = stop.get_token();
	std::vector<ModuleReport> stoppedReports;
	const auto begin = std::chrono::steady_clock::now();
	std::jthread scanner([&] { stoppedReports = engine.scan(stoppable, std::vector<std::string>{"chatty"}); });
	std::this_thread::sleep_for(std::chrono::milliseconds(60));
	stop.request_stop();
	scanner.join();
	CHECK(std::chrono::steady_clock::now() - begin < std::chrono::milliseconds(900));
	CHECK(stoppedReports.size() == 1 && stoppedReports[0].cancelled);

	fs::remove_all(root);
	return testing::finish("cleaning");
}
