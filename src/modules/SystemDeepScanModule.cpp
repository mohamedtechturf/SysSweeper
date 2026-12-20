#include "modules/SystemDeepScanModule.hpp"

#include "core/CleanSupport.hpp"
#include "core/DeepScanSupport.hpp"
#include "core/PathUtil.hpp"
#include "core/Report.hpp"
#include "core/SafetyGuard.hpp"
#include "core/SysProbe.hpp"

#include <algorithm>
#include <array>
#include <format>
#include <optional>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>

namespace syssweeper {
namespace {
namespace fs = std::filesystem;
using deep_scan::Entry;

constexpr auto staleTemporaryAge = std::chrono::hours(24 * 7);

enum class Kind { Temporary, CrashDump, RotatedLog, BrokenLink };

struct Area {
	fs::path root;
	Kind kind;
	std::string_view title;
};

const std::array<Area, 6> areas{{
	{"/tmp", Kind::Temporary, "Old files in /tmp"},
	{"/var/tmp", Kind::Temporary, "Old files in /var/tmp"},
	{"/var/lib/systemd/coredump", Kind::CrashDump, "Crash dumps"},
	{"/var/crash", Kind::CrashDump, "Crash reports"},
	{"/var/log", Kind::RotatedLog, "Rotated logs"},
	{"/usr/local", Kind::BrokenLink, "Broken links in /usr/local"},
}};

bool endsWith(const std::string& text, std::string_view suffix) { return text.ends_with(suffix); }

bool isRotatedLog(const fs::path& path) {
	const auto extension = toLower(path.extension().string());
	if (extension == ".gz" || extension == ".xz" || extension == ".zst" || extension == ".bz2" ||
		extension == ".old") return true;
	return extension.size() > 1 && std::ranges::all_of(extension.substr(1), [](unsigned char ch) {
		return std::isdigit(ch) != 0; // syslog.1, auth.log.2
	});
}

// Folders and files in /tmp that belong to running programs and desktop sessions.
bool isLiveRuntimeFolder(const std::string& name) {
	return name == ".X11-unix" || name == ".ICE-unix" || name == ".XIM-unix" || name == ".font-unix" ||
		name == ".Test-unix" || name == "snap-private-tmp" || name.starts_with("systemd-private-") ||
		name.starts_with("tmux-") || name.starts_with("ssh-") || name.starts_with("runtime-") ||
		name == "lost+found";
}

bool isLiveRuntimeFile(const std::string& name) {
	return (name.starts_with(".X") && endsWith(name, "-lock")) || endsWith(name, ".lock") ||
		endsWith(name, ".pid") || endsWith(name, ".sock");
}

std::optional<std::string> classify(Kind kind, const Entry& entry) {
	switch (kind) {
	case Kind::Temporary: {
		if (!entry.regularFile) return std::nullopt;
		const auto name = entry.path.filename().string();
		if (isLiveRuntimeFile(name)) return std::nullopt;
		if (deep_scan::olderThan(deep_scan::lastTouched(entry), staleTemporaryAge))
			return "Temporary file not used in 7+ days";
		return std::nullopt;
	}
	case Kind::CrashDump:
		if (entry.regularFile) return "Crash dump or report";
		return std::nullopt;
	case Kind::RotatedLog:
		if (entry.regularFile && isRotatedLog(entry.path)) return "Rotated or compressed log";
		return std::nullopt;
	case Kind::BrokenLink:
		if (entry.brokenSymlink) return "Broken link; its target no longer exists";
		return std::nullopt;
	}
	return std::nullopt;
}

std::optional<Entry> describeEntry(const fs::path& path) {
	struct stat info {};
	if (::lstat(path.c_str(), &info) != 0) return std::nullopt;
	Entry entry;
	entry.path = path;
	entry.bytes = S_ISREG(info.st_mode) ? static_cast<std::uintmax_t>(info.st_size) : 0;
	entry.accessed = info.st_atim.tv_sec;
	entry.modified = info.st_mtim.tv_sec;
	entry.directory = S_ISDIR(info.st_mode);
	entry.regularFile = S_ISREG(info.st_mode);
	entry.symlink = S_ISLNK(info.st_mode);
	if (entry.symlink) {
		std::error_code error;
		entry.brokenSymlink = !fs::exists(path, error) && !error;
	}
	return entry;
}

struct Found {
	fs::path path;
	std::uintmax_t bytes{};
	std::string description;
};

void scanArea(ScanResult& results, const Area& area, const ScanOptions& options) {
	std::error_code error;
	if (!fs::is_directory(area.root, error)) return;
	std::vector<Found> found;
	std::uintmax_t total = 0;
	const auto walked = deep_scan::walk(area.root, options, [&](const Entry& entry) {
		if (area.kind == Kind::Temporary && entry.depth == 0 && entry.directory &&
			isLiveRuntimeFolder(entry.path.filename().string())) return true;
		if (auto description = classify(area.kind, entry)) {
			total += entry.bytes;
			found.push_back({entry.path, entry.bytes, std::move(*description)});
			if (found.size() > options.limits.maxListedFiles * 2 + 256) {
				std::ranges::nth_element(found, found.begin() + static_cast<std::ptrdiff_t>(options.limits.maxListedFiles),
					[](const Found& left, const Found& right) { return left.bytes > right.bytes; });
				found.resize(options.limits.maxListedFiles);
			}
		}
		return false;
	});
	if (walked.truncated)
		options.note(LogLevel::Warning, std::format("Stopped looking in {} after {} entries (scan size limit)",
			area.root.string(), formatCount(walked.entries)));
	if (found.empty()) return;
	std::ranges::sort(found, [](const Found& left, const Found& right) { return left.bytes > right.bytes; });
	if (found.size() > options.limits.maxListedFiles) found.resize(options.limits.maxListedFiles);
	std::uintmax_t listed = 0;
	for (const auto& item : found) listed += item.bytes;
	options.note(LogLevel::Info, std::format("  {:>10}  {} ({} items)", formatBytes(listed), area.title,
		formatCount(found.size())));
	auto& header = results.emplace_back(area.root, listed, RiskLevel::Caution, std::string(area.title),
		area.root.parent_path(), false, false, true);
	header.label = std::string(area.title);
	for (const auto& item : found) {
		results.emplace_back(item.path, item.bytes, RiskLevel::Caution, item.description, area.root, true,
			false, true);
	}
}
} // namespace

std::string SystemDeepScanModule::name() const { return "system-deep-scan"; }
std::string SystemDeepScanModule::title() const { return "System leftovers (deep scan)"; }
std::string SystemDeepScanModule::summary() const {
	return "Old temporary files, crash dumps, rotated logs and broken links in /usr/local. Needs admin rights to clean. Nothing is selected for you.";
}
bool SystemDeepScanModule::isAvailable(const SystemCapabilities&) const { return true; }
bool SystemDeepScanModule::requiresRoot() const { return true; }
bool SystemDeepScanModule::isDeepScan() const { return true; }

std::expected<ScanResult, Error> SystemDeepScanModule::scan(const ScanOptions& options) const {
	ScanResult results;
	if (!options.deep) return results;
	for (const auto& area : areas) {
		if (options.stopped()) break;
		options.note(LogLevel::Info, "Looking in " + area.root.string());
		scanArea(results, area, options);
	}
	if (::geteuid() != 0)
		options.note(LogLevel::Warning, "Running without administrator rights: files that only root can read are not listed");
	std::ranges::stable_sort(results, [](const ScanItem& left, const ScanItem& right) {
		return left.bytes > right.bytes;
	});
	return results;
}

std::expected<void, Error> SystemDeepScanModule::clean(std::span<const std::filesystem::path> paths,
	const CleanOptions& options) const {
	if (!options.dryRun && ::geteuid() != 0)
		return std::unexpected(Error{"Cleaning system leftovers needs administrator rights"});
	return cleanEach(paths, options, [&](const fs::path& path) -> std::expected<void, std::string> {
		const auto normal = path.lexically_normal();
		const Area* area = nullptr;
		for (const auto& candidate : areas) {
			if (isWithinOrEqual(normal, candidate.root) && normal != candidate.root) area = &candidate;
		}
		if (area == nullptr || !SafetyGuard::isSafeToDelete(normal, area->root))
			return std::unexpected("Refused for safety (outside the cleanable system folders): " + path.string());
		// The file must still look like what the scan reported (not replaced or reused since).
		const auto entry = describeEntry(normal);
		if (!entry) return std::unexpected("No longer exists: " + path.string());
		if (!classify(area->kind, *entry)) return std::unexpected("No longer matches the cleanup rules: " + path.string());
		if (options.dryRun) return {};
		std::error_code error;
		if (!fs::remove(normal, error) || error)
			return std::unexpected("Cannot delete " + path.string() + ": " + error.message());
		return {};
	});
}

} // namespace syssweeper
