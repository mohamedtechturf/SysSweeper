#include "modules/SystemDeepScanModule.hpp"

#include "core/DeepScanSupport.hpp"
#include "core/SafetyGuard.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <map>
#include <ranges>
#include <sys/stat.h>

namespace syssweeper {
namespace {
using deep_scan::Entry;

struct ScanRoot {
	std::filesystem::path path;
	std::string description;
};

const std::array scanRoots{
	ScanRoot{"/tmp", "Temporary files older than 7 days"},
	ScanRoot{"/var/tmp", "Persistent temporary files older than 7 days"},
	ScanRoot{"/var/lib/systemd/coredump", "System crash dumps"},
	ScanRoot{"/var/crash", "Crash reports"},
	ScanRoot{"/var/log", "Rotated or compressed logs"},
	ScanRoot{"/usr/local", "Broken local-install symlinks"}
};

bool isRotatedLog(const std::filesystem::path& path) {
	const auto filename = path.filename().string();
	if (path.extension() == ".gz" || path.extension() == ".xz" || path.extension() == ".zst" ||
		path.extension() == ".old") return true;
	const auto dot = filename.rfind('.');
	if (dot == std::string::npos || dot + 1 == filename.size()) return false;
	return std::ranges::all_of(filename.substr(dot + 1), [](unsigned char ch) { return std::isdigit(ch); });
}

bool matchesRoot(const std::filesystem::path& path, const std::filesystem::path& root) {
	std::error_code error;
	const auto canonicalRoot = std::filesystem::canonical(root, error);
	if (error) return false;
	const auto absolute = std::filesystem::absolute(path, error).lexically_normal();
	if (error) return false;
	const auto canonicalParent = std::filesystem::canonical(absolute.parent_path(), error);
	return !error && deep_scan::within(canonicalParent / absolute.filename(), canonicalRoot);
}
}

std::string SystemDeepScanModule::name() const { return "system-deep-scan"; }

bool SystemDeepScanModule::isAvailable(const SystemCapabilities&) const {
	return true;
}

bool SystemDeepScanModule::requiresRoot() const { return true; }

std::expected<ScanResult, Error> SystemDeepScanModule::scan() const {
	ScanOptions options;
	options.deep = true;
	return scan(options);
}

std::expected<ScanResult, Error> SystemDeepScanModule::scan(const ScanOptions& options) const {
	if (!options.deep) return ScanResult{};
	ScanResult results;
	for (const auto& scanRoot : scanRoots) {
		if (options.stopToken.stop_requested()) break;
		std::error_code error;
		if (!std::filesystem::is_directory(scanRoot.path, error) || error) continue;
		const auto root = std::filesystem::canonical(scanRoot.path, error);
		if (error) continue;
		std::map<std::filesystem::path, std::uintmax_t> directorySizes;
		std::map<std::filesystem::path, std::size_t> directoryDepths;
		std::vector<ScanItem> findings;
		directorySizes[root] = 0;
		const bool scanTemp = root == "/tmp" || root == "/var/tmp";
		const bool scanLogs = root == "/var/log";
		const bool scanLinks = root == "/usr/local";
		deep_scan::walk(root, options.stopToken, [&](const Entry& entry) {
			if (entry.directory) {
				directoryDepths[entry.path] = entry.depth + 1;
				return false;
			}
			if (entry.regularFile) {
				for (auto parent = entry.parent; deep_scan::within(parent, root); parent = parent.parent_path()) {
					directorySizes[parent] += entry.bytes;
					if (parent == root || parent.empty()) break;
				}
				const bool staleTemporary = scanTemp &&
					deep_scan::olderThan(entry.accessed, std::chrono::hours(24 * 7));
				const bool crashFile = root == "/var/lib/systemd/coredump" || root == "/var/crash";
				const bool rotatedLog = scanLogs && isRotatedLog(entry.path);
				if ((staleTemporary || crashFile || rotatedLog) && findings.size() < 10000 &&
					(entry.bytes >= options.minSizeBytes || staleTemporary || rotatedLog)) {
					findings.emplace_back(entry.path, entry.bytes, RiskLevel::Caution,
						scanTemp ? "Stale temporary file" : scanLogs ? "Rotated log file" : "Crash dump or report",
						entry.parent, true, false);
				}
			} else if (scanLinks && entry.brokenSymlink) {
				findings.emplace_back(entry.path, 0, RiskLevel::Caution,
					"Broken symlink under /usr/local", entry.parent, true, false);
			}
			return entry.symlink;
		}, 40, 350000);

		results.emplace_back(root, directorySizes[root], RiskLevel::Caution,
			scanRoot.description, root.parent_path(), false, false);
		std::vector<std::pair<std::filesystem::path, std::uintmax_t>> directories;
		for (const auto& [directory, depth] : directoryDepths) {
			if (depth > 4) continue;
			const auto size = directorySizes[directory];
			if (size != 0) directories.emplace_back(directory, size);
		}
		std::ranges::sort(directories, [](const auto& left, const auto& right) {
			return left.second > right.second;
		});
		if (directories.size() > 200) directories.resize(200);
		for (const auto& [directory, size] : directories)
			results.emplace_back(directory, size, RiskLevel::Caution, "Directory size summary",
				directory.parent_path(), false, false);
		results.insert(results.end(), std::make_move_iterator(findings.begin()),
			std::make_move_iterator(findings.end()));
	}
	std::ranges::sort(results, [](const ScanItem& left, const ScanItem& right) {
		return left.bytes > right.bytes;
	});
	return results;
}

std::expected<void, Error> SystemDeepScanModule::clean(
	std::span<const std::filesystem::path> paths, bool dryRun) const {
	for (const auto& path : paths) {
		const auto root = std::ranges::find_if(scanRoots, [&path](const ScanRoot& scanRoot) {
			return matchesRoot(path, scanRoot.path);
		});
		if (root == scanRoots.end() ||
			path.lexically_normal() == root->path.lexically_normal() ||
			!SafetyGuard::isSafeToDelete(path, root->path))
			return std::unexpected(Error{"SafetyGuard rejected " + path.string()});
		std::error_code statusError;
		const auto status = std::filesystem::symlink_status(path, statusError);
		if (statusError || (root->path == "/usr/local"
			? !std::filesystem::is_symlink(status) || std::filesystem::exists(path, statusError)
			: !std::filesystem::is_regular_file(status)))
			return std::unexpected(Error{"Only scanned files and broken local symlinks may be removed"});
		if ((root->path == "/tmp" || root->path == "/var/tmp")) {
			struct stat info {};
			if (::lstat(path.c_str(), &info) != 0 ||
				!deep_scan::olderThan(info.st_atim.tv_sec, std::chrono::hours(24 * 7)))
				return std::unexpected(Error{"Temporary file is no longer stale"});
		}
		if (root->path == "/var/log" && !isRotatedLog(path))
			return std::unexpected(Error{"Only rotated logs may be removed"});
		if (dryRun) continue;
		std::error_code error;
		std::filesystem::remove_all(path, error);
		if (error) return std::unexpected(Error{"Cannot remove " + path.string() + ": " + error.message()});
	}
	return {};
}
} // namespace syssweeper
