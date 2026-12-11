#include "modules/HomeDeepScanModule.hpp"

#include "core/DeepScanSupport.hpp"
#include "core/SafetyGuard.hpp"
#include "core/TrashManager.hpp"
#include "core/SysProbe.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <ranges>
#include <set>
#include <sys/stat.h>
#include <unistd.h>

namespace syssweeper {
namespace {
using deep_scan::Entry;

std::filesystem::path homeDirectory() {
	const char* home = std::getenv("HOME");
	return home == nullptr ? std::filesystem::path{} : std::filesystem::path(home);
}

std::vector<std::filesystem::path> cacheRoots(const std::filesystem::path& home) {
	return {home / ".cargo", home / ".npm", home / ".gradle", home / ".cache/pip",
		home / ".cache/huggingface", home / ".cache/thumbnails"};
}

std::vector<std::filesystem::path> trashFilesRoots(const std::filesystem::path& home,
	const std::vector<StorageMount>& mounts) {
	std::vector<std::filesystem::path> roots{home / ".local/share/Trash/files"};
	const auto uid = std::to_string(::getuid());
	for (const auto& mount : mounts) {
		roots.push_back(mount.path / (".Trash-" + uid) / "files");
		roots.push_back(mount.path / ".Trash" / uid / "files");
	}
	return roots;
}

bool hasExtension(const std::filesystem::path& path) {
	static const std::set<std::string> extensions{".iso", ".AppImage", ".log", ".zst", ".gz", ".tar"};
	const auto filename = path.filename().string();
	if (extensions.contains(path.extension().string())) return true;
	return filename.ends_with(".tar.zst") || filename.ends_with(".tar.gz") ||
		filename.ends_with(".log.1") || filename.ends_with(".log.old");
}

bool staleLargeFile(const Entry& entry, std::uintmax_t minimumBytes) {
	const bool large = entry.bytes >= minimumBytes;
	const bool staleAccess = deep_scan::olderThan(entry.accessed, std::chrono::hours(24 * 90));
	const bool staleArchive = hasExtension(entry.path) &&
		deep_scan::olderThan(entry.modified, std::chrono::hours(24 * 90));
	return large || staleAccess || staleArchive;
}

std::uintmax_t sumSizes(const std::map<std::filesystem::path, std::uintmax_t>& sizes,
	const std::filesystem::path& root) {
	const auto found = sizes.find(root);
	return found == sizes.end() ? 0 : found->second;
}

void addTree(ScanResult& results, const std::filesystem::path& root, RiskLevel rootRisk,
	const std::string& description, const ScanOptions& options, bool rootSelectable,
	bool rootChecked, bool includeCacheFiles, std::size_t maxEntries = 300000) {
	std::error_code error;
	if (!std::filesystem::is_directory(root, error) || error) return;
	const auto canonicalRoot = std::filesystem::canonical(root, error);
	if (error) return;

	std::map<std::filesystem::path, std::uintmax_t> directorySizes;
	std::map<std::filesystem::path, std::size_t> directoryDepths;
	std::vector<ScanItem> files;
	directorySizes[canonicalRoot] = 0;
	deep_scan::walk(canonicalRoot, options.stopToken, [&](const Entry& entry) {
		if (entry.directory) {
			directoryDepths[entry.path] = entry.depth + 1;
			return false;
		}
		if (!entry.regularFile) return true;
		for (auto parent = entry.parent; deep_scan::within(parent, canonicalRoot); parent = parent.parent_path()) {
			directorySizes[parent] += entry.bytes;
			if (parent == canonicalRoot || parent.empty()) break;
		}
		if (entry.bytes >= options.minSizeBytes && includeCacheFiles && files.size() < 10000) {
			files.emplace_back(entry.path, entry.bytes, rootRisk, description, entry.parent,
				true, rootRisk == RiskLevel::Safe);
		}
		return true;
	}, 32, maxEntries);

	results.emplace_back(canonicalRoot, sumSizes(directorySizes, canonicalRoot), rootRisk,
		description, canonicalRoot.parent_path(), rootSelectable, rootChecked);
	std::vector<std::pair<std::filesystem::path, std::uintmax_t>> largestDirectories;
	for (const auto& [directory, depth] : directoryDepths) {
		const auto bytes = sumSizes(directorySizes, directory);
		if (depth > 4 || bytes == 0) continue;
		largestDirectories.emplace_back(directory, bytes);
	}
	std::ranges::sort(largestDirectories, [](const auto& left, const auto& right) {
		return left.second > right.second;
	});
	if (largestDirectories.size() > 500) largestDirectories.resize(500);
	for (const auto& [directory, bytes] : largestDirectories)
		results.emplace_back(directory, bytes, rootRisk, "Directory total", directory.parent_path(), false, false);
	results.insert(results.end(), std::make_move_iterator(files.begin()), std::make_move_iterator(files.end()));
}

std::set<std::string> installedApplicationIds() {
	std::set<std::string> installed;
	auto readCommand = [&installed](const char* command) {
		if (FILE* output = ::popen(command, "r")) {
			std::array<char, 1024> line{};
			while (::fgets(line.data(), static_cast<int>(line.size()), output) != nullptr) {
				std::string value(line.data());
				while (!value.empty() && (value.back() == '\n' || value.back() == '\r')) value.pop_back();
				if (!value.empty()) {
					std::ranges::transform(value, value.begin(), [](unsigned char ch) {
						return static_cast<char>(std::tolower(ch));
					});
					installed.insert(std::move(value));
				}
			}
			::pclose(output);
		}
	};
	for (const auto& applications : {std::filesystem::path("/usr/share/applications"),
		std::filesystem::path("/usr/local/share/applications"),
		homeDirectory() / ".local/share/applications"}) {
		std::error_code error;
		if (!std::filesystem::is_directory(applications, error)) continue;
		for (std::filesystem::directory_iterator it(applications, error), end; it != end && !error; it.increment(error)) {
			if (it->is_regular_file(error) && it->path().extension() == ".desktop") {
					auto appId = it->path().stem().string();
					std::ranges::transform(appId, appId.begin(), [](unsigned char ch) {
						return static_cast<char>(std::tolower(ch));
					});
					installed.insert(std::move(appId));
			}
			error.clear();
		}
	}
	if (SysProbe::executableOnPath("flatpak")) readCommand("flatpak list --app --columns=application 2>/dev/null");
	if (SysProbe::executableOnPath("pacman")) readCommand("pacman -Qq 2>/dev/null");
	if (SysProbe::executableOnPath("dpkg-query"))
		readCommand("dpkg-query -W -f='${binary:Package}\\n' 2>/dev/null");
	if (SysProbe::executableOnPath("rpm")) readCommand("rpm -qa --qf '%{NAME}\\n' 2>/dev/null");
	return installed;
}

void addPossibleOrphans(ScanResult& results, const std::filesystem::path& home,
	const ScanOptions& options) {
	if (options.stopToken.stop_requested()) return;
	const auto installed = installedApplicationIds();
	const std::set<std::string> standardDataDirectories{
		"applications", "flatpak", "trash", "steam", "icons", "fonts", "themes", "sounds",
		"gvfs-metadata", "gtk-3.0", "gtk-4.0", "dconf", "systemd", "pulse", "fontconfig"};
	for (const auto& parent : {home / ".config", home / ".local/share", home / ".var/app"}) {
		if (options.stopToken.stop_requested()) return;
		std::error_code error;
		if (!std::filesystem::is_directory(parent, error) || error) continue;
		for (std::filesystem::directory_iterator it(parent, error), end; it != end && !error; it.increment(error)) {
			if (options.stopToken.stop_requested()) return;
			if (!it->is_directory(error) || error) { error.clear(); continue; }
			const auto id = it->path().filename().string();
			auto normalizedId = id;
			std::ranges::transform(normalizedId, normalizedId.begin(), [](unsigned char ch) {
				return static_cast<char>(std::tolower(ch));
			});
			if (installed.contains(normalizedId) || standardDataDirectories.contains(normalizedId)) continue;
			struct stat info {};
			if (::lstat(it->path().c_str(), &info) != 0) continue;
			if (deep_scan::olderThan(info.st_mtim.tv_sec, std::chrono::hours(24 * 30)) &&
				!installed.contains(normalizedId)) {
				ScanOptions orphanOptions = options;
				orphanOptions.minSizeBytes = 1;
				addTree(results, it->path(), RiskLevel::Caution,
					"Possible orphaned application data; verify the app is uninstalled",
					orphanOptions, true, false, true, 100000);
			}
			error.clear();
		}
	}
}

void addBrokenLocalLinks(ScanResult& results, const std::filesystem::path& home,
	const ScanOptions& options) {
	const auto root = home / ".local";
	deep_scan::walk(root, options.stopToken, [&](const Entry& entry) {
		if (entry.brokenSymlink)
			results.emplace_back(entry.path, 0, RiskLevel::Caution, "Broken symlink; inspect before removal",
				entry.parent, true, false);
		return entry.symlink;
	}, 16, 200000);
}

void addHomeOverview(ScanResult& results, const std::filesystem::path& home,
	const ScanOptions& options) {
	std::error_code error;
	struct stat rootInfo {};
	if (::stat(home.c_str(), &rootInfo) != 0) return;
	std::map<std::filesystem::path, std::uintmax_t> directorySizes;
	std::map<std::filesystem::path, std::size_t> directoryDepths;
	std::vector<Entry> files;
	std::vector<Entry> interestingDirectories;
	std::vector<std::filesystem::path> ignoredRoots = cacheRoots(home);
	ignoredRoots.push_back(home / ".cache");
	ignoredRoots.push_back(home / ".config");
	ignoredRoots.push_back(home / ".local/share");
	ignoredRoots.push_back(home / ".var/app");
	ignoredRoots.push_back(home / ".steam/steam/steamapps/common");
	directorySizes[home] = 0;

	deep_scan::walk(home, options.stopToken, [&](const Entry& entry) {
		for (const auto& ignored : ignoredRoots) {
			if (entry.path == ignored) return true;
		}
		struct stat info {};
		if (::lstat(entry.path.c_str(), &info) != 0 || info.st_dev != rootInfo.st_dev) return true;
		if (entry.directory) {
			directoryDepths[entry.path] = entry.depth + 1;
			if (entry.path.filename() == "node_modules" || entry.path.filename() == "venv" ||
				entry.path.filename() == ".venv") interestingDirectories.push_back(entry);
			return false;
		}
		if (!entry.regularFile) return entry.symlink;
		for (auto parent = entry.parent; deep_scan::within(parent, home); parent = parent.parent_path()) {
			directorySizes[parent] += entry.bytes;
			if (parent == home || parent.empty()) break;
		}
		if (staleLargeFile(entry, options.minSizeBytes)) files.push_back(entry);
		return true;
	}, 64, 500000);

	results.emplace_back(home, sumSizes(directorySizes, home), RiskLevel::Safe,
		"Home directory overview", std::filesystem::path{}, false, false);
	std::vector<std::pair<std::filesystem::path, std::uintmax_t>> largestDirectories;
	for (const auto& [directory, depth] : directoryDepths) {
		const auto bytes = sumSizes(directorySizes, directory);
		if (bytes == 0 || depth > 3) continue;
		if (std::ranges::any_of(interestingDirectories, [&directory](const Entry& entry) {
			return entry.path == directory;
		})) continue;
		largestDirectories.emplace_back(directory, bytes);
	}
	std::ranges::sort(largestDirectories, [](const auto& left, const auto& right) {
		return left.second > right.second;
	});
	if (largestDirectories.size() > 1000) largestDirectories.resize(1000);
	for (const auto& [directory, bytes] : largestDirectories)
		results.emplace_back(directory, bytes, RiskLevel::Safe, "Largest home subdirectory",
			directory.parent_path(), false, false);
	for (const auto& directory : interestingDirectories) {
		const auto bytes = sumSizes(directorySizes, directory.path);
		if (bytes < options.minSizeBytes &&
			!deep_scan::olderThan(directory.modified, std::chrono::hours(24 * 180))) continue;
		results.emplace_back(directory.path, bytes, RiskLevel::Caution,
			directory.path.filename() == "node_modules" ? "Possibly inactive node_modules" : "Old Python virtual environment",
			directory.parent, true, false);
	}
	for (const auto& file : files) {
		results.emplace_back(file.path, file.bytes, RiskLevel::Caution,
			"Large or stale file; review before removal", file.parent, true, false);
	}
}

void addMountedDriveFindings(ScanResult& results, const SystemCapabilities& capabilities,
	const ScanOptions& options) {
	const auto uid = std::to_string(::getuid());
	for (const auto& mount : capabilities.userMounts) {
		if (options.stopToken.stop_requested()) return;
		results.emplace_back(mount.path, mount.totalBytes, RiskLevel::Caution,
			"Mounted drive overview; available " + std::to_string(mount.availableBytes) + " bytes",
			mount.path.parent_path(), false, false);
		auto trashOptions = options;
		trashOptions.minSizeBytes = 0;
		for (const auto& trashRoot : trashFilesRoots(homeDirectory(), {mount}))
			addTree(results, trashRoot, RiskLevel::Caution,
				"Trash item; permanent removal", trashOptions, false, false, true, 50000);
		std::vector<std::filesystem::path> steamLibraries;
		deep_scan::walk(mount.path, options.stopToken, [&](const Entry& entry) {
			if (entry.directory && entry.path.filename() == "steamapps") {
				steamLibraries.push_back(entry.path);
				return true;
			}
			return entry.depth >= 4;
		}, 5, 100000);
		for (const auto& steamApps : steamLibraries) {
			for (const auto& [name, risk] : std::array<std::pair<const char*, RiskLevel>, 2>{{
				{"shadercache", RiskLevel::Safe}, {"compatdata", RiskLevel::Caution}}}) {
				const auto path = steamApps / name;
				addTree(results, path, risk, name == std::string("shadercache") ? "Steam shader cache" :
					"Steam compatibility data; may contain game saves", options, true, false, true, 100000);
			}
		}
		std::map<std::filesystem::path, std::uintmax_t> directorySizes;
		std::map<std::filesystem::path, std::size_t> directoryDepths;
		std::vector<ScanItem> junkFiles;
		directorySizes[mount.path] = 0;
		deep_scan::walk(mount.path, options.stopToken, [&](const Entry& entry) {
			const auto entryName = entry.path.filename().string();
			if (entryName == "steamapps" || entryName == ".Trash" ||
				entryName == ".Trash-" + uid) return true;
			if (entry.directory) {
				directoryDepths[entry.path] = entry.depth + 1;
				return false;
			}
			if (!entry.regularFile) return true;
			for (auto parent = entry.parent; deep_scan::within(parent, mount.path); parent = parent.parent_path()) {
				directorySizes[parent] += entry.bytes;
				if (parent == mount.path || parent.empty()) break;
			}
			const bool stale = deep_scan::olderThan(entry.accessed, std::chrono::hours(24 * 90));
			const bool archive = hasExtension(entry.path) && entry.bytes >= options.minSizeBytes;
			if (stale || archive) junkFiles.emplace_back(entry.path, entry.bytes, RiskLevel::Caution,
				"Large or stale file on mounted drive", entry.parent, true, false);
			return true;
		}, 64, 500000);
		std::vector<std::pair<std::filesystem::path, std::uintmax_t>> largestDirectories;
		for (const auto& [directory, depth] : directoryDepths) {
			const auto size = directorySizes[directory];
			if (depth <= 3 && size != 0) largestDirectories.emplace_back(directory, size);
		}
		std::ranges::sort(largestDirectories, [](const auto& left, const auto& right) {
			return left.second > right.second;
		});
		if (largestDirectories.size() > 200) largestDirectories.resize(200);
		for (const auto& [directory, size] : largestDirectories)
			results.emplace_back(directory, size, RiskLevel::Caution, "Mounted-drive directory size",
				directory.parent_path(), false, false);
		results.insert(results.end(), std::make_move_iterator(junkFiles.begin()),
			std::make_move_iterator(junkFiles.end()));
	}
}
}

std::string HomeDeepScanModule::name() const { return "home-deep-scan"; }

bool HomeDeepScanModule::isAvailable(const SystemCapabilities&) const {
	std::error_code error;
	return !homeDirectory().empty() && std::filesystem::is_directory(homeDirectory(), error) && !error;
}

bool HomeDeepScanModule::requiresRoot() const { return false; }

std::expected<ScanResult, Error> HomeDeepScanModule::scan() const {
	ScanOptions options;
	options.deep = true;
	return scan(options);
}

std::expected<ScanResult, Error> HomeDeepScanModule::scan(const ScanOptions& options) const {
	if (!options.deep) return ScanResult{};
	const auto home = homeDirectory();
	if (home.empty()) return std::unexpected(Error{"HOME is not set"});
	ScanResult results;
	for (const auto& cache : cacheRoots(home)) {
		if (options.stopToken.stop_requested()) break;
		addTree(results, cache, RiskLevel::Safe, "Developer/application cache", options, true, false, true);
	}
	auto trashOptions = options;
	trashOptions.minSizeBytes = 0;
	for (const auto& trashRoot : trashFilesRoots(home, {}))
		addTree(results, trashRoot, RiskLevel::Caution, "Trash item; permanent removal",
			trashOptions, false, false, true, 50000);
	addHomeOverview(results, home, options);
	addBrokenLocalLinks(results, home, options);
	addPossibleOrphans(results, home, options);
	if (options.includeMountedDrives && options.capabilities != nullptr)
		addMountedDriveFindings(results, *options.capabilities, options);
	std::ranges::sort(results, [](const ScanItem& left, const ScanItem& right) {
		return left.bytes > right.bytes;
	});
	return results;
}

std::expected<void, Error> HomeDeepScanModule::clean(
	std::span<const std::filesystem::path> paths, bool dryRun) const {
	const auto home = homeDirectory();
	if (home.empty()) return std::unexpected(Error{"HOME is not set"});
	const auto mounts = SysProbe::detect().userMounts;
	const auto trashRoots = trashFilesRoots(home, mounts);
	for (const auto& path : paths) {
		bool handledTrash = false;
		for (const auto& trashRoot : trashRoots) {
			if (!deep_scan::within(path.lexically_normal(), trashRoot.lexically_normal()) ||
				path.lexically_normal() == trashRoot.lexically_normal()) continue;
			if (!SafetyGuard::isSafeToDelete(path, trashRoot))
				return std::unexpected(Error{"SafetyGuard rejected Trash item " + path.string()});
			if (!dryRun) {
				std::error_code error;
				std::filesystem::remove_all(path, error);
				if (error) return std::unexpected(Error{"Cannot purge Trash item: " + error.message()});
				if (path.parent_path() == trashRoot) {
					const auto metadata = trashRoot.parent_path() / "info" /
						(path.filename().string() + ".trashinfo");
					std::filesystem::remove(metadata, error);
				}
			}
			handledTrash = true;
			break;
		}
		if (handledTrash) continue;
		bool safe = SafetyGuard::isSafeToDelete(path, home);
		if (!safe) {
			for (const auto& mount : mounts) {
				if (path.lexically_normal() == mount.path.lexically_normal())
					return std::unexpected(Error{"Mounted-volume roots cannot be removed"});
				if (SafetyGuard::isSafeToDelete(path, mount.path)) {
					safe = true;
					break;
				}
			}
		}
		if (!safe)
			return std::unexpected(Error{"SafetyGuard rejected " + path.string()});
		if (dryRun) continue;
		auto moved = TrashManager::moveToTrash(path);
		if (!moved) return std::unexpected(Error{moved.error()});
	}
	return {};
}
} // namespace syssweeper
