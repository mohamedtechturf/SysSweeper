#include "modules/HomeDeepScanModule.hpp"

#include "core/CleanSupport.hpp"
#include "core/DeepScanSupport.hpp"
#include "core/PathUtil.hpp"
#include "core/Process.hpp"
#include "core/Report.hpp"
#include "core/SafetyGuard.hpp"
#include "core/SysProbe.hpp"
#include "core/TrashManager.hpp"

#include <algorithm>
#include <array>
#include <format>
#include <optional>
#include <set>
#include <sstream>
#include <string_view>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>

namespace syssweeper {
namespace {
namespace fs = std::filesystem;
using deep_scan::Entry;

constexpr auto staleAge = std::chrono::hours(24 * 90);
constexpr auto inactiveProjectAge = std::chrono::hours(24 * 180);
constexpr auto orphanAge = std::chrono::hours(24 * 30);
constexpr std::uintmax_t mebibyte = 1024ULL * 1024ULL;
constexpr std::uintmax_t cacheFolderFloor = 10 * mebibyte;
constexpr std::uintmax_t orphanFloor = mebibyte;

struct Candidate {
	fs::path path;
	std::uintmax_t bytes{};
	std::string description;
	std::string label;
};

struct TrashLocation {
	fs::path filesDirectory;
	fs::path infoDirectory;
};

fs::path canonicalOrEmpty(const fs::path& path) {
	std::error_code error;
	auto canonical = fs::canonical(path, error);
	return error ? fs::path{} : canonical;
}

std::string pathText(const fs::path& path, const fs::path&) { return displayPath(path); }

void keepLargest(std::vector<Candidate>& list, std::size_t limit) {
	if (list.size() <= limit * 2 + 256) return;
	std::ranges::nth_element(list, list.begin() + static_cast<std::ptrdiff_t>(limit),
		[](const Candidate& left, const Candidate& right) { return left.bytes > right.bytes; });
	list.resize(limit);
}

void sortAndTrim(std::vector<Candidate>& list, std::size_t limit) {
	std::ranges::sort(list, [](const Candidate& left, const Candidate& right) {
		return left.bytes != right.bytes ? left.bytes > right.bytes : left.path < right.path;
	});
	if (list.size() > limit) list.resize(limit);
}

void warnIfIncomplete(const ScanOptions& options, const deep_scan::WalkResult& walked, const fs::path& where,
	const fs::path& home) {
	if (walked.truncated)
		options.note(LogLevel::Warning, std::format(
			"Stopped looking in {} after {} entries (scan size limit). Totals are incomplete; choose a larger scan size to cover everything.",
			pathText(where, home), formatCount(walked.entries)));
	else if (walked.depthLimited)
		options.note(LogLevel::Warning, std::format(
			"Some folders inside {} are nested deeper than {} levels and were not entered.",
			pathText(where, home), options.limits.maxDepth));
}

// The same folder can be reported by more than one phase (for example as a cache and as a folder
// size). Keep one row per path and prefer the one that can be selected.
void removeDuplicatePaths(ScanResult& results) {
	std::unordered_map<std::string, std::size_t> keep;
	keep.reserve(results.size());
	for (std::size_t index = 0; index < results.size(); ++index) {
		const auto [entry, inserted] = keep.try_emplace(results[index].path.string(), index);
		if (!inserted && !results[entry->second].selectable && results[index].selectable) entry->second = index;
	}
	ScanResult unique;
	unique.reserve(keep.size());
	for (std::size_t index = 0; index < results.size(); ++index) {
		if (keep[results[index].path.string()] == index) unique.push_back(std::move(results[index]));
	}
	results = std::move(unique);
}

// ---- file classification ---------------------------------------------------------------------

bool hasArchiveExtension(const fs::path& path) {
	static const std::unordered_set<std::string> extensions{".iso", ".img", ".zip", ".tar", ".tgz",
		".gz", ".xz", ".zst", ".bz2", ".7z", ".rar", ".deb", ".rpm", ".pkg", ".appimage", ".exe",
		".msi", ".log", ".old", ".bak"};
	return extensions.contains(toLower(path.extension().string()));
}

// Which files are worth a look? Large ones, and bigger archives/installers/logs nobody touched
// for a while. Small old files are never reported: age alone says nothing about usefulness.
std::optional<std::string> classifyFile(const Entry& entry, std::uintmax_t minBytes) {
	const bool untouched = deep_scan::olderThan(deep_scan::lastTouched(entry), staleAge);
	if (entry.bytes >= minBytes)
		return untouched ? "Large file not opened in 90+ days" : "Large file; review before removal";
	const auto archiveFloor = std::min(minBytes, std::max(mebibyte, minBytes / 10));
	if (untouched && entry.bytes >= archiveFloor && hasArchiveExtension(entry.path))
		return "Old archive, installer or log not touched in 90+ days";
	return std::nullopt;
}

// ---- developer caches ------------------------------------------------------------------------

struct CacheRoot {
	std::string_view relative;
	std::string_view label;
	std::string_view description;
};

// Only the cache parts of these tools: never ~/.cargo or ~/.gradle as a whole, they also hold
// installed programs, credentials and settings.
constexpr std::array<CacheRoot, 8> cacheRoots{{
	{".cargo/registry", "Cargo downloads", "Rust crates downloaded by Cargo; fetched again when needed"},
	{".cargo/git", "Cargo git checkouts", "Git dependencies fetched by Cargo; fetched again when needed"},
	{".npm/_cacache", "npm cache", "npm download cache; rebuilt when needed"},
	{".npm/_logs", "npm logs", "npm debug logs"},
	{".gradle/caches", "Gradle caches", "Gradle dependency and build caches; rebuilt when needed"},
	{".cache/pip", "pip cache", "Python package download cache"},
	{".cache/huggingface", "Hugging Face models", "Downloaded AI models and datasets; large, downloaded again when needed"},
	{".cache/thumbnails", "Thumbnails", "Image previews; regenerated when needed"},
}};

void addCacheTree(ScanResult& results, const fs::path& root, std::string label, std::string description,
	RiskLevel risk, const ScanOptions& options, const fs::path& home) {
	const auto canonicalRoot = canonicalOrEmpty(root);
	std::error_code error;
	if (canonicalRoot.empty() || !fs::is_directory(canonicalRoot, error)) return;
	deep_scan::TreeTally tally(canonicalRoot, 4, options.limits.maxListedDirectories);
	std::vector<Candidate> files;
	const auto walked = deep_scan::walk(canonicalRoot, options, [&](const Entry& entry) {
		tally.onEntry(entry);
		if (entry.regularFile && entry.bytes >= options.minSizeBytes) files.push_back({entry.path, entry.bytes, {}, {}});
		return false;
	});
	tally.finish();
	if (tally.total() == 0) return;
	options.note(LogLevel::Info, std::format("  {:>10}  {}", formatBytes(tally.total()), pathText(canonicalRoot, home)));
	warnIfIncomplete(options, walked, canonicalRoot, home);

	auto& rootItem = results.emplace_back(canonicalRoot, tally.total(), risk, std::move(description),
		canonicalRoot.parent_path(), true, false, false);
	rootItem.label = std::move(label);
	for (const auto& folder : tally.largest()) {
		results.emplace_back(folder.path, folder.bytes, risk, "Folder inside this cache",
			folder.path.parent_path(), risk == RiskLevel::Safe, false, false);
	}
	sortAndTrim(files, options.limits.maxListedFiles);
	for (const auto& file : files) {
		results.emplace_back(file.path, file.bytes, risk, "Large file inside this cache",
			file.path.parent_path(), true, risk == RiskLevel::Safe, false);
	}
}

void addDeveloperCaches(ScanResult& results, const fs::path& home, const ScanOptions& options) {
	options.note(LogLevel::Info, "Looking at developer and application caches");
	for (const auto& cache : cacheRoots) {
		if (options.stopped()) return;
		addCacheTree(results, home / cache.relative, std::string(cache.label), std::string(cache.description),
			RiskLevel::Safe, options, home);
	}
}

// Every folder directly inside ~/.cache that is not already covered above.
void addUserCacheOverview(ScanResult& results, const fs::path& home, const ScanOptions& options) {
	fs::path cacheHome = home / ".cache";
	if (const char* configured = std::getenv("XDG_CACHE_HOME"); configured != nullptr && *configured == '/')
		cacheHome = configured;
	const auto cacheRoot = canonicalOrEmpty(cacheHome);
	std::error_code error;
	if (cacheRoot.empty() || !fs::is_directory(cacheRoot, error)) return;
	options.note(LogLevel::Info, "Measuring the folders inside " + pathText(cacheRoot, home));
	std::vector<Candidate> folders;
	for (fs::directory_iterator iterator(cacheRoot, error), end; !error && iterator != end; iterator.increment(error)) {
		if (options.stopped()) return;
		std::error_code entryError;
		if (!iterator->is_directory(entryError) || entryError || iterator->is_symlink(entryError)) continue;
		const auto path = iterator->path();
		const auto relative = path.lexically_relative(home).string();
		const bool covered = std::ranges::any_of(cacheRoots, [&relative](const CacheRoot& root) {
			return root.relative == relative;
		});
		if (covered) continue;
		const auto size = deep_scan::treeSize(path, options);
		if (size.bytes >= cacheFolderFloor)
			folders.push_back({path, size.bytes, {}, path.filename().string()});
	}
	sortAndTrim(folders, options.limits.maxListedDirectories);
	for (const auto& folder : folders) {
		auto& item = results.emplace_back(folder.path, folder.bytes, RiskLevel::Safe,
			"Application cache; the app rebuilds it when needed", cacheRoot, true, false, false);
		item.label = folder.label;
	}
	options.note(LogLevel::Info, std::format("{} cache folders of {} or more", formatCount(folders.size()),
		formatBytes(cacheFolderFloor)));
}

// ---- trash -----------------------------------------------------------------------------------

std::vector<TrashLocation> mountTrashLocations(const fs::path& mount) {
	std::vector<TrashLocation> locations;
	const auto uid = std::to_string(::getuid());
	for (const auto& trash : {mount / (".Trash-" + uid), mount / ".Trash" / uid}) {
		locations.push_back({trash / "files", trash / "info"});
	}
	return locations;
}

std::vector<TrashLocation> allTrashLocations(const std::vector<StorageMount>& mounts) {
	std::vector<TrashLocation> locations;
	if (const auto home = TrashManager::homeTrashRoot(); !home.empty())
		locations.push_back({home / "files", home / "info"});
	for (const auto& mount : mounts) {
		for (auto& location : mountTrashLocations(mount.path)) locations.push_back(std::move(location));
	}
	return locations;
}

// Lists the top-level items of a Trash folder: those are the items a file manager shows.
void addTrash(ScanResult& results, const TrashLocation& trash, std::string_view where,
	const ScanOptions& options) {
	std::error_code error;
	const auto filesDirectory = canonicalOrEmpty(trash.filesDirectory);
	if (filesDirectory.empty() || !fs::is_directory(filesDirectory, error)) return;
	std::vector<Candidate> entries;
	std::uintmax_t total = 0;
	for (fs::directory_iterator iterator(filesDirectory, error), end; !error && iterator != end; iterator.increment(error)) {
		if (options.stopped()) return;
		const auto size = deep_scan::treeSize(iterator->path(), options);
		total += size.bytes;
		entries.push_back({iterator->path(), size.bytes, {}, {}});
	}
	if (entries.empty()) return;
	sortAndTrim(entries, options.limits.maxListedFiles);
	std::uintmax_t listed = 0;
	for (const auto& entry : entries) listed += entry.bytes;
	options.note(LogLevel::Info, std::format("  {:>10}  Trash on {} ({} items)", formatBytes(total),
		where, formatCount(entries.size())));

	auto description = std::format("Items already in the Trash on {}; deleting them frees the space for good", where);
	if (total > listed) description += std::format(" ({} of smaller items not listed)", formatBytes(total - listed));
	auto& header = results.emplace_back(filesDirectory, total, RiskLevel::Caution, std::move(description),
		filesDirectory.parent_path(), false, false, true);
	header.label = std::format("Trash ({})", where);
	for (const auto& entry : entries) {
		auto& item = results.emplace_back(entry.path, entry.bytes, RiskLevel::Caution,
			"Trashed item; deleting it frees the space for good", filesDirectory, true, false, true);
		item.label = entry.path.filename().string();
	}
}

// ---- project folders -------------------------------------------------------------------------

struct ProjectFolderKind {
	std::string_view description;
};

// node_modules, Python virtual environments and Rust "target" folders are treated as one unit.
std::optional<ProjectFolderKind> projectFolderKind(const Entry& entry) {
	const auto name = entry.path.filename().string();
	if (name == "node_modules") return ProjectFolderKind{"Node.js dependencies; npm install recreates them"};
	if (name == "venv" || name == ".venv") {
		std::error_code error;
		if (fs::exists(entry.path / "pyvenv.cfg", error))
			return ProjectFolderKind{"Python virtual environment; can be recreated"};
		return std::nullopt;
	}
	if (name == "target") {
		std::error_code error;
		if (fs::exists(entry.path.parent_path() / "Cargo.toml", error))
			return ProjectFolderKind{"Rust build output; cargo rebuilds it"};
	}
	return std::nullopt;
}

// ---- home folder walk ------------------------------------------------------------------------

void addHomeOverview(ScanResult& results, const fs::path& home, const ScanOptions& options) {
	options.note(LogLevel::Info, std::format("Walking {} ({})", home.string(),
		options.limits.maxEntries == 0 ? std::string("no entry limit") : "up to " + formatCount(options.limits.maxEntries) + " entries"));
	const auto localRoot = home / ".local";
	deep_scan::TreeTally tally(home, 3, options.limits.maxListedDirectories);
	std::vector<Candidate> files;
	std::vector<Candidate> projects;
	std::vector<Candidate> brokenLinks;
	std::optional<bool> insideHiddenFolder;

	const auto walked = deep_scan::walk(home, options, [&](const Entry& entry) {
		tally.onEntry(entry);
		// Hidden folders in the home directory (~/.config, ~/.local, ~/.mozilla, ...) belong to
		// applications. They count towards the totals but their files are never offered.
		if (entry.depth == 0) {
			insideHiddenFolder.reset();
			if (entry.directory && entry.path.filename().native().starts_with('.')) insideHiddenFolder = true;
		}
		if (entry.brokenSymlink && isWithinOrEqual(entry.path, localRoot))
			brokenLinks.push_back({entry.path, 0, "Broken link; its target no longer exists", {}});
		if (insideHiddenFolder.has_value()) return false;
		if (entry.directory) {
			const auto kind = projectFolderKind(entry);
			if (!kind) return false;
			const auto size = deep_scan::treeSize(entry.path, options);
			tally.addToCurrent(size.bytes);
			if (size.bytes != 0 && (size.bytes >= options.minSizeBytes ||
				deep_scan::olderThan(entry.modified, inactiveProjectAge))) {
				auto label = entry.path.parent_path().filename().string() + "/" + entry.path.filename().string();
				projects.push_back({entry.path, size.bytes, std::string(kind->description), std::move(label)});
			}
			return true; // counted as a whole: do not list the files inside
		}
		if (entry.regularFile) {
			if (auto description = classifyFile(entry, options.minSizeBytes)) {
				files.push_back({entry.path, entry.bytes, std::move(*description), {}});
				keepLargest(files, options.limits.maxListedFiles);
			}
		}
		return false;
	});
	tally.finish();
	options.note(LogLevel::Info, std::format("Looked at {} entries in your home folder: {}",
		formatCount(walked.entries), formatBytesExact(tally.total())));
	warnIfIncomplete(options, walked, home, home);

	auto& overview = results.emplace_back(home, tally.total(), RiskLevel::Safe,
		"Everything in your home folder, including hidden application data", home.parent_path(), false, false, false);
	overview.label = "Home folder";
	for (const auto& folder : tally.largest()) {
		results.emplace_back(folder.path, folder.bytes, RiskLevel::Safe, "Folder size",
			folder.path.parent_path(), false, false, false);
	}
	sortAndTrim(projects, options.limits.maxListedDirectories);
	for (const auto& project : projects) {
		auto& item = results.emplace_back(project.path, project.bytes, RiskLevel::Caution, project.description,
			project.path.parent_path(), true, false, false);
		item.label = project.label;
	}
	sortAndTrim(files, options.limits.maxListedFiles);
	for (const auto& file : files) {
		results.emplace_back(file.path, file.bytes, RiskLevel::Caution, file.description,
			file.path.parent_path(), true, false, false);
	}
	for (const auto& link : brokenLinks) {
		results.emplace_back(link.path, 0, RiskLevel::Caution, link.description, link.path.parent_path(),
			true, false, false);
	}
	options.note(LogLevel::Info, std::format("Review list: {} project folders, {} large or old files, {} broken links",
		formatCount(projects.size()), formatCount(files.size()), formatCount(brokenLinks.size())));
}

// ---- leftover application data ---------------------------------------------------------------

std::vector<std::string> commandLines(const std::vector<std::string>& command) {
	std::vector<std::string> lines;
	const auto result = runProcess(command, ProcessOutput::CaptureStdout);
	if (!result.started || result.exitCode != 0) return lines;
	std::istringstream stream(result.output);
	std::string line;
	while (std::getline(stream, line)) {
		if (!line.empty()) lines.push_back(line);
	}
	return lines;
}

std::unordered_set<std::string> installedApplicationIds(const SystemCapabilities* capabilities) {
	std::unordered_set<std::string> ids;
	const auto add = [&ids](const std::vector<std::string>& lines) {
		for (const auto& line : lines) ids.insert(toLower(line));
	};
	const auto available = [capabilities](const char* tool) {
		return capabilities != nullptr ? capabilities->hasTool(tool) : SysProbe::executableOnPath(tool);
	};
	for (const std::string directory : {"/usr/share/applications", "/usr/local/share/applications",
			"/var/lib/flatpak/exports/share/applications"}) {
		std::error_code error;
		for (fs::directory_iterator iterator(directory, error), end; !error && iterator != end; iterator.increment(error)) {
			if (iterator->path().extension() == ".desktop") ids.insert(toLower(iterator->path().stem().string()));
		}
	}
	if (available("pacman")) add(commandLines({"pacman", "-Qq"}));
	if (available("flatpak")) add(commandLines({"flatpak", "list", "--app", "--columns=application"}));
	if (SysProbe::executableOnPath("dpkg-query")) add(commandLines({"dpkg-query", "-W", "-f=${binary:Package}\n"}));
	if (SysProbe::executableOnPath("rpm")) add(commandLines({"rpm", "-qa", "--qf", "%{NAME}\n"}));
	return ids;
}

bool isStandardDataFolder(const std::string& lowerName) {
	static const std::unordered_set<std::string> standard{"applications", "autostart", "baloo", "dbus-1",
		"dconf", "environment.d", "evolution", "fcitx", "fcitx5", "flatpak", "fontconfig", "fonts",
		"glib-2.0", "gnome-shell", "goa-1.0", "gtk-2.0", "gtk-3.0", "gtk-4.0", "gvfs-metadata", "ibus",
		"icons", "kdedefaults", "keyrings", "menus", "mime", "nautilus", "pipewire",
		"pipewire-media-session", "pulse", "session-migration", "systemd", "themes", "tracker",
		"tracker3", "trash", "wireplumber", "xdg-desktop-portal", "steam", "syssweeper"};
	return standard.contains(lowerName);
}

void addPossibleOrphans(ScanResult& results, const fs::path& home, const ScanOptions& options) {
	options.note(LogLevel::Info, "Looking for data left behind by uninstalled apps");
	const auto installed = installedApplicationIds(options.capabilities);
	if (installed.empty()) {
		options.note(LogLevel::Warning, "Could not read the list of installed apps, skipping this check");
		return;
	}
	std::set<fs::path> seen;
	std::vector<Candidate> found;
	for (const fs::path& base : {home / ".config", home / ".local/share", home / ".var/app"}) {
		std::error_code error;
		for (fs::directory_iterator iterator(base, error), end; !error && iterator != end; iterator.increment(error)) {
			if (options.stopped()) return;
			std::error_code entryError;
			if (!iterator->is_directory(entryError) || entryError || iterator->is_symlink(entryError)) continue;
			const auto name = iterator->path().filename().string();
			const auto lowerName = toLower(name);
			if (isStandardDataFolder(lowerName) || installed.contains(lowerName) ||
				SysProbe::executableOnPath(name) || SysProbe::executableOnPath(lowerName) ||
				SafetyGuard::isSensitiveHomePath(iterator->path())) continue;
			struct stat info {};
			if (::lstat(iterator->path().c_str(), &info) != 0) continue;
			if (!deep_scan::olderThan(info.st_mtim.tv_sec, orphanAge)) continue;
			const auto canonical = canonicalOrEmpty(iterator->path());
			if (canonical.empty() || !seen.insert(canonical).second) continue;
			const auto size = deep_scan::treeSize(canonical, options);
			if (size.bytes >= orphanFloor) found.push_back({canonical, size.bytes, {}, name});
		}
	}
	sortAndTrim(found, options.limits.maxListedDirectories);
	for (const auto& orphan : found) {
		auto& item = results.emplace_back(orphan.path, orphan.bytes, RiskLevel::Caution,
			"Possible leftover data of an app that is no longer installed. Check before removing",
			orphan.path.parent_path(), true, false, false);
		item.label = orphan.label;
	}
	options.note(LogLevel::Info, std::format("{} possible leftover folders of {} or more", formatCount(found.size()),
		formatBytes(orphanFloor)));
}

// ---- mounted drives --------------------------------------------------------------------------

bool isSkippedDriveFolder(const std::string& name) {
	return name.starts_with(".Trash") || name == "lost+found" || name == "System Volume Information" ||
		name == "$RECYCLE.BIN";
}

void addMountedDrives(ScanResult& results, const SystemCapabilities& capabilities, const ScanOptions& options,
	const fs::path& home) {
	if (capabilities.userMounts.empty()) options.note(LogLevel::Info, "No mounted drives found under /mnt, /media or /run/media");
	for (const auto& mount : capabilities.userMounts) {
		if (options.stopped()) return;
		const auto root = canonicalOrEmpty(mount.path);
		if (root.empty()) continue;
		const auto used = mount.totalBytes > mount.availableBytes ? mount.totalBytes - mount.availableBytes : 0;
		options.note(LogLevel::Info, std::format("Drive {}: {} used of {}", root.string(), formatBytes(used),
			formatBytes(mount.totalBytes)));
		auto& overview = results.emplace_back(root, used, RiskLevel::Safe,
			std::format("{} used of {}, {} free ({})", formatBytes(used), formatBytes(mount.totalBytes),
				formatBytes(mount.availableBytes), mount.filesystem),
			root.parent_path(), false, false, false);
		overview.label = "Drive " + root.string();

		for (const auto& trash : mountTrashLocations(root)) addTrash(results, trash, root.string(), options);

		deep_scan::TreeTally tally(root, 3, options.limits.maxListedDirectories);
		std::vector<Candidate> files;
		std::vector<fs::path> steamLibraries;
		const auto walked = deep_scan::walk(root, options, [&](const Entry& entry) {
			if (entry.depth == 0 && entry.directory && isSkippedDriveFolder(entry.path.filename().string())) return true;
			tally.onEntry(entry);
			if (entry.directory && entry.path.filename() == "steamapps") {
				steamLibraries.push_back(entry.path);
				return true; // handled below
			}
			if (entry.regularFile) {
				if (auto description = classifyFile(entry, options.minSizeBytes)) {
					files.push_back({entry.path, entry.bytes, std::move(*description) + " (on this drive)", {}});
					keepLargest(files, options.limits.maxListedFiles);
				}
			}
			return false;
		});
		tally.finish();
		warnIfIncomplete(options, walked, root, home);
		for (const auto& folder : tally.largest()) {
			results.emplace_back(folder.path, folder.bytes, RiskLevel::Safe, "Folder size",
				folder.path.parent_path(), false, false, false);
		}
		for (const auto& library : steamLibraries) {
			addCacheTree(results, library / "shadercache", "Steam shader cache (this drive)",
				"Compiled graphics shaders; games rebuild them on the next launch", RiskLevel::Safe, options, home);
			addCacheTree(results, library / "compatdata", "Steam compatibility data (this drive)",
				"Wine/Proton prefixes; may contain game saves", RiskLevel::Caution, options, home);
		}
		sortAndTrim(files, options.limits.maxListedFiles);
		for (const auto& file : files) {
			results.emplace_back(file.path, file.bytes, RiskLevel::Caution, file.description,
				file.path.parent_path(), true, false, false);
		}
		options.note(LogLevel::Info, std::format("{}: {} entries looked at, {} files to review",
			root.string(), formatCount(walked.entries), formatCount(files.size())));
	}
}
} // namespace

std::string HomeDeepScanModule::name() const { return "home-deep-scan"; }
std::string HomeDeepScanModule::title() const { return "Deep scan of your home folder"; }
std::string HomeDeepScanModule::summary() const {
	return "Looks for big caches, Trash contents, large or forgotten files, unused project folders and leftovers of removed apps. Nothing is selected for you.";
}
bool HomeDeepScanModule::isAvailable(const SystemCapabilities&) const {
	std::error_code error;
	const auto home = homeDirectory();
	return !home.empty() && fs::is_directory(home, error) && !error;
}
bool HomeDeepScanModule::requiresRoot() const { return false; }
bool HomeDeepScanModule::isDeepScan() const { return true; }

std::expected<ScanResult, Error> HomeDeepScanModule::scan(const ScanOptions& options) const {
	ScanResult results;
	if (!options.deep) return results;
	const auto home = canonicalOrEmpty(homeDirectory());
	if (home.empty()) return std::unexpected(Error{"HOME is not set or does not exist"});

	addDeveloperCaches(results, home, options);
	if (!options.stopped()) addUserCacheOverview(results, home, options);
	if (!options.stopped()) {
		options.note(LogLevel::Info, "Checking the Trash");
		const auto locations = allTrashLocations({});
		for (const auto& location : locations) addTrash(results, location, "your account", options);
	}
	if (!options.stopped()) addHomeOverview(results, home, options);
	if (!options.stopped()) addPossibleOrphans(results, home, options);
	if (!options.stopped() && options.includeMountedDrives) {
		SystemCapabilities detected;
		if (options.capabilities == nullptr) detected = SysProbe::detect();
		addMountedDrives(results, options.capabilities != nullptr ? *options.capabilities : detected, options, home);
	}

	removeDuplicatePaths(results);
	std::ranges::stable_sort(results, [](const ScanItem& left, const ScanItem& right) {
		return left.bytes > right.bytes;
	});
	return results;
}

std::expected<void, Error> HomeDeepScanModule::clean(std::span<const std::filesystem::path> paths,
	const CleanOptions& options) const {
	const auto home = canonicalOrEmpty(homeDirectory());
	if (home.empty()) return std::unexpected(Error{"HOME is not set or does not exist"});
	const auto capabilities = SysProbe::detect();
	const auto trashes = allTrashLocations(capabilities.userMounts);

	return cleanEach(paths, options, [&](const std::filesystem::path& path) -> std::expected<void, std::string> {
		const auto normal = path.lexically_normal();
		// Items in a Trash folder are deleted for good, together with their .trashinfo record.
		for (const auto& trash : trashes) {
			const auto filesDirectory = canonicalOrEmpty(trash.filesDirectory);
			if (filesDirectory.empty() || !isWithinOrEqual(normal, filesDirectory)) continue;
			if (normal == filesDirectory || normal.parent_path() != filesDirectory)
				return std::unexpected("Only the items inside the Trash can be deleted, not the Trash itself: " + path.string());
			if (!SafetyGuard::isSafeToDelete(normal, filesDirectory))
				return std::unexpected("Refused for safety: " + path.string());
			if (options.dryRun) return {};
			std::error_code error;
			fs::remove_all(normal, error);
			if (error) return std::unexpected("Cannot delete " + path.string() + ": " + error.message());
			fs::remove(trash.infoDirectory / (normal.filename().string() + ".trashinfo"), error);
			return {};
		}
		// Everything else goes to the Trash, and only from the home folder or a mounted drive.
		fs::path allowedRoot;
		if (isWithinOrEqual(normal, home) && normal != home) {
			allowedRoot = home;
		} else {
			for (const auto& mount : capabilities.userMounts) {
				if (isWithinOrEqual(normal, mount.path) && normal != mount.path) allowedRoot = mount.path;
			}
		}
		if (allowedRoot.empty() || !SafetyGuard::isSafeToDelete(normal, allowedRoot))
			return std::unexpected("Refused for safety: " + path.string());
		if (options.dryRun) return {};
		return TrashManager::moveToTrash(normal);
	});
}

} // namespace syssweeper
