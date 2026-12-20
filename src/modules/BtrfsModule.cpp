#include "modules/BtrfsModule.hpp"

#include "core/CleanSupport.hpp"
#include "core/DeepScanSupport.hpp"
#include "core/Process.hpp"
#include "core/Report.hpp"
#include "core/SafetyGuard.hpp"
#include "core/SysProbe.hpp"

#include <algorithm>
#include <array>
#include <format>
#include <sys/stat.h>
#include <unistd.h>

namespace syssweeper {
namespace {
const std::array<std::filesystem::path, 2> snapshotRoots{"/.snapshots", "/home/.snapshots"};
constexpr ino_t btrfsSubvolumeInode = 256; // the root directory of every Btrfs subvolume

bool isSubvolume(const std::filesystem::path& path) {
	struct stat info {};
	return ::lstat(path.c_str(), &info) == 0 && S_ISDIR(info.st_mode) &&
		info.st_ino == btrfsSubvolumeInode && SysProbe::isBtrfs(path);
}

std::string trimmed(std::string text) {
	while (!text.empty() && (text.back() == '\n' || text.back() == '\r' || text.back() == ' ')) text.pop_back();
	return text;
}
} // namespace

std::string BtrfsModule::name() const { return "btrfs-snapshots"; }
std::string BtrfsModule::title() const { return "Btrfs snapshots"; }
std::string BtrfsModule::summary() const {
	return "Old filesystem snapshots (for example from Snapper) in /.snapshots. Deleting one cannot be undone. Needs admin rights.";
}
bool BtrfsModule::isAvailable(const SystemCapabilities& capabilities) const { return capabilities.hasBtrfs; }
bool BtrfsModule::requiresRoot() const { return true; }

std::expected<ScanResult, Error> BtrfsModule::scan(const ScanOptions& options) const {
	ScanResult results;
	for (const auto& root : snapshotRoots) {
		std::error_code error;
		if (!std::filesystem::is_directory(root, error) || !SysProbe::isBtrfs(root)) continue;
		if (::access(root.c_str(), R_OK | X_OK) != 0) {
			options.note(LogLevel::Warning, root.string() + " is not readable without administrator rights");
			continue;
		}
		for (std::filesystem::directory_iterator iterator(root, error), end; !error && iterator != end;
			iterator.increment(error)) {
			if (options.stopped()) return results;
			std::error_code entryError;
			if (!iterator->is_directory(entryError) || entryError || iterator->is_symlink(entryError)) continue;
			options.note(LogLevel::Info, "Measuring snapshot " + iterator->path().filename().string());
			const auto size = deep_scan::treeSize(iterator->path(), options);
			auto& item = results.emplace_back(iterator->path(), size.bytes, RiskLevel::Caution,
				"Btrfs snapshot. Size is the logical size; the space really freed is usually much smaller",
				root, true, false, true);
			item.label = "Snapshot " + iterator->path().filename().string();
		}
	}
	return results;
}

std::expected<void, Error> BtrfsModule::clean(std::span<const std::filesystem::path> paths,
	const CleanOptions& options) const {
	if (!options.dryRun && ::geteuid() != 0)
		return std::unexpected(Error{"Deleting snapshots needs administrator rights"});
	return cleanEach(paths, options, [&](const std::filesystem::path& path) -> std::expected<void, std::string> {
		const auto root = std::ranges::find_if(snapshotRoots, [&path](const std::filesystem::path& candidate) {
			return path.lexically_normal() != candidate && SafetyGuard::isSafeToDelete(path, candidate);
		});
		if (root == snapshotRoots.end() || !SysProbe::isBtrfs(*root))
			return std::unexpected("Refused for safety (not a snapshot folder): " + path.string());
		// Snapper keeps a snapshot as <root>/<number>/snapshot plus an info.xml; plain layouts make
		// the snapshot folder itself the subvolume.
		const auto snapperSubvolume = path / "snapshot";
		const bool snapperLayout = isSubvolume(snapperSubvolume);
		if (!snapperLayout && !isSubvolume(path)) return std::unexpected("Not a Btrfs snapshot: " + path.string());
		if (options.dryRun) return {};
		const auto target = snapperLayout ? snapperSubvolume : path;
		const auto result = runProcess({"btrfs", "subvolume", "delete", target.string()}, ProcessOutput::CaptureAll);
		if (!result.started) return std::unexpected("Could not start btrfs");
		if (result.exitCode != 0) return std::unexpected("btrfs failed: " + trimmed(result.output));
		if (snapperLayout) { // remove the now empty snapshot folder and its metadata file
			std::error_code error;
			std::filesystem::remove(path / "info.xml", error);
			std::filesystem::remove(path, error);
		}
		return {};
	});
}

} // namespace syssweeper
