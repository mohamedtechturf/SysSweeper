#include "core/TrashManager.hpp"

#include "core/PathUtil.hpp"
#include "core/SysProbe.hpp"

#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

namespace syssweeper {
namespace {
std::string urlEncode(const std::string& value) {
	std::ostringstream encoded;
	encoded << std::uppercase << std::hex;
	for (const unsigned char character : value) {
		if ((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || character == '/' || character == '-' ||
			character == '_' || character == '.' || character == '~') {
			encoded << character;
		} else {
			encoded << '%' << std::setw(2) << std::setfill('0') << static_cast<int>(character);
		}
	}
	return encoded.str();
}

// The closest folder of `path` that exists, used to find out which device a Trash would live on.
std::filesystem::path existingAncestor(std::filesystem::path path) {
	std::error_code error;
	while (!path.empty() && !std::filesystem::exists(path, error)) {
		const auto parent = path.parent_path();
		if (parent == path) break;
		path = parent;
	}
	return path;
}
} // namespace

std::filesystem::path TrashManager::homeTrashRoot() {
	if (const char* dataHome = std::getenv("XDG_DATA_HOME"); dataHome != nullptr && *dataHome == '/')
		return std::filesystem::path(dataHome) / "Trash";
	const auto home = homeDirectory();
	return home.empty() ? std::filesystem::path{} : home / ".local/share/Trash";
}

std::expected<void, std::string> TrashManager::moveToTrash(const std::filesystem::path& path) {
	std::filesystem::path trashRoot = homeTrashRoot();
	if (trashRoot.empty()) return std::unexpected("HOME is not set");
	std::error_code error;
	const auto source = std::filesystem::absolute(path, error).lexically_normal();
	if (error) return std::unexpected("Cannot resolve cleanup path: " + error.message());
	const auto sourceStatus = std::filesystem::symlink_status(source, error);
	if (error || !std::filesystem::exists(sourceStatus))
		return std::unexpected("Cleanup path does not exist");

	// Items on another drive go to that drive's own Trash ($topdir/.Trash-$uid), because a rename
	// cannot cross filesystems.
	std::filesystem::path topDirectory;
	struct stat sourceParentInfo {};
	struct stat trashParentInfo {};
	if (::stat(source.parent_path().c_str(), &sourceParentInfo) == 0 &&
		::stat(existingAncestor(trashRoot).c_str(), &trashParentInfo) == 0 &&
		sourceParentInfo.st_dev != trashParentInfo.st_dev) {
		const auto mounts = SysProbe::detect().userMounts;
		const StorageMount* selectedMount = nullptr;
		for (const auto& mount : mounts) {
			if (isWithinOrEqual(source, mount.path) && source != mount.path &&
				(selectedMount == nullptr ||
					mount.path.native().size() > selectedMount->path.native().size()))
				selectedMount = &mount;
		}
		if (selectedMount == nullptr) return std::unexpected("No user Trash is available on this mounted volume");
		topDirectory = selectedMount->path;
		trashRoot = topDirectory / (".Trash-" + std::to_string(::getuid()));
		struct stat trashInfo {};
		if (::lstat(trashRoot.c_str(), &trashInfo) == 0) {
			if (!S_ISDIR(trashInfo.st_mode) || S_ISLNK(trashInfo.st_mode) || trashInfo.st_uid != ::getuid())
				return std::unexpected("Mounted-volume Trash directory is not owned by this user");
		} else {
			std::error_code createError;
			if (!std::filesystem::create_directory(trashRoot, createError) || createError)
				return std::unexpected("Cannot create mounted-volume Trash: " + createError.message());
			std::filesystem::permissions(trashRoot, std::filesystem::perms::owner_all,
				std::filesystem::perm_options::replace, createError);
			if (createError) return std::unexpected("Cannot secure mounted-volume Trash: " + createError.message());
		}
	}
	const auto files = trashRoot / "files";
	const auto info = trashRoot / "info";
	std::filesystem::create_directories(files, error);
	if (error) return std::unexpected("Cannot create Trash directory: " + error.message());
	std::filesystem::create_directories(info, error);
	if (error) return std::unexpected("Cannot create Trash metadata directory: " + error.message());

	const auto nowPoint = std::chrono::system_clock::now();
	const std::string base = source.filename().string() + ".syssweeper-" + std::to_string(::getpid()) +
		"-" + std::to_string(nowPoint.time_since_epoch().count());
	const auto destination = files / base;
	std::filesystem::rename(source, destination, error);
	if (error) return std::unexpected("Cannot move item to Trash: " + error.message());

	// The spec stores absolute paths for the home Trash and paths relative to the drive's top
	// directory for the Trash of another drive.
	const auto recordedPath = topDirectory.empty() ? source : source.lexically_relative(topDirectory);
	std::ofstream metadata(info / (base + ".trashinfo"), std::ios::trunc);
	if (!metadata) {
		std::filesystem::rename(destination, source, error);
		return std::unexpected("Cannot write Trash metadata");
	}
	const auto now = std::chrono::system_clock::to_time_t(nowPoint);
	std::tm localTime{};
	localtime_r(&now, &localTime);
	metadata << "[Trash Info]\nPath=" << urlEncode(recordedPath.string()) << "\nDeletionDate="
			 << std::put_time(&localTime, "%Y-%m-%dT%H:%M:%S") << '\n';
	metadata.flush();
	if (!metadata) {
		metadata.close();
		std::filesystem::remove(info / (base + ".trashinfo"), error);
		std::filesystem::rename(destination, source, error);
		return std::unexpected("Cannot complete Trash metadata");
	}
	return {};
}
} // namespace syssweeper
