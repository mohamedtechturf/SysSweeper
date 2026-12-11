#include "core/TrashManager.hpp"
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
}

std::expected<void, std::string> TrashManager::moveToTrash(const std::filesystem::path& path) {
    const char* homeValue = std::getenv("HOME");
    if (homeValue == nullptr || *homeValue == '\0') return std::unexpected("HOME is not set");
    std::error_code error;
    const auto source = std::filesystem::absolute(path, error).lexically_normal();
    if (error) return std::unexpected("Cannot resolve cleanup path: " + error.message());
    const auto sourceStatus = std::filesystem::symlink_status(source, error);
    if (error || !std::filesystem::exists(sourceStatus))
        return std::unexpected("Cleanup path does not exist");

    std::filesystem::path trashRoot = std::filesystem::path(homeValue) / ".local/share/Trash";
    struct stat sourceParentInfo {};
    struct stat homeInfo {};
    if (::stat(source.parent_path().c_str(), &sourceParentInfo) == 0 &&
        ::stat(homeValue, &homeInfo) == 0 && sourceParentInfo.st_dev != homeInfo.st_dev) {
        const auto mounts = SysProbe::detect().userMounts;
        const StorageMount* selectedMount = nullptr;
        for (const auto& mount : mounts) {
            const auto relative = source.lexically_relative(mount.path);
            if (!relative.empty() && *relative.begin() != ".." &&
                (selectedMount == nullptr || mount.path.native().size() > selectedMount->path.native().size()))
                selectedMount = &mount;
        }
        if (selectedMount == nullptr) return std::unexpected("No user Trash is available on this mounted volume");
        trashRoot = selectedMount->path / (".Trash-" + std::to_string(::getuid()));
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

    const auto stamp = std::chrono::system_clock::now().time_since_epoch().count();
    const std::string base = source.filename().string() + ".syssweeper-" +
                             std::to_string(::getpid()) + "-" + std::to_string(stamp);
    const auto destination = files / base;
    std::filesystem::rename(source, destination, error);
    if (error) return std::unexpected("Cannot move item to Trash: " + error.message());

    std::ofstream metadata(info / (base + ".trashinfo"), std::ios::trunc);
    if (!metadata) {
        std::filesystem::rename(destination, source, error);
        return std::unexpected("Cannot write Trash metadata");
    }
    const auto now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    std::tm localTime{};
    localtime_r(&now, &localTime);
    metadata << "[Trash Info]\nPath=" << urlEncode(source.string()) << "\nDeletionDate="
             << std::put_time(&localTime, "%Y-%m-%dT%H:%M:%S") << '\n';
    if (!metadata) {
        metadata.close();
        std::filesystem::remove(info / (base + ".trashinfo"), error);
        std::filesystem::rename(destination, source, error);
        return std::unexpected("Cannot complete Trash metadata");
    }
    return {};
}
} // namespace syssweeper