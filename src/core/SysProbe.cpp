#include "core/SysProbe.hpp"

#include <array>
#include <cstdlib>
#include <fstream>
#include <ranges>
#include <sstream>
#include <string_view>
#include <utility>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <unistd.h>

namespace syssweeper {
namespace {
constexpr long btrfsMagic = 0x9123683E;
constexpr std::array knownTools{
    "pacman", "paru", "yay", "apt", "dnf", "zypper", "flatpak", "snap",
    "nix-collect-garbage", "journalctl", "btrfs"};

bool isExecutable(const std::filesystem::path& path) {
    std::error_code error;
    return std::filesystem::is_regular_file(path, error) && !error &&
           ::access(path.c_str(), X_OK) == 0;
}

std::string decodeMountField(std::string value) {
    for (const auto& [encoded, decoded] : std::array<std::pair<std::string_view, char>, 4>{{
        {"\\040", ' '}, {"\\011", '\t'}, {"\\012", '\n'}, {"\\134", '\\'}}}) {
        std::size_t position = 0;
        while ((position = value.find(encoded, position)) != std::string::npos) {
            value.replace(position, encoded.size(), 1, decoded);
            ++position;
        }
    }
    return value;
}

bool isWithin(const std::filesystem::path& path, const std::filesystem::path& parent) {
    auto pathPart = path.begin();
    for (auto parentPart = parent.begin(); parentPart != parent.end(); ++parentPart, ++pathPart) {
        if (pathPart == path.end() || *pathPart != *parentPart) return false;
    }
    return true;
}

bool isVirtualFilesystem(const std::string& filesystem) {
    constexpr std::array virtualFilesystems{"autofs", "cgroup", "cgroup2", "devpts", "devtmpfs",
        "fusectl", "mqueue", "overlay", "proc", "pstore", "securityfs", "sysfs", "tmpfs"};
    return std::ranges::find(virtualFilesystems, filesystem) != virtualFilesystems.end();
}
}

bool SysProbe::executableOnPath(const std::string& name) {
    if (name.empty()) return false;
    const char* pathValue = std::getenv("PATH");
    if (pathValue == nullptr) return false;
    std::stringstream paths(pathValue);
    std::string directory;
    while (std::getline(paths, directory, ':')) {
        if (directory.empty()) directory = ".";
        if (isExecutable(std::filesystem::path(directory) / name)) return true;
    }
    return false;
}

bool SysProbe::isBtrfs(const std::filesystem::path& path) {
    struct statfs info {};
    return ::statfs(path.c_str(), &info) == 0 && info.f_type == btrfsMagic;
}

SystemCapabilities SysProbe::detect() {
    SystemCapabilities capabilities;
    const std::array<std::filesystem::path, 4> locations{
        "/usr/bin", "/bin", "/usr/local/bin", "/run/current-system/sw/bin"};
    for (const char* tool : knownTools) {
        bool found = executableOnPath(tool);
        for (const auto& location : locations) {
            if (isExecutable(location / tool)) {
                found = true;
                break;
            }
        }
        if (found) capabilities.tools.emplace(tool);
    }

    std::ifstream mounts("/proc/self/mounts");
    std::string device;
    std::string mountPoint;
    std::string filesystem;
    std::string options;
    struct stat rootInfo {};
    const bool hasRootInfo = ::stat("/", &rootInfo) == 0;
    std::filesystem::path homePath;
    if (const char* home = std::getenv("HOME")) homePath = std::filesystem::path(home).lexically_normal();
    while (mounts >> device >> mountPoint >> filesystem >> options) {
        std::string remainder;
        std::getline(mounts, remainder);
        const auto decodedPath = std::filesystem::path(decodeMountField(mountPoint)).lexically_normal();
        if (filesystem == "btrfs" || isBtrfs(decodedPath)) capabilities.hasBtrfs = true;
        if (decodedPath == "/" || decodedPath == "/home" || isVirtualFilesystem(filesystem)) continue;

        const bool mountedInHome = !homePath.empty() && isWithin(decodedPath, homePath) && decodedPath != homePath;
        const bool conventionalUserMount = isWithin(decodedPath, "/mnt") ||
            isWithin(decodedPath, "/media") || isWithin(decodedPath, "/run/media");
        if (!mountedInHome && !conventionalUserMount) continue;

        struct stat mountInfo {};
        struct statvfs storageInfo {};
        if (::stat(decodedPath.c_str(), &mountInfo) != 0 ||
            ::statvfs(decodedPath.c_str(), &storageInfo) != 0) continue;
        if (hasRootInfo && mountInfo.st_dev == rootInfo.st_dev && !conventionalUserMount) continue;
        StorageMount mount;
        mount.path = decodedPath;
        mount.source = decodeMountField(device);
        mount.filesystem = filesystem;
        mount.totalBytes = static_cast<std::uintmax_t>(storageInfo.f_blocks) * storageInfo.f_frsize;
        mount.availableBytes = static_cast<std::uintmax_t>(storageInfo.f_bavail) * storageInfo.f_frsize;
        capabilities.userMounts.push_back(std::move(mount));
    }
    return capabilities;
}
} // namespace syssweeper