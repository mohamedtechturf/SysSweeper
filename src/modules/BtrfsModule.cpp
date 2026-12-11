#include "modules/BtrfsModule.hpp"

#include "core/SafetyGuard.hpp"
#include "core/SysProbe.hpp"

#include <array>
#include <sys/wait.h>
#include <unistd.h>

namespace syssweeper {
namespace {
const std::array<std::filesystem::path, 2> snapshotRoots{"/.snapshots", "/home/.snapshots"};

int deleteSubvolume(const std::filesystem::path& path) {
    const pid_t child = ::fork();
    if (child == -1) return -1;
    if (child == 0) {
        char* const arguments[]{const_cast<char*>("btrfs"), const_cast<char*>("subvolume"),
            const_cast<char*>("delete"), const_cast<char*>(path.c_str()), nullptr};
        ::execvp(arguments[0], arguments);
        _exit(127);
    }
    int status{};
    if (::waitpid(child, &status, 0) == -1 || !WIFEXITED(status)) return -1;
    return WEXITSTATUS(status);
}

std::uintmax_t logicalSize(const std::filesystem::path& path) {
    std::uintmax_t total = 0;
    std::error_code error;
    for (std::filesystem::recursive_directory_iterator it(
             path, std::filesystem::directory_options::skip_permission_denied, error), end;
         it != end; it.increment(error)) {
        if (error) { error.clear(); continue; }
        if (it->is_regular_file(error) && !error) total += it->file_size(error);
        error.clear();
    }
    return total;
}
}

std::string BtrfsModule::name() const { return "btrfs-snapshots"; }
bool BtrfsModule::isAvailable(const SystemCapabilities& capabilities) const {
    return capabilities.hasBtrfs;
}
bool BtrfsModule::requiresRoot() const { return true; }

std::expected<ScanResult, Error> BtrfsModule::scan() const {
    ScanResult result;
    for (const auto& root : snapshotRoots) {
        std::error_code error;
        if (!std::filesystem::is_directory(root, error) || error || !SysProbe::isBtrfs(root)) continue;
        for (std::filesystem::directory_iterator it(root, error), end; it != end && !error; it.increment(error)) {
            if (it->is_directory(error) && !error) {
                result.push_back({it->path(), logicalSize(it->path()), RiskLevel::Caution,
                                  "Btrfs snapshot logical size; verify backups first"});
            }
            error.clear();
        }
    }
    return result;
}

std::expected<void, Error> BtrfsModule::clean(std::span<const std::filesystem::path> paths,
                                               bool dryRun) const {
    if (::geteuid() != 0) return std::unexpected(Error{"Btrfs snapshot cleanup requires pkexec"});
    for (const auto& path : paths) {
        bool safe = false;
        for (const auto& root : snapshotRoots) {
            if (SafetyGuard::isSafeToDelete(path, root) && SysProbe::isBtrfs(path)) {
                safe = true;
                break;
            }
        }
        if (!safe) return std::unexpected(Error{"SafetyGuard rejected " + path.string()});
        if (!dryRun && deleteSubvolume(path) != 0)
            return std::unexpected(Error{"btrfs could not delete subvolume " + path.string()});
    }
    return {};
}
} // namespace syssweeper