#include "modules/FlatpakModule.hpp"

#include "core/SafetyGuard.hpp"
#include "core/SysProbe.hpp"
#include "core/TrashManager.hpp"

#include <cstdlib>

namespace syssweeper {
namespace {
std::filesystem::path flatpakApps() {
    const char* home = std::getenv("HOME");
    return home == nullptr ? std::filesystem::path{} : std::filesystem::path(home) / ".var/app";
}

std::uintmax_t sizeOf(const std::filesystem::path& path) {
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

std::string FlatpakModule::name() const { return "flatpak-cache"; }
bool FlatpakModule::isAvailable(const SystemCapabilities& capabilities) const {
    std::error_code error;
    return capabilities.hasTool("flatpak") && std::filesystem::is_directory(flatpakApps(), error);
}
bool FlatpakModule::requiresRoot() const { return false; }

std::expected<ScanResult, Error> FlatpakModule::scan() const {
    ScanResult result;
    std::error_code error;
    const auto apps = flatpakApps();
    for (std::filesystem::directory_iterator it(apps, error), end; it != end && !error; it.increment(error)) {
        const auto cache = it->path() / "cache";
        if (std::filesystem::is_directory(cache, error) && !error) {
            const auto canonical = std::filesystem::canonical(cache, error);
            if (!error) result.push_back({canonical, sizeOf(canonical), RiskLevel::Safe,
                                          "Flatpak application cache"});
        }
        error.clear();
    }
    return result;
}

std::expected<void, Error> FlatpakModule::clean(std::span<const std::filesystem::path> paths,
                                                  bool dryRun) const {
    const auto apps = flatpakApps();
    for (const auto& path : paths) {
        std::error_code error;
        const auto candidate = std::filesystem::canonical(path, error);
        bool allowed = false;
        for (std::filesystem::directory_iterator it(apps, error), end; it != end && !error; it.increment(error)) {
            const auto appRoot = it->path();
            const auto cache = appRoot / "cache";
            const auto canonicalCache = std::filesystem::canonical(cache, error);
            if (!error && candidate == canonicalCache &&
                SafetyGuard::isSafeToDelete(candidate, appRoot)) {
                allowed = true;
                break;
            }
            error.clear();
        }
        if (!allowed) return std::unexpected(Error{"SafetyGuard rejected " + path.string()});
        if (!dryRun) {
            auto moved = TrashManager::moveToTrash(candidate);
            if (!moved) return std::unexpected(Error{moved.error()});
        }
    }
    return {};
}
} // namespace syssweeper