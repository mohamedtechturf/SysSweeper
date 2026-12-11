#include "modules/SteamModule.hpp"

#include "core/SafetyGuard.hpp"
#include "core/TrashManager.hpp"

#include <cstdlib>
#include <set>

namespace syssweeper {
namespace {
std::vector<std::filesystem::path> shaderCaches() {
    std::vector<std::filesystem::path> paths;
    const char* home = std::getenv("HOME");
    if (home == nullptr) return paths;
    const std::filesystem::path homePath(home);
    paths.push_back(homePath / ".local/share/Steam/steamapps/shadercache");
    paths.push_back(homePath / ".steam/steam/steamapps/shadercache");
    return paths;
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

std::string SteamModule::name() const { return "steam-shader-cache"; }
bool SteamModule::isAvailable(const SystemCapabilities&) const {
    std::error_code error;
    for (const auto& path : shaderCaches())
        if (std::filesystem::is_directory(path, error) && !error) return true;
    return false;
}
bool SteamModule::requiresRoot() const { return false; }

std::expected<ScanResult, Error> SteamModule::scan() const {
    ScanResult result;
    std::set<std::filesystem::path> seen;
    for (const auto& path : shaderCaches()) {
        std::error_code error;
        if (!std::filesystem::is_directory(path, error) || error) continue;
        const auto canonical = std::filesystem::canonical(path, error);
        if (!error && seen.insert(canonical).second)
            result.push_back({canonical, sizeOf(canonical), RiskLevel::Safe, "Steam shader cache"});
    }
    return result;
}

std::expected<void, Error> SteamModule::clean(std::span<const std::filesystem::path> paths,
                                               bool dryRun) const {
    for (const auto& path : paths) {
        bool allowed = false;
        for (const auto& cache : shaderCaches()) {
            const auto steamApps = cache.parent_path().parent_path();
            std::error_code error;
            const auto canonicalCache = std::filesystem::canonical(cache, error);
            const auto candidate = std::filesystem::canonical(path, error);
            if (!error && candidate == canonicalCache &&
                SafetyGuard::isSafeToDelete(candidate, steamApps)) {
                allowed = true;
                break;
            }
        }
        if (!allowed) return std::unexpected(Error{"SafetyGuard rejected " + path.string()});
        if (!dryRun) {
            auto moved = TrashManager::moveToTrash(path);
            if (!moved) return std::unexpected(Error{moved.error()});
        }
    }
    return {};
}
} // namespace syssweeper