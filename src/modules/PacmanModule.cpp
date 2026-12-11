#include "modules/PacmanModule.hpp"

#include "core/SafetyGuard.hpp"
#include "core/SysProbe.hpp"

#include <cstdlib>
#include <unistd.h>

namespace syssweeper {
namespace {
const std::filesystem::path cachePath{"/var/cache/pacman/pkg"};
}

std::string PacmanModule::name() const { return "pacman-cache"; }
bool PacmanModule::isAvailable(const SystemCapabilities& capabilities) const {
    return capabilities.hasTool("pacman");
}
bool PacmanModule::requiresRoot() const { return true; }

std::expected<ScanResult, Error> PacmanModule::scan() const {
    ScanResult result;
    std::error_code error;
    if (!std::filesystem::is_directory(cachePath, error) || error) return result;
    for (std::filesystem::directory_iterator it(cachePath, error), end; it != end && !error; it.increment(error)) {
        if (it->is_regular_file(error) && !error) {
            const auto bytes = it->file_size(error);
            if (!error) result.push_back({it->path(), bytes, RiskLevel::Caution,
                                          "Package archive; removal disables local downgrade recovery"});
        }
        error.clear();
    }
    return result;
}

std::expected<void, Error> PacmanModule::clean(std::span<const std::filesystem::path> paths,
                                                bool dryRun) const {
    if (::geteuid() != 0) return std::unexpected(Error{"Pacman cache cleaning requires pkexec"});
    for (const auto& path : paths) {
        if (!SafetyGuard::isSafeToDelete(path, cachePath))
            return std::unexpected(Error{"SafetyGuard rejected " + path.string()});
        if (dryRun) continue;
        std::error_code error;
        std::filesystem::remove_all(path, error);
        if (error) return std::unexpected(Error{"Cannot remove " + path.string() + ": " + error.message()});
    }
    return {};
}
} // namespace syssweeper