#include "modules/JournalModule.hpp"

#include "core/SafetyGuard.hpp"
#include "core/SysProbe.hpp"

#include <sys/wait.h>
#include <unistd.h>

namespace syssweeper {
namespace {
const std::array<std::filesystem::path, 2> journalRoots{
    "/var/log/journal", "/run/log/journal"};

int vacuumJournal() {
    const pid_t child = ::fork();
    if (child == -1) return -1;
    if (child == 0) {
        char* const arguments[]{const_cast<char*>("journalctl"), const_cast<char*>("--rotate"),
            const_cast<char*>("--vacuum-size=500M"), nullptr};
        ::execvp(arguments[0], arguments);
        _exit(127);
    }
    int status{};
    if (::waitpid(child, &status, 0) == -1 || !WIFEXITED(status)) return -1;
    return WEXITSTATUS(status);
}
}

std::string JournalModule::name() const { return "systemd-journal"; }
bool JournalModule::isAvailable(const SystemCapabilities& capabilities) const {
    return capabilities.hasTool("journalctl");
}
bool JournalModule::requiresRoot() const { return true; }

std::expected<ScanResult, Error> JournalModule::scan() const {
    ScanResult result;
    for (const auto& root : journalRoots) {
        std::error_code error;
        if (!std::filesystem::is_directory(root, error) || error) continue;
        for (std::filesystem::recursive_directory_iterator it(
                 root, std::filesystem::directory_options::skip_permission_denied, error), end;
             it != end; it.increment(error)) {
            if (error) { error.clear(); continue; }
            if (it->is_regular_file(error) && !error && it->path().extension() == ".journal") {
                const auto bytes = it->file_size(error);
                if (!error) result.push_back({it->path(), bytes, RiskLevel::Caution,
                                              "Journal data; vacuum retains the newest 500 MiB"});
            }
            error.clear();
        }
    }
    return result;
}

std::expected<void, Error> JournalModule::clean(std::span<const std::filesystem::path> paths,
                                                  bool dryRun) const {
    for (const auto& path : paths) {
        bool safe = false;
        for (const auto& root : journalRoots) {
            if (SafetyGuard::isSafeToDelete(path, root)) { safe = true; break; }
        }
        if (!safe) return std::unexpected(Error{"SafetyGuard rejected " + path.string()});
    }
    if (paths.empty() || dryRun) return {};
    if (::geteuid() != 0) return std::unexpected(Error{"Journal cleanup requires pkexec"});
    if (vacuumJournal() != 0) return std::unexpected(Error{"journalctl vacuum failed"});
    return {};
}
} // namespace syssweeper