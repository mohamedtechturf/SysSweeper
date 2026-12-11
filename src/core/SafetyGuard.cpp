#include "core/SafetyGuard.hpp"

#include <array>
#include <cstdlib>
#include <system_error>
#include <string_view>

namespace syssweeper {
namespace {
bool isWithin(const std::filesystem::path& child, const std::filesystem::path& parent) {
    auto childPart = child.begin();
    for (auto parentPart = parent.begin(); parentPart != parent.end(); ++parentPart, ++childPart) {
        if (childPart == child.end() || *childPart != *parentPart) return false;
    }
    return true;
}
}

bool SafetyGuard::isSafeToDelete(const std::filesystem::path& candidate,
                                const std::filesystem::path& allowedRoot) {
    std::error_code error;
    const auto canonicalRoot = std::filesystem::canonical(allowedRoot, error);
    if (error || canonicalRoot.empty() || canonicalRoot == canonicalRoot.root_path()) return false;

    const auto absoluteCandidate = std::filesystem::absolute(candidate, error).lexically_normal();
    if (error || absoluteCandidate.filename().empty()) return false;
    const auto canonicalParent = std::filesystem::canonical(absoluteCandidate.parent_path(), error);
    if (error) return false;
    const auto entryPath = canonicalParent / absoluteCandidate.filename();
    if (!isWithin(entryPath, canonicalRoot)) return false;

    const auto status = std::filesystem::symlink_status(absoluteCandidate, error);
    if (error) return false;
    if (std::filesystem::is_symlink(status)) {
        const auto target = std::filesystem::canonical(absoluteCandidate, error);
        if (!error && !isWithin(target, canonicalRoot)) return false;
        if (error) {
            error.clear();
            const auto danglingPath = std::filesystem::weakly_canonical(absoluteCandidate, error);
            if (error || !isWithin(danglingPath, canonicalRoot)) return false;
        }
    } else {
        const auto canonicalCandidate = std::filesystem::canonical(absoluteCandidate, error);
        if (error || !isWithin(canonicalCandidate, canonicalRoot)) return false;
    }

    constexpr std::array<std::string_view, 6> protectedRoots{
        "/", "/boot", "/etc", "/usr", "/var", "/home"};
    for (const auto& root : protectedRoots) {
        const std::filesystem::path protectedPath(root);
        if (entryPath == protectedPath) return false;
    }
    if (const char* home = std::getenv("HOME")) {
        const auto canonicalHome = std::filesystem::weakly_canonical(home, error);
        if (!error) {
            if (entryPath == canonicalHome) return false;
            constexpr std::array<std::string_view, 3> protectedHomePaths{
                ".config", ".local/share", "Documents"};
            for (const auto relative : protectedHomePaths) {
                if (entryPath == canonicalHome / relative) return false;
            }
        }
    }
    return true;
}
} // namespace syssweeper