#include "core/SafetyGuard.hpp"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>

int main() {
    namespace fs = std::filesystem;
    const auto suffix = std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
    const auto root = fs::temp_directory_path() / ("syssweeper-safety-" + suffix);
    const auto home = root / "home";
    const auto cache = home / ".cache/tool";
    const auto outside = root / "outside";
    fs::create_directories(cache);
    fs::create_directories(outside);
    fs::create_directories(home / ".config/app/cache");
    fs::create_directories(home / ".local/share");
    fs::create_directories(home / "Documents");
    std::ofstream(cache / "safe.dat") << "safe";
    std::ofstream(outside / "outside.dat") << "outside";
    fs::create_symlink(outside / "outside.dat", cache / "escape.dat");
    fs::create_symlink(cache / "missing.dat", cache / "broken.dat");
    ::setenv("HOME", home.c_str(), 1);

    const bool targetAccepted = syssweeper::SafetyGuard::isSafeToDelete(cache, cache);
    const bool childAccepted = syssweeper::SafetyGuard::isSafeToDelete(cache / "safe.dat", cache);
    const bool escapeRejected = !syssweeper::SafetyGuard::isSafeToDelete(cache / "escape.dat", cache);
    const bool brokenLinkAccepted = syssweeper::SafetyGuard::isSafeToDelete(cache / "broken.dat", cache);
    const bool homeRejected = !syssweeper::SafetyGuard::isSafeToDelete(home, home);
    const bool configRootRejected = !syssweeper::SafetyGuard::isSafeToDelete(home / ".config", home);
    const bool localShareRootRejected = !syssweeper::SafetyGuard::isSafeToDelete(home / ".local/share", home);
    const bool documentsRootRejected = !syssweeper::SafetyGuard::isSafeToDelete(home / "Documents", home);
    const bool configChildAllowed = syssweeper::SafetyGuard::isSafeToDelete(home / ".config/app/cache", home);
    const bool systemRootRejected = !syssweeper::SafetyGuard::isSafeToDelete("/etc", "/etc");
    fs::remove_all(root);
    return targetAccepted && childAccepted && escapeRejected && brokenLinkAccepted && homeRejected &&
           configRootRejected && localShareRootRejected && documentsRootRejected && configChildAllowed &&
           systemRootRejected ? 0 : 1;
}