#pragma once

#include <filesystem>
#include <vector>

namespace syssweeper {

class SafetyGuard {
public:
	// True when `candidate` is `allowedRoot` or lies inside it (after resolving symlinks) and is
	// not a protected system folder, a protected home folder, or inside a credential folder.
	[[nodiscard]] static bool isSafeToDelete(
		const std::filesystem::path& candidate,
		const std::filesystem::path& allowedRoot);

	// Folders in the home directory that hold keys and credentials (~/.ssh, ~/.gnupg, ...).
	// Scanners never offer anything inside them and isSafeToDelete() refuses them.
	[[nodiscard]] static std::vector<std::filesystem::path> sensitiveHomeRoots();
	[[nodiscard]] static bool isSensitiveHomePath(const std::filesystem::path& candidate);
};

} // namespace syssweeper
