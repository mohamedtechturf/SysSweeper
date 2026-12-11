#pragma once

#include <filesystem>

namespace syssweeper {

class SafetyGuard {
public:
	[[nodiscard]] static bool isSafeToDelete(
		const std::filesystem::path& candidate,
		const std::filesystem::path& allowedRoot);
};

} // namespace syssweeper