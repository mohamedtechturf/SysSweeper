#pragma once

#include <expected>
#include <filesystem>
#include <string>

namespace syssweeper {

class TrashManager {
public:
	[[nodiscard]] static std::expected<void, std::string>
	moveToTrash(const std::filesystem::path& path);
};

} // namespace syssweeper