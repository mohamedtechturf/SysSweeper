#pragma once

#include <expected>
#include <filesystem>
#include <string>

namespace syssweeper {

class TrashManager {
public:
	// Moves a file or folder into the user's Trash following the freedesktop.org Trash spec.
	[[nodiscard]] static std::expected<void, std::string>
	moveToTrash(const std::filesystem::path& path);

	// $XDG_DATA_HOME/Trash (default ~/.local/share/Trash): where file managers look for it.
	[[nodiscard]] static std::filesystem::path homeTrashRoot();
};

} // namespace syssweeper
