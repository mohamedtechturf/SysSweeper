#pragma once

#include <filesystem>
#include <cstdint>
#include <string>
#include <unordered_set>
#include <vector>

namespace syssweeper {

struct StorageMount {
	std::filesystem::path path;
	std::string source;
	std::string filesystem;
	std::uintmax_t totalBytes{};
	std::uintmax_t availableBytes{};
};

struct SystemCapabilities {
	std::unordered_set<std::string> tools;
	bool hasBtrfs{};
	std::vector<StorageMount> userMounts;

	[[nodiscard]] bool hasTool(const std::string& tool) const {
		return tools.contains(tool);
	}
};

class SysProbe {
public:
	[[nodiscard]] static SystemCapabilities detect();
	[[nodiscard]] static bool executableOnPath(const std::string& name);
	[[nodiscard]] static bool isBtrfs(const std::filesystem::path& path);
};

} // namespace syssweeper