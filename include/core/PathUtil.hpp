#pragma once

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <string>

namespace syssweeper {

// True when `path` is `root` itself or lies inside it. Compares whole path components, so
// "/data/cache2" is not inside "/data/cache".
[[nodiscard]] inline bool isWithinOrEqual(const std::filesystem::path& path,
	const std::filesystem::path& root) {
	auto pathPart = path.begin();
	for (auto rootPart = root.begin(); rootPart != root.end(); ++rootPart, ++pathPart) {
		if (pathPart == path.end() || *pathPart != *rootPart) return false;
	}
	return true;
}

[[nodiscard]] inline std::filesystem::path homeDirectory() {
	const char* home = std::getenv("HOME");
	return home == nullptr || *home == '\0' ? std::filesystem::path{} : std::filesystem::path(home);
}

// "/home/me/.cache/x" -> "~/.cache/x"; paths outside the home folder are returned unchanged.
[[nodiscard]] inline std::string displayPath(const std::filesystem::path& path) {
	const auto home = homeDirectory();
	if (home.empty() || !isWithinOrEqual(path, home)) return path.string();
	const auto relative = path.lexically_relative(home);
	return relative == "." ? std::string("~") : "~/" + relative.string();
}

[[nodiscard]] inline std::string toLower(std::string value) {
	std::ranges::transform(value, value.begin(), [](unsigned char ch) {
		return static_cast<char>(std::tolower(ch));
	});
	return value;
}

} // namespace syssweeper
