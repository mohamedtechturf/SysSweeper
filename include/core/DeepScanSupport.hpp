#pragma once

#include <filesystem>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <functional>
#include <stop_token>
#include <sys/stat.h>
#include <system_error>
#include <vector>

namespace syssweeper::deep_scan {

struct Entry {
	std::filesystem::path path;
	std::filesystem::path parent;
	std::uintmax_t bytes{};
	std::time_t accessed{};
	std::time_t modified{};
	std::size_t depth{};
	bool directory{};
	bool regularFile{};
	bool symlink{};
	bool brokenSymlink{};
};

inline bool within(const std::filesystem::path& path, const std::filesystem::path& root) {
	auto pathPart = path.begin();
	for (auto rootPart = root.begin(); rootPart != root.end(); ++rootPart, ++pathPart) {
		if (pathPart == path.end() || *pathPart != *rootPart) return false;
	}
	return true;
}

inline bool deviceId(const std::filesystem::path& path, dev_t& device) {
	struct stat info {};
	if (::lstat(path.c_str(), &info) != 0) return false;
	device = info.st_dev;
	return true;
}

template <typename Callback>
void walk(const std::filesystem::path& root, std::stop_token stopToken, Callback&& callback,
		std::size_t maxDepth = 64, std::size_t maxEntries = 500000) {
	dev_t rootDevice{};
	if (!deviceId(root, rootDevice)) return;
	std::error_code error;
	std::filesystem::recursive_directory_iterator iterator(
		root, std::filesystem::directory_options::skip_permission_denied, error);
	const std::filesystem::recursive_directory_iterator end;
	std::size_t visited = 0;
	while (iterator != end && !stopToken.stop_requested() && visited < maxEntries) {
		const auto path = iterator->path();
		const auto depth = static_cast<std::size_t>(iterator.depth());
		struct stat info {};
		if (::lstat(path.c_str(), &info) != 0) {
			iterator.disable_recursion_pending();
			iterator.increment(error);
			if (error) error.clear();
			continue;
		}
		const bool isDirectory = S_ISDIR(info.st_mode);
		if (info.st_dev != rootDevice) {
			if (isDirectory) iterator.disable_recursion_pending();
			iterator.increment(error);
			if (error) error.clear();
			continue;
		}
		const bool isSymlink = S_ISLNK(info.st_mode);
		bool isBrokenSymlink = false;
		if (isSymlink) {
			std::error_code existsError;
			isBrokenSymlink = !std::filesystem::exists(path, existsError) && !existsError;
			iterator.disable_recursion_pending();
		}
		Entry entry{path, path.parent_path(),
			S_ISREG(info.st_mode) ? static_cast<std::uintmax_t>(info.st_size) : 0,
			info.st_atim.tv_sec, info.st_mtim.tv_sec, depth, isDirectory,
			S_ISREG(info.st_mode), isSymlink, isBrokenSymlink};
		const bool skipChildren = callback(entry);
		if (isDirectory && (skipChildren || depth >= maxDepth)) iterator.disable_recursion_pending();
		++visited;
		iterator.increment(error);
		if (error) error.clear();
	}
}

inline bool olderThan(std::time_t timestamp, std::chrono::hours age) {
	if (timestamp <= 0) return false;
	const auto now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
	return now - timestamp >= std::chrono::duration_cast<std::chrono::seconds>(age).count();
}

} // namespace syssweeper::deep_scan