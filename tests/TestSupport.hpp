#pragma once

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace testing {

inline int failures = 0;

inline void check(bool condition, const char* expression, const char* file, int line) {
	if (condition) return;
	++failures;
	std::cerr << "FAILED " << file << ':' << line << ": " << expression << '\n';
}

#define CHECK(expression) ::testing::check(static_cast<bool>(expression), #expression, __FILE__, __LINE__)

inline int finish(const char* name) {
	if (failures == 0) {
		std::cout << name << ": all checks passed\n";
		return 0;
	}
	std::cerr << name << ": " << failures << " check(s) failed\n";
	return 1;
}

inline std::filesystem::path makeRoot(const std::string& name) {
	const auto stamp = std::to_string(::getpid()) + "-" +
		std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
	auto root = std::filesystem::temp_directory_path() / ("syssweeper-" + name + "-" + stamp);
	std::filesystem::create_directories(root);
	return root;
}

// Random bytes, so the size on disk matches the size even on compressing filesystems.
inline bool writeFile(const std::filesystem::path& path, std::size_t bytes) {
	std::filesystem::create_directories(path.parent_path());
	std::ofstream output(path, std::ios::binary);
	if (!output) return false;
	static std::mt19937_64 generator{12345};
	std::string block(64 * 1024, '\0');
	for (std::size_t written = 0; written < bytes;) {
		for (std::size_t offset = 0; offset + 8 <= block.size(); offset += 8) {
			const auto value = generator();
			block.replace(offset, 8, reinterpret_cast<const char*>(&value), 8);
		}
		const auto chunk = std::min(block.size(), bytes - written);
		output.write(block.data(), static_cast<std::streamsize>(chunk));
		written += chunk;
	}
	return output.good();
}

inline constexpr std::size_t MiB = 1024 * 1024;

// Pretends the file was last read and written `age` ago.
inline bool setAge(const std::filesystem::path& path, std::chrono::hours age) {
	const auto now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
	const auto old = now - std::chrono::duration_cast<std::chrono::seconds>(age).count();
	const timespec timestamps[2]{{old, 0}, {old, 0}};
	return ::utimensat(AT_FDCWD, path.c_str(), timestamps, AT_SYMLINK_NOFOLLOW) == 0;
}

inline bool writeText(const std::filesystem::path& path, const std::string& text) {
	std::filesystem::create_directories(path.parent_path());
	std::ofstream output(path);
	output << text;
	return output.good();
}

} // namespace testing
