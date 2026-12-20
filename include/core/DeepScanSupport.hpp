#pragma once

#include "core/IModule.hpp"
#include "core/PathUtil.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <functional>
#include <sys/stat.h>
#include <vector>

namespace syssweeper::deep_scan {

struct Entry {
	std::filesystem::path path;
	std::uintmax_t bytes{};  // space a regular file really occupies (sparse files count what they use)
	std::time_t accessed{};
	std::time_t modified{};
	std::size_t depth{};     // 0 for the direct children of the walk root
	bool directory{};
	bool regularFile{};
	bool symlink{};
	bool brokenSymlink{};
};

struct WalkResult {
	std::size_t entries{};
	std::uintmax_t bytes{};
	bool truncated{};     // stopped early because the entry limit was reached
	bool depthLimited{};  // some folders were not entered because they are too deep
	bool stopped{};       // stopped early because the scan was aborted
};

// Returns true to skip the children of a directory entry.
using EntryCallback = std::function<bool(const Entry&)>;

bool deviceId(const std::filesystem::path& path, dev_t& device);

// Depth-first walk that never follows symlinks and never crosses into another filesystem.
// Honors options.stopToken, options.limits and feeds options.stats while it runs.
WalkResult walk(const std::filesystem::path& root, const ScanOptions& options,
	const EntryCallback& callback);

struct TreeSize {
	std::uintmax_t bytes{};
	std::size_t files{};
	bool truncated{};
};
// Total size of everything under `root` (or of `root` itself when it is a file).
TreeSize treeSize(const std::filesystem::path& root, const ScanOptions& options);

// For modules that list files themselves instead of using walk(): keeps the live counters honest.
inline void countFile(const ScanOptions& options, std::uintmax_t bytes) {
	if (options.stats == nullptr) return;
	options.stats->entries.fetch_add(1, std::memory_order_relaxed);
	options.stats->files.fetch_add(1, std::memory_order_relaxed);
	options.stats->bytes.fetch_add(bytes, std::memory_order_relaxed);
}

inline bool olderThan(std::time_t timestamp, std::chrono::hours age) {
	if (timestamp <= 0) return false;
	const auto now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
	return now - timestamp >= std::chrono::duration_cast<std::chrono::seconds>(age).count();
}

// A file counts as untouched only if neither reading nor writing happened recently.
inline std::time_t lastTouched(const Entry& entry) { return std::max(entry.accessed, entry.modified); }

struct DirectoryTotal {
	std::filesystem::path path;
	std::size_t depth{}; // 1 for the folders directly under the walk root
	std::uintmax_t bytes{};
};

// Adds up folder sizes while walking, using one counter per open folder instead of updating
// every ancestor of every file. Feed it every entry of a walk, in walk order.
class TreeTally {
public:
	TreeTally(std::filesystem::path root, std::size_t reportDepth, std::size_t keepLargest)
		: reportDepth_(reportDepth), keep_(std::max<std::size_t>(keepLargest, 1)) {
		levels_.push_back(Level{std::move(root), 0, 0});
	}

	void onEntry(const Entry& entry) {
		const std::size_t open = entry.depth + 1;
		while (levels_.size() > open) closeTop();
		while (levels_.size() < open) levels_.push_back(Level{{}, levels_.size(), 0});
		if (entry.regularFile) levels_.back().bytes += entry.bytes;
		else if (entry.directory) levels_.push_back(Level{entry.path, entry.depth + 1, 0});
	}

	// Adds bytes to the folder that was opened last (use right after onEntry() of that folder).
	void addToCurrent(std::uintmax_t bytes) { levels_.back().bytes += bytes; }

	void finish() {
		while (levels_.size() > 1) closeTop();
		total_ = levels_.front().bytes;
	}

	[[nodiscard]] std::uintmax_t total() const { return total_; }

	// Largest folders no deeper than reportDepth, biggest first.
	[[nodiscard]] std::vector<DirectoryTotal> largest() {
		auto result = std::move(closed_);
		closed_.clear();
		std::ranges::sort(result, [](const auto& left, const auto& right) {
			return left.bytes > right.bytes;
		});
		if (result.size() > keep_) result.resize(keep_);
		return result;
	}

private:
	struct Level {
		std::filesystem::path path;
		std::size_t depth{};
		std::uintmax_t bytes{};
	};

	void closeTop() {
		Level level = std::move(levels_.back());
		levels_.pop_back();
		levels_.back().bytes += level.bytes;
		if (level.depth <= reportDepth_ && level.bytes != 0 && !level.path.empty()) {
			closed_.push_back(DirectoryTotal{std::move(level.path), level.depth, level.bytes});
			if (closed_.size() > keep_ * 4 + 1024) prune();
		}
	}

	void prune() {
		std::ranges::nth_element(closed_, closed_.begin() + static_cast<std::ptrdiff_t>(keep_),
			[](const auto& left, const auto& right) { return left.bytes > right.bytes; });
		closed_.resize(keep_);
	}

	std::vector<Level> levels_;
	std::vector<DirectoryTotal> closed_;
	std::size_t reportDepth_;
	std::size_t keep_;
	std::uintmax_t total_{};
};

} // namespace syssweeper::deep_scan
