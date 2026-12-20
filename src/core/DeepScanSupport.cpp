#include "core/DeepScanSupport.hpp"

#include <unordered_set>

namespace syssweeper::deep_scan {
namespace {
constexpr std::uint64_t statsFlushInterval = 256;
constexpr std::uint64_t currentPathInterval = 2048;

// Sparse and compressed files report a large apparent size but occupy little space.
std::uintmax_t occupiedBytes(const struct stat& info) {
	const auto apparent = static_cast<std::uintmax_t>(info.st_size);
	const auto allocated = static_cast<std::uintmax_t>(info.st_blocks) * 512U;
	return std::min(apparent, allocated);
}

class StatsBatch {
public:
	explicit StatsBatch(const ScanOptions& options) : options_(options) {}
	~StatsBatch() { flush(); }
	StatsBatch(const StatsBatch&) = delete;
	StatsBatch& operator=(const StatsBatch&) = delete;

	void add(const std::filesystem::path& path, bool regular, std::uintmax_t bytes) {
		++entries_;
		if (regular) {
			++files_;
			bytes_ += bytes;
		}
		++sinceFlush_;
		if (options_.stats == nullptr) return;
		if (sinceFlush_ >= statsFlushInterval) flush();
		if (++sinceCurrent_ >= currentPathInterval) {
			sinceCurrent_ = 0;
			options_.stats->setCurrent(options_.moduleName, path.string());
		}
	}

	void flush() {
		if (options_.stats != nullptr) {
			options_.stats->entries.fetch_add(entries_, std::memory_order_relaxed);
			options_.stats->files.fetch_add(files_, std::memory_order_relaxed);
			options_.stats->bytes.fetch_add(bytes_, std::memory_order_relaxed);
		}
		entries_ = files_ = bytes_ = 0;
		sinceFlush_ = 0;
	}

private:
	const ScanOptions& options_;
	std::uint64_t entries_{};
	std::uint64_t files_{};
	std::uint64_t bytes_{};
	std::uint64_t sinceFlush_{};
	std::uint64_t sinceCurrent_{};
};
} // namespace

bool deviceId(const std::filesystem::path& path, dev_t& device) {
	struct stat info {};
	if (::lstat(path.c_str(), &info) != 0) return false;
	device = info.st_dev;
	return true;
}

WalkResult walk(const std::filesystem::path& root, const ScanOptions& options,
	const EntryCallback& callback) {
	WalkResult result;
	dev_t rootDevice{};
	if (!deviceId(root, rootDevice)) return result;

	std::error_code error;
	std::filesystem::recursive_directory_iterator iterator(
		root, std::filesystem::directory_options::skip_permission_denied, error);
	if (error) return result;
	const std::filesystem::recursive_directory_iterator end;
	const std::size_t maxEntries = options.limits.maxEntries;
	const std::size_t maxDepth = options.limits.maxDepth;
	std::unordered_set<ino_t> seenHardLinks;
	StatsBatch stats(options);

	const auto advance = [&iterator, &error] {
		iterator.increment(error);
		if (error) error.clear();
	};

	while (iterator != end) {
		if (options.stopped()) {
			result.stopped = true;
			break;
		}
		if (maxEntries != 0 && result.entries >= maxEntries) {
			result.truncated = true;
			break;
		}
		const std::filesystem::path& path = iterator->path();
		const auto depth = static_cast<std::size_t>(iterator.depth());
		struct stat info {};
		if (::lstat(path.c_str(), &info) != 0) {
			iterator.disable_recursion_pending();
			advance();
			continue;
		}
		const bool isDirectory = S_ISDIR(info.st_mode);
		if (info.st_dev != rootDevice) { // another filesystem: neither look at it nor enter it
			if (isDirectory) iterator.disable_recursion_pending();
			advance();
			continue;
		}
		const bool isRegular = S_ISREG(info.st_mode);
		const bool isSymlink = S_ISLNK(info.st_mode);
		bool isBrokenSymlink = false;
		if (isSymlink) {
			std::error_code existsError;
			isBrokenSymlink = !std::filesystem::exists(path, existsError) && !existsError;
			iterator.disable_recursion_pending();
		}
		std::uintmax_t bytes = 0;
		if (isRegular) {
			bytes = occupiedBytes(info);
			if (info.st_nlink > 1 && !seenHardLinks.insert(info.st_ino).second) bytes = 0; // count once
		}

		const Entry entry{path, bytes, info.st_atim.tv_sec, info.st_mtim.tv_sec, depth,
			isDirectory, isRegular, isSymlink, isBrokenSymlink};
		const bool skipChildren = callback(entry);
		++result.entries;
		result.bytes += bytes;
		stats.add(path, isRegular, bytes);
		if (isDirectory) {
			if (skipChildren) {
				iterator.disable_recursion_pending();
			} else if (maxDepth != 0 && depth >= maxDepth) {
				iterator.disable_recursion_pending();
				result.depthLimited = true;
			}
		}
		advance();
	}
	return result;
}

TreeSize treeSize(const std::filesystem::path& root, const ScanOptions& options) {
	TreeSize size;
	struct stat info {};
	if (::lstat(root.c_str(), &info) != 0) return size;
	if (!S_ISDIR(info.st_mode)) {
		if (S_ISREG(info.st_mode)) {
			size.bytes = occupiedBytes(info);
			size.files = 1;
		}
		return size;
	}
	const auto walked = walk(root, options, [&size](const Entry& entry) {
		if (entry.regularFile) {
			size.bytes += entry.bytes;
			++size.files;
		}
		return false;
	});
	size.truncated = walked.truncated;
	return size;
}

} // namespace syssweeper::deep_scan
