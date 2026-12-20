#pragma once

#include <atomic>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace syssweeper {

struct SystemCapabilities;

enum class LogLevel { Info, Success, Warning, Error };

// How much work the deep scans are allowed to do. Every directory walk stops once it has
// visited `maxEntries` filesystem entries (0 = no limit) and reports that it was cut short.
enum class ScanScale { Quick, Standard, Large, Exhaustive };

struct ScanLimits {
	std::size_t maxEntries{2'000'000};      // entries visited per directory walk, 0 = unlimited
	std::size_t maxDepth{48};               // deepest directory level that is entered
	std::size_t maxListedFiles{5'000};      // individual file findings kept per walk
	std::size_t maxListedDirectories{1'000}; // directory summaries kept per walk

	[[nodiscard]] static constexpr ScanLimits forScale(ScanScale scale) {
		switch (scale) {
		case ScanScale::Quick: return {300'000, 24, 1'000, 200};
		case ScanScale::Standard: return {2'000'000, 48, 5'000, 1'000};
		case ScanScale::Large: return {10'000'000, 96, 20'000, 5'000};
		case ScanScale::Exhaustive: return {0, 512, 100'000, 20'000};
		}
		return {};
	}
};

[[nodiscard]] constexpr std::string_view scaleName(ScanScale scale) {
	switch (scale) {
	case ScanScale::Quick: return "quick";
	case ScanScale::Standard: return "standard";
	case ScanScale::Large: return "large";
	case ScanScale::Exhaustive: return "exhaustive";
	}
	return "standard";
}

[[nodiscard]] inline std::optional<ScanScale> parseScale(std::string_view text) {
	for (const auto scale : {ScanScale::Quick, ScanScale::Standard, ScanScale::Large,
			ScanScale::Exhaustive}) {
		if (text == scaleName(scale)) return scale;
	}
	return std::nullopt;
}

// Live counters shared between scanning threads and whoever displays progress.
struct ScanStats {
	std::atomic<std::uint64_t> entries{0}; // files, folders and links looked at
	std::atomic<std::uint64_t> files{0};   // regular files looked at
	std::atomic<std::uint64_t> bytes{0};   // total size of the regular files looked at

	void setCurrent(const std::string& module, const std::string& path) {
		const std::scoped_lock lock(mutex_);
		module_ = module;
		path_ = path;
	}
	[[nodiscard]] std::pair<std::string, std::string> current() const {
		const std::scoped_lock lock(mutex_);
		return {module_, path_};
	}

private:
	mutable std::mutex mutex_;
	std::string module_;
	std::string path_;
};

using LogCallback = std::function<void(LogLevel, const std::string& module, const std::string& message)>;

struct ScanOptions {
	bool deep{};
	bool includeMountedDrives{};
	std::uintmax_t minSizeBytes{250ULL * 1024ULL * 1024ULL};
	ScanLimits limits{};
	std::stop_token stopToken{};
	const SystemCapabilities* capabilities{};
	std::shared_ptr<ScanStats> stats{};
	LogCallback log{};
	std::string moduleName{}; // filled in by the Engine for each module

	void note(LogLevel level, const std::string& message) const {
		if (log) log(level, moduleName, message);
	}
	[[nodiscard]] bool stopped() const { return stopToken.stop_requested(); }
};

enum class RiskLevel { Safe, Caution };

struct Error {
	std::string message;
};

struct ScanItem {
	std::filesystem::path path;
	std::uintmax_t bytes{};
	RiskLevel risk{RiskLevel::Safe};
	std::string description;
	std::filesystem::path parentPath;
	bool selectable{true};
	bool checkedByDefault{true};
	bool permanent{false}; // true: cleaning deletes for good, false: item moves to the Trash
	std::string label;     // optional human-readable name; UIs fall back to the file name

	ScanItem() = default;
	ScanItem(std::filesystem::path itemPath, std::uintmax_t itemBytes, RiskLevel itemRisk,
		std::string itemDescription, std::filesystem::path itemParent = {},
		bool itemSelectable = true, bool itemCheckedByDefault = true, bool itemPermanent = false)
		: path(std::move(itemPath)), bytes(itemBytes), risk(itemRisk),
		  description(std::move(itemDescription)), parentPath(std::move(itemParent)),
		  selectable(itemSelectable), checkedByDefault(itemCheckedByDefault),
		  permanent(itemPermanent) {}
};

using ScanResult = std::vector<ScanItem>;

struct CleanEvent {
	std::filesystem::path path;
	bool ok{};
	std::string message;
	std::optional<std::uintmax_t> freed{}; // measured result when it differs from the scanned size
};

struct CleanOptions {
	bool dryRun{true};
	std::stop_token stopToken{};
	std::function<void(const CleanEvent&)> onResult{}; // called once for every requested path

	void report(const std::filesystem::path& path, bool ok, std::string message = {},
		std::optional<std::uintmax_t> freed = std::nullopt) const {
		if (onResult) onResult(CleanEvent{path, ok, std::move(message), freed});
	}
};

class IModule {
public:
	virtual ~IModule() = default;
	[[nodiscard]] virtual std::string name() const = 0;
	[[nodiscard]] virtual std::string title() const { return name(); }   // short label for UIs
	[[nodiscard]] virtual std::string summary() const { return {}; }     // one-sentence explanation
	[[nodiscard]] virtual bool isAvailable(const SystemCapabilities& capabilities) const = 0;
	[[nodiscard]] virtual bool requiresRoot() const = 0;
	[[nodiscard]] virtual bool isDeepScan() const { return false; }
	[[nodiscard]] virtual std::expected<ScanResult, Error> scan(const ScanOptions& options) const = 0;
	// Every requested path is attempted; failures are reported through options.onResult and
	// summarised in the returned error instead of aborting the remaining paths.
	[[nodiscard]] virtual std::expected<void, Error>
	clean(std::span<const std::filesystem::path> paths, const CleanOptions& options) const = 0;

	[[nodiscard]] std::expected<ScanResult, Error> scan() const { return scan(ScanOptions{}); }
	[[nodiscard]] std::expected<void, Error>
	clean(std::span<const std::filesystem::path> paths, bool dryRun) const {
		CleanOptions options;
		options.dryRun = dryRun;
		return clean(paths, options);
	}
};

} // namespace syssweeper
