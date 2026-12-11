#pragma once

#include <expected>
#include <cstdint>
#include <filesystem>
#include <span>
#include <stop_token>
#include <string>
#include <utility>
#include <vector>

namespace syssweeper {

struct SystemCapabilities;

struct ScanOptions {
	bool deep{};
	bool includeMountedDrives{};
	std::uintmax_t minSizeBytes{250ULL * 1024ULL * 1024ULL};
	std::stop_token stopToken{};
	const SystemCapabilities* capabilities{};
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

	ScanItem() = default;
	ScanItem(std::filesystem::path itemPath, std::uintmax_t itemBytes, RiskLevel itemRisk,
		std::string itemDescription, std::filesystem::path itemParent = {},
		bool itemSelectable = true, bool itemCheckedByDefault = true)
		: path(std::move(itemPath)), bytes(itemBytes), risk(itemRisk),
		  description(std::move(itemDescription)), parentPath(std::move(itemParent)),
		  selectable(itemSelectable), checkedByDefault(itemCheckedByDefault) {}
};

using ScanResult = std::vector<ScanItem>;

class IModule {
public:
	virtual ~IModule() = default;
	[[nodiscard]] virtual std::string name() const = 0;
	[[nodiscard]] virtual bool isAvailable(const SystemCapabilities& capabilities) const = 0;
	[[nodiscard]] virtual bool requiresRoot() const = 0;
	[[nodiscard]] virtual std::expected<ScanResult, Error> scan() const = 0;
	[[nodiscard]] virtual std::expected<ScanResult, Error> scan(const ScanOptions&) const {
		return scan();
	}
	[[nodiscard]] virtual std::expected<void, Error>
	clean(std::span<const std::filesystem::path> paths, bool dryRun) const = 0;
};

} // namespace syssweeper