#pragma once

#include "core/IModule.hpp"

#include <vector>

namespace syssweeper {

// Cleans the folders and files listed in JSON rule files (see rules/ and the README).
class RulesModule final : public IModule {
public:
	explicit RulesModule(std::vector<std::filesystem::path> ruleDirectories = {});
	using IModule::clean;
	using IModule::scan;
	[[nodiscard]] std::string name() const override;
	[[nodiscard]] std::string title() const override;
	[[nodiscard]] std::string summary() const override;
	[[nodiscard]] bool isAvailable(const SystemCapabilities& capabilities) const override;
	[[nodiscard]] bool requiresRoot() const override;
	[[nodiscard]] std::expected<ScanResult, Error> scan(const ScanOptions& options) const override;
	[[nodiscard]] std::expected<void, Error> clean(std::span<const std::filesystem::path> paths,
		const CleanOptions& options) const override;

private:
	std::vector<std::filesystem::path> ruleDirectories_;
};

} // namespace syssweeper
