#pragma once

#include "core/IModule.hpp"

#include <filesystem>
#include <string>
#include <vector>

namespace syssweeper {

class RulesModule final : public IModule {
public:
	explicit RulesModule(std::vector<std::filesystem::path> ruleDirectories = {});
	[[nodiscard]] std::string name() const override;
	[[nodiscard]] bool isAvailable(const SystemCapabilities&) const override;
	[[nodiscard]] bool requiresRoot() const override;
	[[nodiscard]] std::expected<ScanResult, Error> scan() const override;
	[[nodiscard]] std::expected<void, Error>
	clean(std::span<const std::filesystem::path> paths, bool dryRun) const override;

private:
	std::vector<std::filesystem::path> ruleDirectories_;
};

} // namespace syssweeper