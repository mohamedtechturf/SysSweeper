#pragma once

#include "core/IModule.hpp"
#include "core/SysProbe.hpp"

#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace syssweeper {

class Engine {
public:
	Engine();
	[[nodiscard]] const SystemCapabilities& capabilities() const { return capabilities_; }
	[[nodiscard]] std::vector<const IModule*> availableModules() const;
	[[nodiscard]] std::vector<std::pair<std::string, std::expected<ScanResult, Error>>>
	scan() const;
	[[nodiscard]] std::vector<std::pair<std::string, std::expected<ScanResult, Error>>>
	scan(const ScanOptions& options) const;
	[[nodiscard]] std::vector<std::pair<std::string, std::expected<ScanResult, Error>>>
	scan(const ScanOptions& options, std::string_view moduleFilter) const;
	[[nodiscard]] const IModule* findModule(const std::string& name) const;

private:
	SystemCapabilities capabilities_;
	std::vector<std::unique_ptr<IModule>> modules_;
};

} // namespace syssweeper