#pragma once

#include "core/IModule.hpp"
#include "core/Report.hpp"
#include "core/SysProbe.hpp"

#include <chrono>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace syssweeper {

struct ModuleReport {
	std::string name;
	std::string title;
	std::expected<ScanResult, Error> result;
	std::chrono::milliseconds elapsed{};
	bool cancelled{};
};

struct ModuleCleanReport {
	std::vector<CleanItemResult> items; // one entry per path the module handled
	std::chrono::milliseconds elapsed{};
	std::string error;                  // non-empty when something failed or was stopped
};

class Engine {
public:
	Engine();
	// Adds a module after the built-in ones (used by tests and extensions).
	void addModule(std::unique_ptr<IModule> module);

	[[nodiscard]] const SystemCapabilities& capabilities() const { return capabilities_; }
	[[nodiscard]] std::vector<const IModule*> availableModules() const;
	[[nodiscard]] const IModule* findModule(const std::string& name) const;

	// Scans the named modules (all available modules when `moduleNames` is empty) in parallel.
	// Progress is reported through options.log and options.stats while the scan runs.
	[[nodiscard]] std::vector<ModuleReport> scan(const ScanOptions& options,
		std::span<const std::string> moduleNames = {}) const;

	// Cleans exactly `items` with `module`, one at a time, reporting every outcome through
	// options.onResult and logging nothing itself. Sizes come from the scanned items.
	[[nodiscard]] ModuleCleanReport clean(const IModule& module, std::span<const ScanItem* const> items,
		const CleanOptions& options) const;

private:
	SystemCapabilities capabilities_;
	std::vector<std::unique_ptr<IModule>> modules_;
};

} // namespace syssweeper
