#pragma once

#include "core/IModule.hpp"

namespace syssweeper {

// System-wide leftovers: old temporary files, crash dumps, rotated logs and broken links in
// /usr/local. Needs administrator rights to clean.
class SystemDeepScanModule final : public IModule {
public:
	using IModule::clean;
	using IModule::scan;
	[[nodiscard]] std::string name() const override;
	[[nodiscard]] std::string title() const override;
	[[nodiscard]] std::string summary() const override;
	[[nodiscard]] bool isAvailable(const SystemCapabilities& capabilities) const override;
	[[nodiscard]] bool requiresRoot() const override;
	[[nodiscard]] bool isDeepScan() const override;
	[[nodiscard]] std::expected<ScanResult, Error> scan(const ScanOptions& options) const override;
	[[nodiscard]] std::expected<void, Error> clean(std::span<const std::filesystem::path> paths,
		const CleanOptions& options) const override;
};

} // namespace syssweeper
