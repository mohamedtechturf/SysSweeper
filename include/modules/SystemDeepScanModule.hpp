#pragma once

#include "core/IModule.hpp"

namespace syssweeper {

class SystemDeepScanModule final : public IModule {
public:
	[[nodiscard]] std::string name() const override;
	[[nodiscard]] bool isAvailable(const SystemCapabilities&) const override;
	[[nodiscard]] bool requiresRoot() const override;
	[[nodiscard]] std::expected<ScanResult, Error> scan() const override;
	[[nodiscard]] std::expected<ScanResult, Error> scan(const ScanOptions& options) const override;
	[[nodiscard]] std::expected<void, Error>
	clean(std::span<const std::filesystem::path> paths, bool dryRun) const override;
};

} // namespace syssweeper