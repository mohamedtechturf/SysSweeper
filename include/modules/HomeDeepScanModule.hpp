#pragma once

#include "core/IModule.hpp"

namespace syssweeper {

// Looks through your home folder (and, optionally, mounted drives) for things worth reviewing:
// developer and application caches, items already in the Trash, large or forgotten files,
// inactive project dependencies, leftover data of uninstalled apps and broken links.
class HomeDeepScanModule final : public IModule {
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
