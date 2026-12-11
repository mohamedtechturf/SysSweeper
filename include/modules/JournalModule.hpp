#pragma once

#include "core/IModule.hpp"

namespace syssweeper {

class JournalModule final : public IModule {
public:
	[[nodiscard]] std::string name() const override;
	[[nodiscard]] bool isAvailable(const SystemCapabilities& capabilities) const override;
	[[nodiscard]] bool requiresRoot() const override;
	[[nodiscard]] std::expected<ScanResult, Error> scan() const override;
	[[nodiscard]] std::expected<void, Error>
	clean(std::span<const std::filesystem::path> paths, bool dryRun) const override;
};

} // namespace syssweeper