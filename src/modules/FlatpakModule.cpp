#include "modules/FlatpakModule.hpp"

#include "core/CleanSupport.hpp"
#include "core/DeepScanSupport.hpp"
#include "core/PathUtil.hpp"
#include "core/Report.hpp"
#include "core/SafetyGuard.hpp"
#include "core/SysProbe.hpp"
#include "core/TrashManager.hpp"

#include <format>

namespace syssweeper {
namespace {
std::filesystem::path flatpakApps() {
	const auto home = homeDirectory();
	return home.empty() ? std::filesystem::path{} : home / ".var/app";
}
} // namespace

std::string FlatpakModule::name() const { return "flatpak-cache"; }
std::string FlatpakModule::title() const { return "Flatpak app caches"; }
std::string FlatpakModule::summary() const {
	return "Temporary cache folders of your Flatpak apps (~/.var/app/*/cache). Apps rebuild them when needed.";
}
bool FlatpakModule::isAvailable(const SystemCapabilities& capabilities) const {
	std::error_code error;
	const auto apps = flatpakApps();
	return capabilities.hasTool("flatpak") && !apps.empty() && std::filesystem::is_directory(apps, error);
}
bool FlatpakModule::requiresRoot() const { return false; }

std::expected<ScanResult, Error> FlatpakModule::scan(const ScanOptions& options) const {
	ScanResult results;
	const auto apps = flatpakApps();
	std::error_code error;
	if (apps.empty() || !std::filesystem::is_directory(apps, error)) return results;
	std::uintmax_t total = 0;
	for (std::filesystem::directory_iterator iterator(apps, error), end; !error && iterator != end;
		iterator.increment(error)) {
		if (options.stopped()) break;
		const auto cache = iterator->path() / "cache";
		std::error_code cacheError;
		if (!std::filesystem::is_directory(cache, cacheError) || cacheError) continue;
		const auto size = deep_scan::treeSize(cache, options);
		if (size.bytes == 0) continue;
		total += size.bytes;
		options.note(LogLevel::Info, std::format("  {:>10}  {}", formatBytes(size.bytes),
			iterator->path().filename().string()));
		auto& item = results.emplace_back(cache, size.bytes, RiskLevel::Safe,
			"Flatpak application cache", apps, true, true, false);
		item.label = "Flatpak: " + iterator->path().filename().string();
	}
	options.note(LogLevel::Info, std::format("{} app caches use {}", formatCount(results.size()),
		formatBytesExact(total)));
	return results;
}

std::expected<void, Error> FlatpakModule::clean(std::span<const std::filesystem::path> paths,
	const CleanOptions& options) const {
	std::error_code error;
	const auto apps = std::filesystem::canonical(flatpakApps(), error);
	if (error) return std::unexpected(Error{"No Flatpak app data found"});
	return cleanEach(paths, options, [&](const std::filesystem::path& path) -> std::expected<void, std::string> {
		std::error_code pathError;
		const auto candidate = std::filesystem::canonical(path, pathError);
		if (pathError) return std::unexpected("No longer exists: " + path.string());
		// Only <apps>/<app id>/cache may be removed, never the app's data or config.
		if (candidate.filename() != "cache" || candidate.parent_path().parent_path() != apps ||
			!SafetyGuard::isSafeToDelete(candidate, apps))
			return std::unexpected("Refused for safety (not a Flatpak cache folder): " + path.string());
		if (options.dryRun) return {};
		return TrashManager::moveToTrash(candidate);
	});
}

} // namespace syssweeper
