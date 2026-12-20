#include "modules/SteamModule.hpp"

#include "core/CleanSupport.hpp"
#include "core/DeepScanSupport.hpp"
#include "core/PathUtil.hpp"
#include "core/Report.hpp"
#include "core/SafetyGuard.hpp"
#include "core/TrashManager.hpp"

#include <algorithm>
#include <format>

namespace syssweeper {
namespace {
// Native Steam and the Flatpak build keep the same layout in different places.
std::vector<std::filesystem::path> shaderCaches() {
	const auto home = homeDirectory();
	if (home.empty()) return {};
	const std::vector<std::filesystem::path> candidates{
		home / ".local/share/Steam/steamapps/shadercache",
		home / ".steam/steam/steamapps/shadercache",
		home / ".var/app/com.valvesoftware.Steam/.local/share/Steam/steamapps/shadercache",
		home / ".var/app/com.valvesoftware.Steam/data/Steam/steamapps/shadercache"};
	std::vector<std::filesystem::path> caches;
	for (const auto& candidate : candidates) {
		std::error_code error;
		auto canonical = std::filesystem::canonical(candidate, error);
		if (!error && std::filesystem::is_directory(canonical, error) &&
			std::ranges::find(caches, canonical) == caches.end())
			caches.push_back(std::move(canonical));
	}
	return caches;
}
} // namespace

std::string SteamModule::name() const { return "steam-shader-cache"; }
std::string SteamModule::title() const { return "Steam shader cache"; }
std::string SteamModule::summary() const {
	return "Compiled graphics shaders Steam saves per game. Games rebuild them on the next launch.";
}
bool SteamModule::isAvailable(const SystemCapabilities&) const { return !shaderCaches().empty(); }
bool SteamModule::requiresRoot() const { return false; }

std::expected<ScanResult, Error> SteamModule::scan(const ScanOptions& options) const {
	ScanResult results;
	for (const auto& cache : shaderCaches()) {
		if (options.stopped()) break;
		const auto size = deep_scan::treeSize(cache, options);
		if (size.bytes == 0) continue;
		options.note(LogLevel::Info, std::format("  {:>10}  {}", formatBytes(size.bytes), cache.string()));
		auto& item = results.emplace_back(cache, size.bytes, RiskLevel::Safe,
			"Steam shader cache; rebuilt when games launch", cache.parent_path(), true, true, false);
		item.label = "Steam shader cache";
	}
	return results;
}

std::expected<void, Error> SteamModule::clean(std::span<const std::filesystem::path> paths,
	const CleanOptions& options) const {
	const auto caches = shaderCaches();
	return cleanEach(paths, options, [&](const std::filesystem::path& path) -> std::expected<void, std::string> {
		std::error_code error;
		const auto candidate = std::filesystem::canonical(path, error);
		if (error) return std::unexpected("No longer exists: " + path.string());
		if (std::ranges::find(caches, candidate) == caches.end() ||
			!SafetyGuard::isSafeToDelete(candidate, candidate.parent_path()))
			return std::unexpected("Refused for safety (not a Steam shader cache): " + path.string());
		if (options.dryRun) return {};
		return TrashManager::moveToTrash(candidate);
	});
}

} // namespace syssweeper
