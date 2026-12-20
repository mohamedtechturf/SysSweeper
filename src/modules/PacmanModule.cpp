#include "modules/PacmanModule.hpp"

#include "core/CleanSupport.hpp"
#include "core/DeepScanSupport.hpp"
#include "core/Report.hpp"
#include "core/SafetyGuard.hpp"
#include "core/SysProbe.hpp"

#include <algorithm>
#include <format>
#include <fstream>
#include <unistd.h>

namespace syssweeper {
namespace {
// Pacman's package cache folders: the CacheDir lines of /etc/pacman.conf, or its default.
std::vector<std::filesystem::path> cacheDirectories() {
	std::vector<std::filesystem::path> directories;
	std::ifstream configuration("/etc/pacman.conf");
	std::string line;
	while (std::getline(configuration, line)) {
		const auto comment = line.find('#');
		if (comment != std::string::npos) line.erase(comment);
		const auto equals = line.find('=');
		if (equals == std::string::npos) continue;
		auto key = line.substr(0, equals);
		auto value = line.substr(equals + 1);
		const auto trim = [](std::string& text) {
			const auto first = text.find_first_not_of(" \t\r");
			const auto last = text.find_last_not_of(" \t\r");
			text = first == std::string::npos ? std::string{} : text.substr(first, last - first + 1);
		};
		trim(key);
		trim(value);
		if (key == "CacheDir" && !value.empty() && value.front() == '/') directories.emplace_back(value);
	}
	if (directories.empty()) directories.emplace_back("/var/cache/pacman/pkg");
	std::vector<std::filesystem::path> resolved;
	for (const auto& directory : directories) {
		std::error_code error;
		auto canonical = std::filesystem::canonical(directory, error);
		if (!error && std::ranges::find(resolved, canonical) == resolved.end()) resolved.push_back(std::move(canonical));
	}
	return resolved;
}
} // namespace

std::string PacmanModule::name() const { return "pacman-cache"; }
std::string PacmanModule::title() const { return "Pacman package cache"; }
std::string PacmanModule::summary() const {
	return "Package files pacman downloaded earlier. Removing them frees space but you can no longer downgrade offline. Needs admin rights to clean.";
}
bool PacmanModule::isAvailable(const SystemCapabilities& capabilities) const {
	return capabilities.hasTool("pacman");
}
bool PacmanModule::requiresRoot() const { return true; }

std::expected<ScanResult, Error> PacmanModule::scan(const ScanOptions& options) const {
	ScanResult results;
	std::uintmax_t total = 0;
	for (const auto& cache : cacheDirectories()) {
		options.note(LogLevel::Info, "Reading " + cache.string());
		std::error_code error;
		for (std::filesystem::directory_iterator iterator(cache, error), end; !error && iterator != end;
			iterator.increment(error)) {
			if (options.stopped()) return results;
			std::error_code entryError;
			if (!iterator->is_regular_file(entryError) || entryError) continue;
			const auto bytes = iterator->file_size(entryError);
			if (entryError) continue;
			deep_scan::countFile(options, bytes);
			total += bytes;
			auto& item = results.emplace_back(iterator->path(), bytes, RiskLevel::Caution,
				"Package archive; removing it disables offline downgrades", cache, true, false, true);
			item.label = iterator->path().filename().string();
		}
	}
	options.note(LogLevel::Info, std::format("{} package files use {}", formatCount(results.size()),
		formatBytesExact(total)));
	return results;
}

std::expected<void, Error> PacmanModule::clean(std::span<const std::filesystem::path> paths,
	const CleanOptions& options) const {
	if (!options.dryRun && ::geteuid() != 0)
		return std::unexpected(Error{"Cleaning the pacman cache needs administrator rights"});
	const auto roots = cacheDirectories();
	return cleanEach(paths, options, [&](const std::filesystem::path& path) -> std::expected<void, std::string> {
		const auto root = std::ranges::find_if(roots, [&path](const std::filesystem::path& candidate) {
			return path != candidate && SafetyGuard::isSafeToDelete(path, candidate);
		});
		if (root == roots.end()) return std::unexpected("Refused for safety (outside the pacman cache): " + path.string());
		std::error_code error;
		const auto status = std::filesystem::symlink_status(path, error);
		if (error || !std::filesystem::is_regular_file(status))
			return std::unexpected("Not a package file: " + path.string());
		if (options.dryRun) return {};
		if (!std::filesystem::remove(path, error) || error)
			return std::unexpected("Cannot delete " + path.string() + ": " + error.message());
		return {};
	});
}

} // namespace syssweeper
