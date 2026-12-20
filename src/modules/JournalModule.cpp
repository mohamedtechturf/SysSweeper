#include "modules/JournalModule.hpp"

#include "core/CleanSupport.hpp"
#include "core/DeepScanSupport.hpp"
#include "core/Process.hpp"
#include "core/Report.hpp"
#include "core/SafetyGuard.hpp"
#include "core/SysProbe.hpp"

#include <algorithm>
#include <array>
#include <format>
#include <unistd.h>

namespace syssweeper {
namespace {
constexpr std::uintmax_t keepBytes = 500ULL * 1024ULL * 1024ULL; // what "--vacuum-size=500M" keeps
const std::array<std::filesystem::path, 2> journalRoots{"/var/log/journal", "/run/log/journal"};

bool isJournalFile(const std::filesystem::path& path) {
	const auto extension = path.extension();
	return extension == ".journal" || extension == ".journal~";
}

std::uintmax_t journalBytes(const std::filesystem::path& root, const ScanOptions& options) {
	std::uintmax_t total = 0;
	deep_scan::walk(root, options, [&total](const deep_scan::Entry& entry) {
		if (entry.regularFile && isJournalFile(entry.path)) total += entry.bytes;
		return false;
	});
	return total;
}

std::string trimmed(std::string text) {
	while (!text.empty() && (text.back() == '\n' || text.back() == '\r' || text.back() == ' ')) text.pop_back();
	return text;
}
} // namespace

std::string JournalModule::name() const { return "systemd-journal"; }
std::string JournalModule::title() const { return "System logs (systemd journal)"; }
std::string JournalModule::summary() const {
	return "Archived system logs. Cleaning keeps the newest 500 MiB and removes older entries. Needs admin rights.";
}
bool JournalModule::isAvailable(const SystemCapabilities& capabilities) const {
	return capabilities.hasTool("journalctl");
}
bool JournalModule::requiresRoot() const { return true; }

std::expected<ScanResult, Error> JournalModule::scan(const ScanOptions& options) const {
	ScanResult results;
	for (const auto& root : journalRoots) {
		if (options.stopped()) break;
		std::error_code error;
		if (!std::filesystem::is_directory(root, error)) continue;
		if (::access(root.c_str(), R_OK | X_OK) != 0) {
			options.note(LogLevel::Warning, root.string() + " is not readable without administrator rights");
			continue;
		}
		const auto total = journalBytes(root, options);
		options.note(LogLevel::Info, std::format("{}: logs use {}, cleaning keeps {}", root.string(),
			formatBytes(total), formatBytes(keepBytes)));
		if (total <= keepBytes) continue;
		const bool saved = root == journalRoots.front();
		auto& item = results.emplace_back(root, total - keepBytes, RiskLevel::Caution,
			std::format("Logs use {}; cleaning trims the oldest archived entries down to {}",
				formatBytes(total), formatBytes(keepBytes)),
			root.parent_path(), true, false, true);
		item.label = saved ? "System journal (saved logs)" : "System journal (since boot)";
	}
	return results;
}

std::expected<void, Error> JournalModule::clean(std::span<const std::filesystem::path> paths,
	const CleanOptions& options) const {
	if (!options.dryRun && ::geteuid() != 0)
		return std::unexpected(Error{"Cleaning the journal needs administrator rights"});
	return cleanEach(paths, options, [&](const std::filesystem::path& path,
		std::optional<std::uintmax_t>& freed) -> std::expected<void, std::string> {
		const auto root = std::ranges::find(journalRoots, path.lexically_normal());
		if (root == journalRoots.end() || !SafetyGuard::isSafeToDelete(path, *root))
			return std::unexpected("Refused for safety (not a journal folder): " + path.string());
		if (options.dryRun) return {};
		const ScanOptions measure;
		const auto before = journalBytes(*root, measure);
		const auto result = runProcess({"journalctl", "--rotate", "--vacuum-size=500M"}, ProcessOutput::CaptureAll);
		if (!result.started) return std::unexpected("Could not start journalctl");
		if (result.exitCode != 0)
			return std::unexpected("journalctl failed: " + trimmed(result.output));
		const auto after = journalBytes(*root, measure);
		freed = before > after ? before - after : 0; // what vacuuming really removed
		return {};
	});
}

} // namespace syssweeper
