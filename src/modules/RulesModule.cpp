#include "modules/RulesModule.hpp"

#include "core/CleanSupport.hpp"
#include "core/DeepScanSupport.hpp"
#include "core/PathUtil.hpp"
#include "core/Report.hpp"
#include "core/SafetyGuard.hpp"
#include "core/TrashManager.hpp"

#include <algorithm>
#include <format>
#include <fstream>
#include <nlohmann/json.hpp>
#include <set>

namespace syssweeper {
namespace {
struct Rule {
	std::string name;
	std::filesystem::path path;
	RiskLevel risk{RiskLevel::Safe};
	std::string description;
};

std::vector<std::filesystem::path> defaultRuleDirectories() {
	std::vector<std::filesystem::path> directories;
	if (const char* config = std::getenv("XDG_CONFIG_HOME"); config != nullptr && *config != '\0') {
		directories.emplace_back(std::filesystem::path(config) / "syssweeper/rules");
	} else if (const auto home = homeDirectory(); !home.empty()) {
		directories.emplace_back(home / ".config/syssweeper/rules");
	}
#ifdef SYSSWEEPER_BUILTIN_RULES_DIR
	directories.emplace_back(SYSSWEEPER_BUILTIN_RULES_DIR);
#endif
	// <prefix>/bin/syssweeper finds <prefix>/share/syssweeper/rules wherever it was installed.
	std::error_code exeError;
	if (const auto exe = std::filesystem::read_symlink("/proc/self/exe", exeError); !exeError)
		directories.emplace_back(exe.parent_path().parent_path() / "share/syssweeper/rules");
#ifdef SYSSWEEPER_RULES_DIR
	directories.emplace_back(SYSSWEEPER_RULES_DIR);
#endif
	directories.emplace_back("/usr/share/syssweeper/rules");
	return directories;
}

// Replaces ${HOME}, $HOME and a leading ~ so rule files do not have to hard-code a user name.
// Without a home folder such a rule has no meaning (it would turn into a path at the top of the
// filesystem), so it is dropped.
std::optional<std::filesystem::path> expandPath(std::string value) {
	const auto home = homeDirectory().string();
	const bool usesHome = value.find("$HOME") != std::string::npos || value.find("${HOME}") != std::string::npos ||
		value == "~" || value.starts_with("~/");
	if (usesHome && home.empty()) return std::nullopt;
	for (const std::string_view token : {"${HOME}", "$HOME"}) {
		for (std::size_t position = value.find(token); position != std::string::npos;
			position = value.find(token, position + home.size())) {
			value.replace(position, token.size(), home);
		}
	}
	if (value == "~" || value.starts_with("~/")) value.replace(0, 1, home);
	return std::filesystem::path(value).lexically_normal();
}

std::optional<Rule> parseRule(const nlohmann::json& item) {
	try {
		if (!item.is_object() || !item.contains("path") || !item["path"].is_string()) return std::nullopt;
		Rule rule;
		const auto expanded = expandPath(item["path"].get<std::string>());
		if (!expanded) return std::nullopt;
		rule.path = *expanded;
		// A relative or empty path would be resolved against the current directory: never trust it.
		if (rule.path.empty() || !rule.path.is_absolute() || rule.path == rule.path.root_path()) return std::nullopt;
		const auto home = homeDirectory();
		if (!home.empty() && rule.path == home.lexically_normal()) return std::nullopt;
		rule.name = item.value("name", rule.path.filename().string());
		rule.description = item.value("description", std::string{});
		rule.risk = item.value("risk", std::string{"safe"}) == "caution" ? RiskLevel::Caution : RiskLevel::Safe;
		if (rule.description.empty()) rule.description = rule.name;
		return rule;
	} catch (const nlohmann::json::exception&) {
		return std::nullopt; // one malformed rule must not hide the others
	}
}

std::vector<Rule> readRules(const std::vector<std::filesystem::path>& configuredDirectories) {
	std::vector<Rule> rules;
	std::set<std::filesystem::path> seenFiles;
	std::set<std::filesystem::path> seenTargets;
	const auto directories = configuredDirectories.empty() ? defaultRuleDirectories() : configuredDirectories;
	for (const auto& directory : directories) {
		std::error_code error;
		std::vector<std::filesystem::path> files;
		for (std::filesystem::directory_iterator iterator(directory, error), end; !error && iterator != end;
			iterator.increment(error)) {
			std::error_code entryError;
			if (iterator->is_regular_file(entryError) && !entryError && iterator->path().extension() == ".json")
				files.push_back(iterator->path());
		}
		std::ranges::sort(files);
		for (const auto& file : files) {
			std::error_code canonicalError;
			const auto key = std::filesystem::weakly_canonical(file, canonicalError);
			if (!seenFiles.insert(canonicalError ? file.lexically_normal() : key).second) continue;
			std::ifstream stream(file);
			const auto document = nlohmann::json::parse(stream, nullptr, false);
			if (document.is_discarded() || !document.is_object() || !document.contains("rules") ||
				!document["rules"].is_array()) continue;
			for (const auto& item : document["rules"]) {
				auto rule = parseRule(item);
				// The same target listed twice (user rule plus bundled rule) is offered once.
				if (rule && seenTargets.insert(rule->path).second) rules.push_back(std::move(*rule));
			}
		}
	}
	return rules;
}
} // namespace

RulesModule::RulesModule(std::vector<std::filesystem::path> ruleDirectories)
	: ruleDirectories_(std::move(ruleDirectories)) {}

std::string RulesModule::name() const { return "rules"; }
std::string RulesModule::title() const { return "Known caches and temporary data"; }
std::string RulesModule::summary() const {
	return "Browser, developer-tool and application caches from the rule files. Fast, and safe to start with.";
}
bool RulesModule::isAvailable(const SystemCapabilities&) const { return !readRules(ruleDirectories_).empty(); }
bool RulesModule::requiresRoot() const { return false; }

std::expected<ScanResult, Error> RulesModule::scan(const ScanOptions& options) const {
	const auto rules = readRules(ruleDirectories_);
	options.note(LogLevel::Info, std::format("Checking {} known locations", formatCount(rules.size())));
	ScanResult results;
	std::set<std::filesystem::path> seen;
	for (const auto& rule : rules) {
		if (options.stopped()) break;
		std::error_code error;
		const auto canonical = std::filesystem::canonical(rule.path, error);
		if (error || canonical == canonical.root_path()) continue; // not present on this computer
		if (!seen.insert(canonical).second) continue;
		const auto size = deep_scan::treeSize(canonical, options);
		if (size.bytes == 0) continue; // nothing to reclaim
		options.note(LogLevel::Info, std::format("  {:>10}  {}", formatBytes(size.bytes), rule.name));
		auto& item = results.emplace_back(canonical, size.bytes, rule.risk, rule.description,
			canonical.parent_path(), true, rule.risk == RiskLevel::Safe, false);
		item.label = rule.name;
	}
	return results;
}

std::expected<void, Error> RulesModule::clean(std::span<const std::filesystem::path> paths,
	const CleanOptions& options) const {
	std::vector<std::filesystem::path> roots;
	for (const auto& rule : readRules(ruleDirectories_)) {
		std::error_code error;
		if (auto canonical = std::filesystem::canonical(rule.path, error); !error) roots.push_back(std::move(canonical));
	}
	return cleanEach(paths, options, [&](const std::filesystem::path& path) -> std::expected<void, std::string> {
		std::error_code error;
		const auto candidate = std::filesystem::canonical(path, error);
		if (error) return std::unexpected("No longer exists: " + path.string());
		if (std::ranges::find(roots, candidate) == roots.end() ||
			!SafetyGuard::isSafeToDelete(candidate, candidate))
			return std::unexpected("Refused for safety (not one of the known locations): " + path.string());
		if (options.dryRun) return {};
		return TrashManager::moveToTrash(candidate);
	});
}

} // namespace syssweeper
