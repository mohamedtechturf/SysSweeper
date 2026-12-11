#include "modules/RulesModule.hpp"

#include "core/SafetyGuard.hpp"
#include "core/TrashManager.hpp"

#include <nlohmann/json.hpp>

#include <cstdlib>
#include <fstream>
#include <set>

namespace syssweeper {
namespace {
using Json = nlohmann::json;
struct Rule {
    std::string name;
    std::filesystem::path path;
    RiskLevel risk{RiskLevel::Safe};
    std::string description;
};

std::vector<std::filesystem::path> defaultDirectories() {
    std::vector<std::filesystem::path> directories;
    if (const char* home = std::getenv("HOME"))
        directories.emplace_back(std::filesystem::path(home) / ".config/syssweeper/rules");
    directories.emplace_back(SYSSWEEPER_BUILTIN_RULES_DIR);
    directories.emplace_back(SYSSWEEPER_RULES_DIR);
    directories.emplace_back("/usr/share/syssweeper/rules");
    return directories;
}

std::filesystem::path expandPath(std::string value) {
    if (const char* home = std::getenv("HOME")) {
        if (value == "~") value = home;
        else if (value.starts_with("~/")) value = std::string(home) + value.substr(1);
        constexpr std::string_view token = "${HOME}";
        if (const auto position = value.find(token); position != std::string::npos)
            value.replace(position, token.size(), home);
        constexpr std::string_view plainToken = "$HOME";
        if (const auto position = value.find(plainToken); position != std::string::npos)
            value.replace(position, plainToken.size(), home);
    }
    return value;
}

std::vector<Rule> readRules(const std::vector<std::filesystem::path>& directories) {
    std::vector<Rule> rules;
    std::set<std::filesystem::path> seenFiles;
    for (const auto& directory : directories) {
        std::error_code error;
        if (!std::filesystem::is_directory(directory, error)) continue;
        for (const auto& entry : std::filesystem::directory_iterator(directory, error)) {
            if (error) break;
            if (!entry.is_regular_file() || entry.path().extension() != ".json" ||
                !seenFiles.insert(entry.path().lexically_normal()).second) continue;
            try {
                std::ifstream input(entry.path());
                const Json document = Json::parse(input);
                for (const auto& item : document.at("rules")) {
                    const auto risk = item.value("risk", std::string("safe"));
                    rules.push_back({item.value("name", entry.path().stem().string()),
                                     expandPath(item.at("path").get<std::string>()),
                                     risk == "caution" ? RiskLevel::Caution : RiskLevel::Safe,
                                     item.value("description", std::string{})});
                }
            } catch (const std::exception&) {
                continue;
            }
        }
    }
    return rules;
}

std::uintmax_t directorySize(const std::filesystem::path& path) {
    std::uintmax_t total = 0;
    std::error_code error;
    if (std::filesystem::is_regular_file(path, error)) {
        const auto size = std::filesystem::file_size(path, error);
        return error ? 0 : size;
    }
    for (std::filesystem::recursive_directory_iterator it(
             path, std::filesystem::directory_options::skip_permission_denied, error), end;
         it != end; it.increment(error)) {
        if (error) { error.clear(); continue; }
        if (it->is_regular_file(error) && !error) total += it->file_size(error);
        error.clear();
    }
    return total;
}
}

RulesModule::RulesModule(std::vector<std::filesystem::path> ruleDirectories)
    : ruleDirectories_(ruleDirectories.empty() ? defaultDirectories() : std::move(ruleDirectories)) {}

std::string RulesModule::name() const { return "rules"; }
bool RulesModule::isAvailable(const SystemCapabilities&) const { return !readRules(ruleDirectories_).empty(); }
bool RulesModule::requiresRoot() const { return false; }

std::expected<ScanResult, Error> RulesModule::scan() const {
    ScanResult results;
    for (const auto& rule : readRules(ruleDirectories_)) {
        std::error_code error;
        if (!std::filesystem::exists(rule.path, error) || error) continue;
        const auto canonical = std::filesystem::canonical(rule.path, error);
        if (error || canonical == canonical.root_path()) continue;
        results.push_back({canonical, directorySize(canonical), rule.risk, rule.description});
    }
    return results;
}

std::expected<void, Error> RulesModule::clean(std::span<const std::filesystem::path> paths,
                                               bool dryRun) const {
    const auto rules = readRules(ruleDirectories_);
    for (const auto& path : paths) {
        bool allowed = false;
        for (const auto& rule : rules) {
            std::error_code error;
            const auto root = std::filesystem::canonical(rule.path, error);
            const auto candidate = std::filesystem::canonical(path, error);
            if (!error && candidate == root && SafetyGuard::isSafeToDelete(candidate, root)) {
                allowed = true;
                break;
            }
        }
        if (!allowed) return std::unexpected(Error{"SafetyGuard rejected " + path.string()});
        if (dryRun) continue;
        auto moved = TrashManager::moveToTrash(path);
        if (!moved) return std::unexpected(Error{moved.error()});
    }
    return {};
}
} // namespace syssweeper