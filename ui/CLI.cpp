#include "ui/CLI.hpp"

#include "core/Engine.hpp"

#include <CLI/CLI.hpp>
#include <nlohmann/json.hpp>

#include <iostream>
#include <print>
#include <ranges>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace syssweeper {
namespace {
int requestPrivilege(const std::string& moduleName, bool includeCaution,
                     const std::vector<std::filesystem::path>& paths,
                     std::uint64_t minSizeMB, bool deep, bool includeMounted) {
    const pid_t child = ::fork();
    if (child == -1) {
        std::cerr << "Unable to start pkexec\n";
        return 1;
    }
    if (child == 0) {
        const auto minSizeArgument = std::to_string(minSizeMB);
        std::vector<char*> arguments{
            const_cast<char*>("pkexec"), const_cast<char*>("syssweeper"),
            const_cast<char*>("--clean"), const_cast<char*>("--privileged"),
            const_cast<char*>("--module"), const_cast<char*>(moduleName.c_str()),
            const_cast<char*>("--json")};
        if (includeCaution) arguments.push_back(const_cast<char*>("--include-caution"));
        if (deep) arguments.push_back(const_cast<char*>("--deep"));
        if (includeMounted) arguments.push_back(const_cast<char*>("--mounted"));
        if (deep) {
            arguments.push_back(const_cast<char*>("--min-size"));
            arguments.push_back(const_cast<char*>(minSizeArgument.c_str()));
        }
        for (const auto& path : paths) {
            arguments.push_back(const_cast<char*>("--path"));
            arguments.push_back(const_cast<char*>(path.c_str()));
        }
        arguments.push_back(nullptr);
        ::execvp(arguments[0], arguments.data());
        _exit(127);
    }
    int status{};
    if (::waitpid(child, &status, 0) == -1) return 1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}

nlohmann::json itemJson(const std::string& module, const ScanItem& item) {
    return {{"module", module}, {"path", item.path.string()}, {"bytes", item.bytes},
            {"risk", item.risk == RiskLevel::Safe ? "safe" : "caution"},
            {"description", item.description}, {"parent", item.parentPath.string()},
            {"selectable", item.selectable}, {"checkedByDefault", item.checkedByDefault}};
}
}

int runCli(int argc, char** argv) {
    bool scanRequested = false;
    bool cleanRequested = false;
    bool dryRunRequested = false;
    bool includeCaution = false;
    bool deepRequested = false;
    bool includeMounted = false;
    bool jsonOutput = false;
    bool privileged = false;
    std::string moduleFilter;
    std::vector<std::filesystem::path> privilegedPaths;
    std::uint64_t minSizeMB = 250;
    CLI::App app{"SysSweeper: inspect and safely clean Linux caches"};
    app.add_flag("--scan", scanRequested, "Scan available cleanup modules");
    app.add_flag("--clean", cleanRequested, "Clean safe findings (explicitly enables changes)");
    app.add_flag("--dry-run", dryRunRequested, "Preview without changing files (default)");
    app.add_flag("--include-caution", includeCaution, "Include caution-level findings in cleanup");
    app.add_flag("--deep", deepRequested, "Scan user and system trees recursively");
    app.add_flag("--mounted", includeMounted, "Include detected secondary user drives (implies --deep)");
    auto* minSizeOption = app.add_option("--min-size", minSizeMB,
        "Minimum large-file size in MiB for deep scan (default: 250)")->check(CLI::Range(1, 1048576));
    app.add_flag("--json", jsonOutput, "Emit scan results as JSON");
    app.add_option("--module", moduleFilter, "Restrict operation to one module");
    app.add_flag("--privileged", privileged, "Internal pkexec mode for system cleanup")->group("Privileged helper");
    app.add_option("--path", privilegedPaths, "Exact scanned path to clean (privileged helper only)")
        ->expected(-1)->group("Privileged helper");
    CLI11_PARSE(app, argc, argv);

    if (!cleanRequested && !scanRequested) scanRequested = true;
    const bool dryRun = !cleanRequested || dryRunRequested;
    if (privileged && ::geteuid() != 0) {
        std::cerr << "--privileged may only be used by the root pkexec helper\n";
        return 2;
    }
    if (!privileged && !privilegedPaths.empty()) {
        std::cerr << "--path is reserved for the privileged helper\n";
        return 2;
    }
    if (privileged && (!cleanRequested || moduleFilter.empty() || privilegedPaths.empty())) {
        std::cerr << "The privileged helper requires --clean, one --module, and scanned --path values\n";
        return 2;
    }

    Engine engine;
    if (privileged) {
        const auto* requestedModule = engine.findModule(moduleFilter);
        if (requestedModule == nullptr || !requestedModule->requiresRoot()) {
            std::cerr << "The privileged helper accepts only an available root-required module\n";
            return 2;
        }
    }
    ScanOptions scanOptions;
    scanOptions.deep = deepRequested || includeMounted || minSizeOption->count() != 0;
    scanOptions.includeMountedDrives = includeMounted;
    scanOptions.minSizeBytes = minSizeMB * 1024ULL * 1024ULL;
    const auto results = engine.scan(scanOptions, moduleFilter);
    nlohmann::json jsonResults = nlohmann::json::array();
    bool failed = false;
    for (const auto& [name, result] : results) {
        if (!moduleFilter.empty() && name != moduleFilter) continue;
        if (!result) {
            failed = true;
            if (!jsonOutput) std::cerr << name << ": " << result.error().message << '\n';
            continue;
        }
        for (const auto& item : *result) {
            jsonResults.push_back(itemJson(name, item));
            if (!jsonOutput)
                std::println("{}  {}  {} bytes  [{}]", name, item.path.string(), item.bytes,
                             item.risk == RiskLevel::Safe ? "safe" : "caution");
        }
    }
    if (jsonOutput && !cleanRequested) std::println("{}", jsonResults.dump(2));

    if (cleanRequested) {
        for (const auto& [name, result] : results) {
            if (!moduleFilter.empty() && name != moduleFilter) continue;
            const auto* module = engine.findModule(name);
            if (module == nullptr || !result) { failed = true; continue; }
            std::vector<std::filesystem::path> paths;
            for (const auto& item : *result) {
                if (privileged) {
                    if (item.selectable && std::ranges::find(privilegedPaths, item.path) != privilegedPaths.end() &&
                        ((item.risk == RiskLevel::Safe && item.checkedByDefault) || includeCaution)) paths.push_back(item.path);
                } else if (item.selectable &&
                    ((item.risk == RiskLevel::Safe && item.checkedByDefault) || includeCaution)) {
                    paths.push_back(item.path);
                }
            }
            if (privileged && paths.size() != privilegedPaths.size()) {
                failed = true;
                if (!jsonOutput) std::cerr << name << ": privileged request contains an unscanned or ineligible path\n";
                continue;
            }
            const bool hasEligibleItems = std::ranges::any_of(*result, [includeCaution](const ScanItem& item) {
                return item.selectable && ((item.risk == RiskLevel::Safe && item.checkedByDefault) || includeCaution);
            });
            if (!hasEligibleItems || paths.empty()) continue;
            if (module->requiresRoot() && !privileged) {
                const int code = requestPrivilege(name, includeCaution, paths, minSizeMB,
                    scanOptions.deep, includeMounted);
                if (code != 0) failed = true;
                continue;
            }
            auto cleaned = module->clean(paths, dryRun);
            if (!cleaned) {
                failed = true;
                if (!jsonOutput) std::cerr << name << ": " << cleaned.error().message << '\n';
            } else if (!jsonOutput) {
                std::println("{}: {} {} safe item(s)", name, dryRun ? "would clean" : "cleaned", paths.size());
            }
        }
        if (jsonOutput) std::println("{{\"clean\":true,\"success\":{}}}", !failed);
    }
    return failed ? 1 : 0;
}
} // namespace syssweeper