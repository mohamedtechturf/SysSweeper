#include "ui/CLI.hpp"

#include "core/Engine.hpp"
#include "core/Process.hpp"
#include "core/Report.hpp"

#include <CLI/CLI.hpp>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <ctime>
#include <format>
#include <iostream>
#include <mutex>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#ifndef SYSSWEEPER_VERSION
#define SYSSWEEPER_VERSION "dev"
#endif

namespace syssweeper {
namespace {
using Clock = std::chrono::steady_clock;
using json = nlohmann::json;

template<typename... Args>
void printLine(std::format_string<Args...> format, Args&&... args) {
	std::cout << std::format(format, std::forward<Args>(args)...) << '\n';
}

template<typename... Args>
void printLine(std::ostream& output, std::format_string<Args...> format, Args&&... args) {
	output << std::format(format, std::forward<Args>(args)...) << '\n';
}

constexpr std::size_t defaultRowLimit = 50;

std::string clockTime() {
	const auto now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
	std::tm local{};
	localtime_r(&now, &local);
	return std::format("{:02}:{:02}:{:02}", local.tm_hour, local.tm_min, local.tm_sec);
}

std::string_view levelName(LogLevel level) {
	switch (level) {
	case LogLevel::Info: return "info";
	case LogLevel::Success: return "success";
	case LogLevel::Warning: return "warning";
	case LogLevel::Error: return "error";
	}
	return "info";
}

std::optional<LogLevel> parseLevel(std::string_view text) {
	for (const auto level : {LogLevel::Info, LogLevel::Success, LogLevel::Warning, LogLevel::Error}) {
		if (levelName(level) == text) return level;
	}
	return std::nullopt;
}

// Thread-safe progress log on stderr, so stdout stays clean for results and JSON.
class Console {
public:
	explicit Console(bool enabled)
		: enabled_(enabled), color_(::isatty(STDERR_FILENO) != 0 && std::getenv("NO_COLOR") == nullptr) {}

	void log(LogLevel level, const std::string& module, const std::string& message) const {
		if (!enabled_) return;
		const std::scoped_lock lock(mutex_);
		const char* start = "";
		const char* end = "";
		if (color_) {
			end = "\033[0m";
			switch (level) {
			case LogLevel::Warning: start = "\033[33m"; break;
			case LogLevel::Error: start = "\033[31m"; break;
			case LogLevel::Success: start = "\033[32m"; break;
			case LogLevel::Info: start = "\033[2m"; break;
			}
		}
		printLine(std::cerr, "{}[{}] {:<18} {}{}{}", start, clockTime(), module,
			level == LogLevel::Warning ? "warning: " : level == LogLevel::Error ? "error: " : "", message, end);
	}

private:
	bool enabled_;
	bool color_;
	mutable std::mutex mutex_;
};

json itemJson(const std::string& module, const ScanItem& item) {
	return {{"module", module}, {"path", item.path.string()}, {"label", item.label}, {"bytes", item.bytes},
		{"risk", item.risk == RiskLevel::Safe ? "safe" : "caution"}, {"description", item.description},
		{"parent", item.parentPath.string()}, {"selectable", item.selectable},
		{"checkedByDefault", item.checkedByDefault}, {"permanent", item.permanent}};
}

bool isEligible(const ScanItem& item, bool includeCaution) {
	return item.selectable && ((item.risk == RiskLevel::Safe && item.checkedByDefault) || includeCaution);
}

std::filesystem::path ownExecutable(const char* argv0) {
	std::error_code error;
	auto path = std::filesystem::read_symlink("/proc/self/exe", error);
	if (!error && path.is_absolute()) return path;
	return std::filesystem::absolute(argv0, error);
}

struct PrivilegedSettings {
	bool includeCaution{};
	bool deep{};
	bool includeMounted{};
	std::uint64_t minSizeMB{};
	ScanScale scale{};
	std::optional<std::uint64_t> maxEntries;
	bool dryRun{};
};

struct PrivilegedOutcome {
	bool launched{};
	int exitCode{-1};
	std::vector<CleanItemResult> items;
	std::string message;
};

// Runs the cleanup of a root-only module through pkexec. The helper scans again as root and only
// touches paths that its own scan reports, so the path list is a request, never an instruction.
PrivilegedOutcome requestPrivilege(const std::filesystem::path& executable, const std::string& moduleName,
	const std::vector<std::filesystem::path>& paths, const PrivilegedSettings& settings,
	const Console& console) {
	std::vector<std::string> argv{"pkexec", executable.string(), "--clean", "--privileged", "--module",
		moduleName, "--json", "--paths-from-stdin"};
	if (settings.includeCaution) argv.emplace_back("--include-caution");
	if (settings.dryRun) argv.emplace_back("--dry-run");
	if (settings.deep) {
		argv.emplace_back("--deep");
		argv.insert(argv.end(), {"--min-size", std::to_string(settings.minSizeMB), "--scale",
			std::string(scaleName(settings.scale))});
		if (settings.maxEntries) argv.insert(argv.end(), {"--max-entries", std::to_string(*settings.maxEntries)});
	}
	if (settings.includeMounted) argv.emplace_back("--mounted");

	PrivilegedOutcome outcome;
	ProcessOptions options;
	options.output = ProcessOutput::CaptureStdout;
	options.inheritStderr = true;
	for (const auto& path : paths) {
		options.input += path.string();
		options.input.push_back('\0');
	}
	options.onLine = [&](const std::string& line) {
		const auto event = json::parse(line, nullptr, false);
		if (event.is_discarded() || !event.is_object()) return;
		const auto kind = event.value("event", std::string{});
		if (kind == "log") {
			console.log(parseLevel(event.value("level", std::string{"info"})).value_or(LogLevel::Info),
				event.value("module", moduleName), event.value("message", std::string{}));
		} else if (kind == "item") {
			CleanItemResult item;
			item.path = event.value("path", std::string{});
			item.bytes = event.value("bytes", std::uint64_t{0});
			item.permanent = event.value("permanent", false);
			item.ok = event.value("ok", false);
			item.message = event.value("message", std::string{});
			outcome.items.push_back(std::move(item));
		} else if (kind == "done") {
			outcome.message = event.value("message", std::string{});
		}
	};
	const auto result = runProcess(argv, options);
	outcome.launched = result.started;
	outcome.exitCode = result.exitCode;
	return outcome;
}

struct ModuleCleanup {
	const IModule* module{};
	std::vector<const ScanItem*> items;
};

} // namespace

int runCli(int argc, char** argv) {
	bool scanRequested = false;
	bool cleanRequested = false;
	bool dryRunRequested = false;
	bool includeCaution = false;
	bool deepRequested = false;
	bool includeMounted = false;
	bool jsonOutput = false;
	bool verbose = false;
	bool showAll = false;
	bool listModules = false;
	bool privileged = false;
	bool pathsFromStdin = false;
	std::vector<std::string> moduleFilter;
	std::vector<std::filesystem::path> privilegedPaths;
	std::uint64_t minSizeMB = 250;
	std::string scaleText = "standard";
	std::optional<std::uint64_t> maxEntries;

	CLI::App app{"SysSweeper: inspect and safely clean Linux caches"};
	app.set_version_flag("--version", SYSSWEEPER_VERSION);
	app.add_flag("--scan", scanRequested, "Look for things to clean (the default; changes nothing)");
	app.add_flag("--clean", cleanRequested, "Clean the pre-selected safe findings (this changes files)");
	app.add_flag("--dry-run", dryRunRequested, "Show what --clean would do without changing anything");
	app.add_flag("--include-caution", includeCaution, "Also clean caution-level findings");
	app.add_flag("--deep", deepRequested, "Also run the deep scans of your home folder and the system");
	app.add_flag("--mounted", includeMounted, "Include secondary drives under /mnt, /media and /run/media (implies --deep)");
	auto* minSizeOption = app.add_option("--min-size", minSizeMB,
		"Files at least this big (MiB) count as large in a deep scan (default: 250)")
		->check(CLI::Range(1, 1048576));
	auto* scaleOption = app.add_option("--scale", scaleText,
		"How much a deep scan covers: quick, standard (default), large or exhaustive")
		->check(CLI::IsMember({"quick", "standard", "large", "exhaustive"}));
	auto* maxEntriesOption = app.add_option("--max-entries", maxEntries,
		"Stop each deep-scan walk after this many entries (0 = no limit); overrides --scale");
	app.add_flag("--json", jsonOutput, "Print results as JSON");
	app.add_flag("-v,--verbose", verbose, "Show every log line and every cleaned item");
	app.add_flag("--all", showAll, "List every finding, including informational folder sizes");
	app.add_flag("--list-modules", listModules, "List the scan modules available on this computer");
	app.add_option("--module", moduleFilter, "Only use this module (can be repeated)")->expected(1);
	app.add_flag("--privileged", privileged, "Internal pkexec mode for system cleanup")->group("Privileged helper");
	app.add_flag("--paths-from-stdin", pathsFromStdin, "Read the paths to clean from stdin, NUL separated")
		->group("Privileged helper");
	app.add_option("--path", privilegedPaths, "Exact scanned path to clean (privileged helper only)")
		->expected(-1)->group("Privileged helper");
	CLI11_PARSE(app, argc, argv);

	if (!cleanRequested && !scanRequested && !listModules) scanRequested = true;
	const bool dryRun = !cleanRequested || dryRunRequested;
	if (privileged && ::geteuid() != 0) {
		std::cerr << "--privileged may only be used by the root pkexec helper\n";
		return 2;
	}
	if (!privileged && (!privilegedPaths.empty() || pathsFromStdin)) {
		std::cerr << "--path and --paths-from-stdin are reserved for the privileged helper\n";
		return 2;
	}
	if (privileged && pathsFromStdin) {
		std::string input{std::istreambuf_iterator<char>(std::cin), std::istreambuf_iterator<char>()};
		for (std::size_t start = 0; start < input.size();) {
			const auto end = input.find('\0', start);
			const auto length = (end == std::string::npos ? input.size() : end) - start;
			if (length != 0) privilegedPaths.emplace_back(input.substr(start, length));
			if (end == std::string::npos) break;
			start = end + 1;
		}
	}
	if (privileged && (!cleanRequested || moduleFilter.size() != 1 || privilegedPaths.empty())) {
		std::cerr << "The privileged helper requires --clean, one --module, and scanned paths\n";
		return 2;
	}

	Engine engine;
	if (listModules) {
		printLine("{:<20} {:<7} {:<5} {}", "MODULE", "NEEDS", "DEEP", "WHAT IT DOES");
		for (const auto* module : engine.availableModules())
			printLine("{:<20} {:<7} {:<5} {}", module->name(), module->requiresRoot() ? "admin" : "user",
				module->isDeepScan() ? "yes" : "no", module->summary());
		return 0;
	}
	for (const auto& name : moduleFilter) {
		if (engine.findModule(name) == nullptr) {
			std::cerr << "Unknown or unavailable module: " << name << " (see --list-modules)\n";
			return 2;
		}
	}
	if (privileged) {
		const auto* requestedModule = engine.findModule(moduleFilter.front());
		if (!requestedModule->requiresRoot()) {
			std::cerr << "The privileged helper accepts only an available root-required module\n";
			return 2;
		}
	}

	const auto tell = [privileged](const json& event) {
		if (privileged) std::cout << event.dump() << std::endl;
	};
	const bool showLog = privileged ? false : (!jsonOutput || verbose);
	const Console console(showLog);

	ScanOptions scanOptions;
	scanOptions.deep = deepRequested || includeMounted || minSizeOption->count() != 0 ||
		scaleOption->count() != 0 || maxEntriesOption->count() != 0;
	scanOptions.includeMountedDrives = includeMounted;
	scanOptions.minSizeBytes = minSizeMB * 1024ULL * 1024ULL;
	const auto scale = parseScale(scaleText).value_or(ScanScale::Standard);
	scanOptions.limits = ScanLimits::forScale(scale);
	if (maxEntries) scanOptions.limits.maxEntries = static_cast<std::size_t>(*maxEntries);
	scanOptions.stats = std::make_shared<ScanStats>();
	scanOptions.log = [&](LogLevel level, const std::string& module, const std::string& message) {
		if (privileged) {
			// The helper re-scans as root only to verify the request; its callers just need the problems.
			if (level == LogLevel::Warning || level == LogLevel::Error)
				tell({{"event", "log"}, {"level", levelName(level)}, {"module", module}, {"message", message}});
		} else {
			console.log(level, module, message);
		}
	};

	const auto exe = ownExecutable(argv[0]);
	if (!jsonOutput && !privileged) {
		printLine(std::cerr, "SysSweeper {}: {} (scan size: {}{})", SYSSWEEPER_VERSION,
			scanOptions.deep ? "deep scan" : "quick scan", scaleName(scale),
			scanOptions.deep ? "" : "; add --deep for the home folder and system scans");
	}

	// While a long scan runs, print a heartbeat so the terminal never looks frozen.
	std::mutex heartbeatMutex;
	std::condition_variable_any heartbeatWake;
	const auto started = Clock::now();
	std::vector<ModuleReport> reports;
	{
		std::jthread heartbeat([&](std::stop_token stop) {
			std::unique_lock lock(heartbeatMutex);
			while (!stop.stop_requested()) {
				if (heartbeatWake.wait_for(lock, stop, std::chrono::seconds(5), [] { return false; })) break;
				if (stop.stop_requested()) break;
				const auto [module, path] = scanOptions.stats->current();
				console.log(LogLevel::Info, "progress", std::format("{} entries ({}) so far, now in {}",
					formatCount(scanOptions.stats->entries), formatBytes(scanOptions.stats->bytes), path));
			}
		});
		reports = engine.scan(scanOptions, moduleFilter);
		heartbeat.request_stop();
	}
	const auto scanTime = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - started);

	bool failed = false;
	json jsonResults = json::array();
	std::vector<std::pair<const ModuleReport*, const ScanItem*>> rows;
	for (const auto& report : reports) {
		if (!report.result) {
			failed = true;
			if (!jsonOutput && !privileged) printLine(std::cerr, "{}: {}", report.name, report.result.error().message);
			continue;
		}
		for (const auto& item : *report.result) {
			jsonResults.push_back(itemJson(report.name, item));
			if (showAll || item.selectable) rows.emplace_back(&report, &item);
		}
	}

	std::vector<const ScanItem*> listed;
	std::vector<const ScanItem*> preselected;
	for (const auto& [report, item] : rows) {
		if (item->selectable) listed.push_back(item);
		if (isEligible(*item, includeCaution)) preselected.push_back(item);
	}
	const auto cleanable = summarize(listed);
	const auto eligible = summarize(preselected);

	if (!privileged) {
		if (jsonOutput && !cleanRequested) {
			printLine("{}", jsonResults.dump(2));
		} else if (!jsonOutput) {
			std::ranges::stable_sort(rows, [](const auto& left, const auto& right) {
				return left.second->bytes > right.second->bytes;
			});
			const std::size_t limit = (showAll || verbose) ? rows.size() : std::min(rows.size(), defaultRowLimit);
			if (!rows.empty()) printLine("{:>10}  {:<7} {:<7} {:<18} {}", "SIZE", "RISK", "ACTION", "MODULE", "PATH");
			for (std::size_t index = 0; index < limit; ++index) {
				const auto& [report, item] = rows[index];
				printLine("{:>10}  {:<7} {:<7} {:<18} {}", formatBytes(item->bytes),
					item->selectable ? (item->risk == RiskLevel::Safe ? "safe" : "caution") : "info",
					item->selectable ? (item->permanent ? "delete" : "trash") : "-", report->name,
					item->path.string());
			}
			if (limit < rows.size())
				printLine("... and {} more (use --all or --json to list everything)", formatCount(rows.size() - limit));
			printLine("");
			printLine("Summary");
			printLine("  Looked at       {} entries ({}) in {}", formatCount(scanOptions.stats->entries),
				formatBytes(scanOptions.stats->bytes), formatDuration(scanTime));
			printLine("  Can be cleaned  {}", cleanable.items == 0 ? "nothing found" : describe(cleanable));
			if (cleanable.items != 0) {
				printLine("    safe          {} item{}, {}", formatCount(cleanable.safeItems),
					cleanable.safeItems == 1 ? "" : "s", formatBytes(cleanable.safeBytes));
				printLine("    caution       {} item{}, {}", formatCount(cleanable.cautionItems),
					cleanable.cautionItems == 1 ? "" : "s", formatBytes(cleanable.cautionBytes));
			}
			printLine("  {}  {}", !cleanRequested ? "Pre-selected    " : dryRun ? "Would clean     " : "Will clean      ",
				eligible.items == 0 ? "nothing" : describe(eligible));
		}
	}

	if (cleanRequested) {
		std::unordered_map<const ScanItem*, const IModule*> owners;
		std::vector<const ScanItem*> candidates;
		std::unordered_set<std::string> requested;
		for (const auto& path : privilegedPaths) requested.insert(path.string());
		for (const auto& report : reports) {
			if (!report.result) continue;
			const auto* module = engine.findModule(report.name);
			for (const auto& item : *report.result) {
				if (!isEligible(item, includeCaution)) continue;
				if (privileged && !requested.contains(item.path.string())) continue;
				owners[&item] = module;
				candidates.push_back(&item);
			}
		}
		if (privileged && candidates.size() != requested.size()) {
			tell({{"event", "done"}, {"clean", true}, {"success", false},
				{"message", "The request contains a path that this scan did not report or that may not be cleaned"}});
			return 1;
		}
		// A folder and the files inside it are one cleanup: the folder.
		std::vector<ModuleCleanup> plan;
		for (const auto* item : collapseNested(candidates)) {
			const auto* module = owners[item];
			auto entry = std::ranges::find(plan, module, &ModuleCleanup::module);
			if (entry == plan.end()) entry = plan.insert(plan.end(), ModuleCleanup{module, {}});
			entry->items.push_back(item);
		}

		std::vector<CleanItemResult> allResults;
		for (const auto& step : plan) {
			const auto& name = step.module->name();
			const auto stepSummary = summarize(step.items);
			if (!jsonOutput && !privileged)
				printLine("{}: {} {}", name, dryRun ? "would clean" : "cleaning", describe(stepSummary));
			const bool needsElevation = step.module->requiresRoot() && !privileged && !dryRun;
			std::vector<CleanItemResult> stepResults;
			if (needsElevation) {
				std::vector<std::filesystem::path> paths;
				for (const auto* item : step.items) paths.push_back(item->path);
				PrivilegedSettings settings{includeCaution, scanOptions.deep, includeMounted, minSizeMB, scale,
					maxEntries, dryRun};
				const auto outcome = requestPrivilege(exe, name, paths, settings, console);
				if (!outcome.launched) {
					failed = true;
					printLine(std::cerr, "{}: could not start pkexec (is polkit installed?)", name);
					continue;
				}
				if (outcome.exitCode == 126 || outcome.exitCode == 127)
					printLine(std::cerr, "{}: administrator authentication was cancelled or refused", name);
				else if (outcome.exitCode != 0)
					printLine(std::cerr, "{}: the privileged cleanup failed{}{}", name,
						outcome.message.empty() ? "" : ": ", outcome.message);
				if (outcome.exitCode != 0) failed = true;
				stepResults = outcome.items;
			} else {
				CleanOptions cleanOptions;
				cleanOptions.dryRun = dryRun;
				const auto owner = std::string(name);
				std::unordered_map<std::string, const ScanItem*> scanned;
				for (const auto* item : step.items) scanned.emplace(item->path.string(), item);
				// One event per item, as it happens: the privileged helper streams these to its caller.
				cleanOptions.onResult = [&](const CleanEvent& event) {
					if (privileged) {
						const auto found = scanned.find(event.path.string());
						const auto* item = found != scanned.end() ? found->second : nullptr;
						tell({{"event", "item"}, {"module", owner}, {"path", event.path.string()},
							{"bytes", event.freed.value_or(item != nullptr ? item->bytes : 0)},
							{"permanent", item != nullptr && item->permanent}, {"ok", event.ok},
							{"message", event.message}});
					} else if (!event.ok) {
						printLine(std::cerr, "  failed: {}: {}", event.path.string(), event.message);
					}
				};
				auto cleaned = engine.clean(*step.module, step.items, cleanOptions);
				stepResults = std::move(cleaned.items);
				if (!cleaned.error.empty()) {
					failed = true;
					if (stepResults.empty() && !privileged) printLine(std::cerr, "{}: {}", name, cleaned.error);
				}
			}
			for (const auto& result : stepResults) {
				if (verbose && !jsonOutput && !privileged)
					printLine("  {} {:>10}  {}", result.ok ? (dryRun ? "would clean" : "cleaned    ") : "FAILED     ",
						formatBytes(result.bytes), result.path.string());
			}
			allResults.insert(allResults.end(), stepResults.begin(), stepResults.end());
		}
		const auto totals = summarizeClean(allResults);
		if (totals.failedItems != 0) failed = true;
		if (privileged) {
			tell({{"event", "done"}, {"clean", true}, {"success", !failed}, {"dryRun", dryRun},
				{"cleanedItems", totals.okItems}, {"cleanedBytes", totals.okBytes},
				{"failedItems", totals.failedItems}, {"failedBytes", totals.failedBytes},
				{"message", failed ? "Some items could not be cleaned" : ""}});
		} else if (jsonOutput) {
			printLine("{}", json{{"clean", true}, {"success", !failed}, {"dryRun", dryRun},
				{"cleanedItems", totals.okItems}, {"cleanedBytes", totals.okBytes},
				{"failedItems", totals.failedItems}, {"failedBytes", totals.failedBytes}}.dump());
		} else {
			printLine("");
			printLine("{}", plan.empty() ? "Nothing to clean." : describe(totals, dryRun));
			if (!dryRun && totals.trashBytes != 0)
				printLine("The {} moved to the Trash only frees disk space once the Trash is emptied.",
					formatBytes(totals.trashBytes));
		}
	} else if (!jsonOutput && !privileged) {
		printLine("");
		printLine("Nothing was changed. Run with --dry-run --clean to preview, or --clean to clean the pre-selected items.");
	}
	return failed ? 1 : 0;
}

} // namespace syssweeper
