#include "core/Engine.hpp"

#include "core/PathUtil.hpp"
#include "modules/BtrfsModule.hpp"
#include "modules/FlatpakModule.hpp"
#include "modules/HomeDeepScanModule.hpp"
#include "modules/JournalModule.hpp"
#include "modules/PacmanModule.hpp"
#include "modules/RulesModule.hpp"
#include "modules/SteamModule.hpp"
#include "modules/SystemDeepScanModule.hpp"

#include <algorithm>
#include <exception>
#include <format>
#include <thread>
#include <unordered_map>

namespace syssweeper {
namespace {
using Clock = std::chrono::steady_clock;

std::chrono::milliseconds since(Clock::time_point start) {
	return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start);
}

void logFindings(const ScanOptions& options, const ScanResult& result) {
	std::vector<const ScanItem*> selectable;
	for (const auto& item : result) {
		if (item.selectable) selectable.push_back(&item);
	}
	if (selectable.empty()) {
		options.note(LogLevel::Info, "Nothing to clean here.");
		return;
	}
	const auto summary = summarize(selectable);
	options.note(LogLevel::Success, std::format("Found {} item{} to clean: {}", formatCount(summary.items),
		summary.items == 1 ? "" : "s", formatBytesExact(summary.bytes)));
	std::ranges::sort(selectable, [](const ScanItem* left, const ScanItem* right) {
		return left->bytes > right->bytes;
	});
	constexpr std::size_t shown = 5;
	for (std::size_t index = 0; index < std::min(shown, selectable.size()); ++index) {
		const auto* item = selectable[index];
		options.note(LogLevel::Info, std::format("  {:>10}  {}  [{}]", formatBytes(item->bytes),
			displayPath(item->path), item->risk == RiskLevel::Safe ? "safe" : "caution"));
	}
	if (selectable.size() > shown)
		options.note(LogLevel::Info, std::format("  ... and {} more", formatCount(selectable.size() - shown)));
}
} // namespace

Engine::Engine() : capabilities_(SysProbe::detect()) {
	modules_.push_back(std::make_unique<RulesModule>());
	modules_.push_back(std::make_unique<PacmanModule>());
	modules_.push_back(std::make_unique<FlatpakModule>());
	modules_.push_back(std::make_unique<SteamModule>());
	modules_.push_back(std::make_unique<JournalModule>());
	modules_.push_back(std::make_unique<BtrfsModule>());
	modules_.push_back(std::make_unique<HomeDeepScanModule>());
	modules_.push_back(std::make_unique<SystemDeepScanModule>());
}

void Engine::addModule(std::unique_ptr<IModule> module) {
	modules_.push_back(std::move(module));
}

std::vector<const IModule*> Engine::availableModules() const {
	std::vector<const IModule*> available;
	for (const auto& module : modules_) {
		if (module->isAvailable(capabilities_)) available.push_back(module.get());
	}
	return available;
}

const IModule* Engine::findModule(const std::string& name) const {
	for (const auto& module : modules_) {
		if (module->name() == name && module->isAvailable(capabilities_)) return module.get();
	}
	return nullptr;
}

std::vector<ModuleReport> Engine::scan(const ScanOptions& options,
	std::span<const std::string> moduleNames) const {
	auto modules = availableModules();
	if (!moduleNames.empty()) {
		std::erase_if(modules, [moduleNames](const IModule* module) {
			return std::ranges::find(moduleNames, module->name()) == moduleNames.end();
		});
	}
	auto baseOptions = options;
	baseOptions.capabilities = &capabilities_;

	std::vector<ModuleReport> reports(modules.size());
	{
		std::vector<std::jthread> workers;
		workers.reserve(modules.size());
		for (std::size_t index = 0; index < modules.size(); ++index) {
			workers.emplace_back([&baseOptions, &reports, &modules, index] {
				const IModule& module = *modules[index];
				auto& report = reports[index];
				report.name = module.name();
				report.title = module.title();
				auto local = baseOptions;
				local.moduleName = report.name;
				if (local.stopped()) {
					report.cancelled = true;
					return;
				}
				local.note(LogLevel::Info, "Scanning: " + module.title());
				const auto started = Clock::now();
				try {
					report.result = module.scan(local);
				} catch (const std::exception& exception) {
					report.result = std::unexpected(Error{exception.what()});
				} catch (...) {
					report.result = std::unexpected(Error{"unexpected failure"});
				}
				report.elapsed = since(started);
				report.cancelled = local.stopped();
				const auto time = formatDuration(report.elapsed);
				if (!report.result) {
					local.note(LogLevel::Error, std::format("Failed after {}: {}", time, report.result.error().message));
				} else if (report.cancelled) {
					local.note(LogLevel::Warning, std::format("Stopped after {}; results may be incomplete", time));
				} else {
					local.note(LogLevel::Info, std::format("Finished in {}", time));
					logFindings(local, *report.result);
				}
			});
		}
	} // jthreads join here
	return reports;
}

ModuleCleanReport Engine::clean(const IModule& module, std::span<const ScanItem* const> items,
	const CleanOptions& options) const {
	ModuleCleanReport report;
	std::vector<std::filesystem::path> paths;
	std::unordered_map<std::string, const ScanItem*> byPath;
	paths.reserve(items.size());
	for (const ScanItem* item : items) {
		paths.push_back(item->path);
		byPath.emplace(item->path.string(), item);
	}
	auto forwarded = options;
	forwarded.onResult = [&](const CleanEvent& event) {
		CleanItemResult result;
		result.path = event.path;
		result.ok = event.ok;
		result.message = event.message;
		if (const auto found = byPath.find(event.path.string()); found != byPath.end()) {
			result.bytes = event.freed.value_or(found->second->bytes);
			result.permanent = found->second->permanent;
		}
		report.items.push_back(result);
		if (options.onResult) options.onResult(event);
	};
	const auto started = Clock::now();
	try {
		if (auto outcome = module.clean(paths, forwarded); !outcome) report.error = outcome.error().message;
	} catch (const std::exception& exception) {
		report.error = exception.what();
	}
	report.elapsed = since(started);
	return report;
}

} // namespace syssweeper
