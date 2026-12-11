#include "core/Engine.hpp"

#include "modules/BtrfsModule.hpp"
#include "modules/FlatpakModule.hpp"
#include "modules/HomeDeepScanModule.hpp"
#include "modules/JournalModule.hpp"
#include "modules/PacmanModule.hpp"
#include "modules/RulesModule.hpp"
#include "modules/SteamModule.hpp"
#include "modules/SystemDeepScanModule.hpp"

#include <thread>

namespace syssweeper {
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

std::vector<const IModule*> Engine::availableModules() const {
    std::vector<const IModule*> available;
    for (const auto& module : modules_) {
        if (module->isAvailable(capabilities_)) available.push_back(module.get());
    }
    return available;
}

std::vector<std::pair<std::string, std::expected<ScanResult, Error>>> Engine::scan() const {
    return scan(ScanOptions{});
}

std::vector<std::pair<std::string, std::expected<ScanResult, Error>>>
Engine::scan(const ScanOptions& options) const {
    return scan(options, {});
}

std::vector<std::pair<std::string, std::expected<ScanResult, Error>>>
Engine::scan(const ScanOptions& options, std::string_view moduleFilter) const {
    auto modules = availableModules();
    if (!moduleFilter.empty()) {
        std::erase_if(modules, [moduleFilter](const IModule* module) {
            return module->name() != moduleFilter;
        });
    }
    auto effectiveOptions = options;
    effectiveOptions.capabilities = &capabilities_;
    std::vector<std::pair<std::string, std::expected<ScanResult, Error>>> results(modules.size());
    std::vector<std::jthread> workers;
    workers.reserve(modules.size());
    for (std::size_t index = 0; index < modules.size(); ++index) {
        workers.emplace_back([&, index] {
            if (effectiveOptions.stopToken.stop_requested()) return;
            results[index] = {modules[index]->name(), modules[index]->scan(effectiveOptions)};
        });
    }
    workers.clear();
    return results;
}

const IModule* Engine::findModule(const std::string& name) const {
    for (const auto& module : modules_) {
        if (module->name() == name && module->isAvailable(capabilities_)) return module.get();
    }
    return nullptr;
}
} // namespace syssweeper