#pragma once

#include "core/IModule.hpp"

#include <expected>
#include <format>
#include <optional>
#include <span>
#include <string>
#include <type_traits>

namespace syssweeper {

// Runs `action` for every path, reports each outcome through options.onResult and keeps going
// after a failure so one bad path cannot block the rest. `action` returns
// std::expected<void, std::string> and may take a second std::optional<std::uintmax_t>& argument
// to report how many bytes were really freed.
template <typename Action>
[[nodiscard]] std::expected<void, Error> cleanEach(std::span<const std::filesystem::path> paths,
	const CleanOptions& options, Action&& action) {
	std::size_t attempted = 0;
	std::size_t failed = 0;
	std::string firstProblem;
	for (const auto& path : paths) {
		if (options.stopToken.stop_requested()) break;
		++attempted;
		std::optional<std::uintmax_t> freed;
		auto outcome = [&]() -> std::expected<void, std::string> {
			if constexpr (std::is_invocable_v<Action&, const std::filesystem::path&,
				std::optional<std::uintmax_t>&>)
				return action(path, freed);
			else
				return action(path);
		}();
		if (outcome) {
			options.report(path, true, {}, freed);
			continue;
		}
		++failed;
		if (firstProblem.empty()) firstProblem = outcome.error();
		options.report(path, false, std::move(outcome.error()));
	}
	if (attempted < paths.size()) return std::unexpected(Error{"Cleanup was stopped before every item was handled"});
	if (failed == 0) return {};
	if (failed == 1) return std::unexpected(Error{firstProblem});
	return std::unexpected(Error{std::format("{} of {} items failed; first problem: {}", failed,
		paths.size(), firstProblem)});
}

} // namespace syssweeper
