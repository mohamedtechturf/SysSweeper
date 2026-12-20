#pragma once

#include "core/IModule.hpp"

#include <chrono>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace syssweeper {

// "832 B", "1.5 GiB"
[[nodiscard]] std::string formatBytes(std::uintmax_t bytes);
// "832 bytes", "1.5 GiB (1,610,612,736 bytes)"
[[nodiscard]] std::string formatBytesExact(std::uintmax_t bytes);
// 1234567 -> "1,234,567"
[[nodiscard]] std::string formatCount(std::uintmax_t value);
// "340 ms", "12.4 s", "2 min 5 s"
[[nodiscard]] std::string formatDuration(std::chrono::milliseconds elapsed);

// Removes every item that lies inside another item of the list (and exact duplicates), so a
// folder and the files inside it are never counted or cleaned twice.
[[nodiscard]] std::vector<const ScanItem*> collapseNested(std::vector<const ScanItem*> items);

struct SelectionSummary {
	std::size_t items{};
	std::uintmax_t bytes{};
	std::size_t safeItems{};
	std::size_t cautionItems{};
	std::uintmax_t safeBytes{};
	std::uintmax_t cautionBytes{};
	std::size_t trashItems{};
	std::size_t permanentItems{};
	std::uintmax_t trashBytes{};     // moved to the Trash; space returns once the Trash is emptied
	std::uintmax_t permanentBytes{}; // deleted immediately
};

// Totals for the given items after collapsing nested ones.
[[nodiscard]] SelectionSummary summarize(std::vector<const ScanItem*> items);
// "14 items, 3.2 GiB (3,435,973,837 bytes): 2.1 GiB to the Trash, 1.1 GiB deleted permanently"
[[nodiscard]] std::string describe(const SelectionSummary& summary);

struct CleanItemResult {
	std::filesystem::path path;
	std::uintmax_t bytes{};
	bool permanent{};
	bool ok{};
	std::string message;
};

struct CleanSummary {
	std::size_t okItems{};
	std::size_t failedItems{};
	std::uintmax_t okBytes{};
	std::uintmax_t failedBytes{};
	std::uintmax_t trashBytes{};
	std::uintmax_t permanentBytes{};
};

[[nodiscard]] CleanSummary summarizeClean(std::span<const CleanItemResult> results);
[[nodiscard]] std::string describe(const CleanSummary& summary, bool dryRun);

} // namespace syssweeper
