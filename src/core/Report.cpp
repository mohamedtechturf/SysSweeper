#include "core/Report.hpp"

#include "core/PathUtil.hpp"

#include <algorithm>
#include <array>
#include <format>

namespace syssweeper {

std::string formatBytes(std::uintmax_t bytes) {
	constexpr std::array<const char*, 6> units{"B", "KiB", "MiB", "GiB", "TiB", "PiB"};
	if (bytes < 1024) return std::format("{} B", bytes);
	double value = static_cast<double>(bytes);
	std::size_t unit = 0;
	while (value >= 1023.95 && unit + 1 < units.size()) {
		value /= 1024.0;
		++unit;
	}
	return std::format("{:.1f} {}", value, units[unit]);
}

std::string formatCount(std::uintmax_t value) {
	std::string digits = std::to_string(value);
	std::string grouped;
	grouped.reserve(digits.size() + digits.size() / 3);
	for (std::size_t index = 0; index < digits.size(); ++index) {
		if (index != 0 && (digits.size() - index) % 3 == 0) grouped.push_back(',');
		grouped.push_back(digits[index]);
	}
	return grouped;
}

std::string formatBytesExact(std::uintmax_t bytes) {
	if (bytes < 1024) return std::format("{} bytes", bytes);
	return std::format("{} ({} bytes)", formatBytes(bytes), formatCount(bytes));
}

std::string formatDuration(std::chrono::milliseconds elapsed) {
	const auto ms = elapsed.count();
	if (ms < 1000) return std::format("{} ms", ms);
	if (ms < 60'000) return std::format("{:.1f} s", static_cast<double>(ms) / 1000.0);
	const auto seconds = ms / 1000;
	return std::format("{} min {} s", seconds / 60, seconds % 60);
}

std::vector<const ScanItem*> collapseNested(std::vector<const ScanItem*> items) {
	// Component-wise path ordering keeps every folder directly in front of its contents.
	std::ranges::sort(items, [](const ScanItem* left, const ScanItem* right) {
		return left->path < right->path;
	});
	std::vector<const ScanItem*> kept;
	kept.reserve(items.size());
	const ScanItem* last = nullptr;
	for (const ScanItem* item : items) {
		if (last != nullptr && isWithinOrEqual(item->path, last->path)) continue;
		kept.push_back(item);
		last = item;
	}
	return kept;
}

SelectionSummary summarize(std::vector<const ScanItem*> items) {
	SelectionSummary summary;
	for (const ScanItem* item : collapseNested(std::move(items))) {
		++summary.items;
		summary.bytes += item->bytes;
		if (item->risk == RiskLevel::Safe) {
			++summary.safeItems;
			summary.safeBytes += item->bytes;
		} else {
			++summary.cautionItems;
			summary.cautionBytes += item->bytes;
		}
		if (item->permanent) {
			++summary.permanentItems;
			summary.permanentBytes += item->bytes;
		} else {
			++summary.trashItems;
			summary.trashBytes += item->bytes;
		}
	}
	return summary;
}

std::string describe(const SelectionSummary& summary) {
	if (summary.items == 0) return "Nothing selected";
	std::string text = std::format("{} item{}, {}", formatCount(summary.items),
		summary.items == 1 ? "" : "s", formatBytesExact(summary.bytes));
	std::string where;
	if (summary.trashItems != 0) where += std::format("{} to the Trash", formatBytes(summary.trashBytes));
	if (summary.permanentItems != 0) {
		if (!where.empty()) where += ", ";
		where += std::format("{} deleted permanently", formatBytes(summary.permanentBytes));
	}
	if (!where.empty()) text += ": " + where;
	return text;
}

CleanSummary summarizeClean(std::span<const CleanItemResult> results) {
	CleanSummary summary;
	for (const auto& result : results) {
		if (result.ok) {
			++summary.okItems;
			summary.okBytes += result.bytes;
			(result.permanent ? summary.permanentBytes : summary.trashBytes) += result.bytes;
		} else {
			++summary.failedItems;
			summary.failedBytes += result.bytes;
		}
	}
	return summary;
}

std::string describe(const CleanSummary& summary, bool dryRun) {
	std::string text = std::format("{} {} item{}, {}", dryRun ? "Would clean" : "Cleaned",
		formatCount(summary.okItems), summary.okItems == 1 ? "" : "s", formatBytesExact(summary.okBytes));
	std::string where;
	if (summary.trashBytes != 0 || summary.permanentBytes == 0)
		where += std::format("{} {} the Trash", formatBytes(summary.trashBytes), dryRun ? "to" : "moved to");
	if (summary.permanentBytes != 0) {
		if (!where.empty()) where += ", ";
		where += std::format("{} deleted permanently", formatBytes(summary.permanentBytes));
	}
	text += ": " + where;
	if (summary.failedItems != 0)
		text += std::format("; {} item{} failed ({})", formatCount(summary.failedItems),
			summary.failedItems == 1 ? "" : "s", formatBytes(summary.failedBytes));
	return text;
}

} // namespace syssweeper
