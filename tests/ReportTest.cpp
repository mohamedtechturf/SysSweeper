#include "TestSupport.hpp"

#include "core/Report.hpp"

#include <algorithm>
#include <set>

using namespace syssweeper;

namespace {
ScanItem item(const char* path, std::uintmax_t bytes, RiskLevel risk = RiskLevel::Safe, bool permanent = false) {
	return ScanItem(path, bytes, risk, "test", {}, true, true, permanent);
}
std::set<std::string> paths(const std::vector<const ScanItem*>& items) {
	std::set<std::string> result;
	for (const auto* entry : items) result.insert(entry->path.string());
	return result;
}
} // namespace

int main() {
	// sizes
	CHECK(formatBytes(0) == "0 B");
	CHECK(formatBytes(1023) == "1023 B");
	CHECK(formatBytes(1024) == "1.0 KiB");
	CHECK(formatBytes(1536) == "1.5 KiB");
	CHECK(formatBytes(1048576) == "1.0 MiB");
	CHECK(formatBytes(1048575) == "1.0 MiB"); // rounds up instead of showing "1024.0 KiB"
	CHECK(formatBytes(5ULL * 1024 * 1024 * 1024) == "5.0 GiB");
	CHECK(formatCount(0) == "0");
	CHECK(formatCount(999) == "999");
	CHECK(formatCount(1000) == "1,000");
	CHECK(formatCount(1234567) == "1,234,567");
	CHECK(formatBytesExact(500) == "500 bytes");
	CHECK(formatBytesExact(2048) == "2.0 KiB (2,048 bytes)");
	CHECK(formatDuration(std::chrono::milliseconds(250)) == "250 ms");
	CHECK(formatDuration(std::chrono::milliseconds(12400)) == "12.4 s");
	CHECK(formatDuration(std::chrono::milliseconds(125000)) == "2 min 5 s");

	// nested selections: a folder and what is inside it count once
	const std::vector<ScanItem> list{item("/a", 100), item("/a/b", 60), item("/a/b/c", 10), item("/ab", 5),
		item("/a.txt", 7), item("/z", 1), item("/z", 1)};
	std::vector<const ScanItem*> pointers;
	for (const auto& entry : list) pointers.push_back(&entry);
	const auto collapsed = collapseNested(pointers);
	CHECK((paths(collapsed) == std::set<std::string>{"/a", "/a.txt", "/ab", "/z"}));
	CHECK(collapsed.size() == 4); // the duplicate "/z" is gone too

	// summaries
	const std::vector<ScanItem> mixed{item("/data/cache", 1000, RiskLevel::Safe, false),
		item("/data/cache/big.bin", 900, RiskLevel::Safe, false), // inside /data/cache: not counted again
		item("/var/log/old.gz", 300, RiskLevel::Caution, true), item("/var/log/old2.gz", 200, RiskLevel::Caution, true)};
	std::vector<const ScanItem*> mixedPointers;
	for (const auto& entry : mixed) mixedPointers.push_back(&entry);
	const auto summary = summarize(mixedPointers);
	CHECK(summary.items == 3);
	CHECK(summary.bytes == 1500);
	CHECK(summary.safeItems == 1 && summary.safeBytes == 1000);
	CHECK(summary.cautionItems == 2 && summary.cautionBytes == 500);
	CHECK(summary.trashItems == 1 && summary.trashBytes == 1000);
	CHECK(summary.permanentItems == 2 && summary.permanentBytes == 500);
	CHECK(describe(SelectionSummary{}) == "Nothing selected");
	const auto text = describe(summary);
	CHECK(text.find("3 items") != std::string::npos);
	CHECK(text.find("1,500 bytes") != std::string::npos);
	CHECK(text.find("to the Trash") != std::string::npos);
	CHECK(text.find("deleted permanently") != std::string::npos);

	// cleaning totals
	const std::vector<CleanItemResult> results{
		{"/a", 100, false, true, ""}, {"/b", 50, true, true, ""}, {"/c", 25, false, false, "denied"}};
	const auto cleaned = summarizeClean(results);
	CHECK(cleaned.okItems == 2 && cleaned.okBytes == 150);
	CHECK(cleaned.trashBytes == 100 && cleaned.permanentBytes == 50);
	CHECK(cleaned.failedItems == 1 && cleaned.failedBytes == 25);
	CHECK(describe(cleaned, true).starts_with("Would clean 2 items"));
	CHECK(describe(cleaned, false).starts_with("Cleaned 2 items"));
	CHECK(describe(cleaned, false).find("1 item failed") != std::string::npos);

	// scale presets: every step covers more than the one before
	CHECK(ScanLimits::forScale(ScanScale::Standard).maxEntries > ScanLimits::forScale(ScanScale::Quick).maxEntries);
	CHECK(ScanLimits::forScale(ScanScale::Large).maxEntries > ScanLimits::forScale(ScanScale::Standard).maxEntries);
	CHECK(ScanLimits::forScale(ScanScale::Exhaustive).maxEntries == 0); // unlimited
	CHECK(ScanLimits::forScale(ScanScale::Standard).maxEntries > 500'000); // the old fixed ceiling
	CHECK(parseScale("large") == ScanScale::Large);
	CHECK(!parseScale("huge").has_value());

	return testing::finish("report");
}
