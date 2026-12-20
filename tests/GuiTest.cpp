#include "TestSupport.hpp"

#include "core/DeepScanSupport.hpp"
#include "core/Engine.hpp"
#include "ui/MainWindow.hpp"
#include "ui/Theme.hpp"

#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QElapsedTimer>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QThread>
#include <QTreeWidget>

#include <thread>

using namespace syssweeper;
namespace fs = std::filesystem;
using testing::MiB;

namespace {

// A source that takes a while and reports as it goes, like a real scan of a big disk.
class SlowModule final : public IModule {
public:
	using IModule::clean;
	using IModule::scan;
	std::string name() const override { return "slow-test"; }
	std::string title() const override { return "Slow test source"; }
	std::string summary() const override { return "A pretend scan that takes about a second."; }
	bool isAvailable(const SystemCapabilities&) const override { return true; }
	bool requiresRoot() const override { return false; }
	std::expected<ScanResult, Error> scan(const ScanOptions& options) const override {
		for (int step = 1; step <= 3 && !options.stopped(); ++step) {
			options.note(LogLevel::Info, "slow step " + std::to_string(step));
			deep_scan::countFile(options, 1000);
			for (int tick = 0; tick < 40 && !options.stopped(); ++tick) std::this_thread::sleep_for(std::chrono::milliseconds(10));
		}
		return ScanResult{};
	}
	std::expected<void, Error> clean(std::span<const fs::path>, const CleanOptions&) const override { return {}; }
};

template <typename Predicate>
bool waitFor(Predicate&& done, int timeoutMs);

// The log is written in small batches a few milliseconds after the events, like a user would see it.
bool logHas(QPlainTextEdit* log, const QString& text, int timeoutMs = 3000);

template <typename Predicate>
bool waitFor(Predicate&& done, int timeoutMs) {
	QElapsedTimer timer;
	timer.start();
	while (!done()) {
		if (timer.elapsed() > timeoutMs) return false;
		QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
		QThread::msleep(5);
	}
	return true;
}

void collectRows(QTreeWidgetItem* item, std::vector<QTreeWidgetItem*>& rows) {
	for (int index = 0; index < item->childCount(); ++index) {
		rows.push_back(item->child(index));
		collectRows(item->child(index), rows);
	}
}

// Rows of the findings tree that can be ticked: findings carry a risk label, source headers do not.
bool logHas(QPlainTextEdit* log, const QString& text, int timeoutMs) {
	return waitFor([&] { return log->toPlainText().contains(text); }, timeoutMs);
}

std::vector<QTreeWidgetItem*> tickableRows(QTreeWidget* tree) {
	std::vector<QTreeWidgetItem*> rows;
	for (int top = 0; top < tree->topLevelItemCount(); ++top) collectRows(tree->topLevelItem(top), rows);
	std::erase_if(rows, [](QTreeWidgetItem* row) {
		return !(row->flags() & Qt::ItemIsUserCheckable) || (row->text(2) != "Safe" && row->text(2) != "Caution");
	});
	return rows;
}

QTreeWidgetItem* rowNamed(QTreeWidget* tree, const QString& name) {
	std::vector<QTreeWidgetItem*> rows;
	for (int top = 0; top < tree->topLevelItemCount(); ++top) collectRows(tree->topLevelItem(top), rows);
	for (auto* row : rows) {
		if (row->text(0) == name) return row;
	}
	return nullptr;
}

std::size_t checkedCount(const std::vector<QTreeWidgetItem*>& rows) {
	return static_cast<std::size_t>(std::ranges::count_if(rows, [](QTreeWidgetItem* row) { return row->checkState(0) == Qt::Checked; }));
}

void screenshot(QWidget& window, const char* name) {
	const char* directory = std::getenv("SYSSWEEPER_SCREENSHOT_DIR");
	if (directory == nullptr) return;
	fs::create_directories(directory);
	window.grab().save(QString::fromStdString((fs::path(directory) / name).string()));
}

} // namespace

int main(int argc, char** argv) {
	const auto root = testing::makeRoot("gui");
	const auto home = root / "home";
	::unsetenv("XDG_DATA_HOME");
	::unsetenv("XDG_CACHE_HOME");
	::unsetenv("XDG_CONFIG_HOME");
	::setenv("HOME", home.c_str(), 1);

	// A pretend home folder with something of every kind to find.
	testing::writeText(home / ".config/syssweeper/rules/gui.json", R"({"rules":[
		{"name":"Test app cache","path":"${HOME}/.cache/test-app","risk":"safe","description":"Cache of the test app"},
		{"name":"Test cookies","path":"${HOME}/.config/test/Cookies","risk":"caution","description":"Login cookies of the test app"}]})");
	for (int index = 0; index < 3; ++index)
		testing::writeFile(home / ".cache/test-app" / ("blob" + std::to_string(index) + ".bin"), 2 * MiB);
	testing::writeText(home / ".config/test/Cookies", std::string(2048, 'c'));
	testing::writeFile(home / ".cache/appcache/blob.bin", 12 * MiB);
	testing::writeFile(home / ".cargo/registry/cache/archive.bin", 3 * MiB);
	testing::writeFile(home / ".cargo/registry/cache/other.bin", 2 * MiB);
	testing::writeFile(home / "Downloads/old.iso", 4 * MiB);
	testing::setAge(home / "Downloads/old.iso", std::chrono::hours(24 * 100));
	testing::writeFile(home / ".local/share/Trash/files/dropped.bin", 2 * MiB);
	testing::writeText(home / ".local/share/Trash/info/dropped.bin.trashinfo", "[Trash Info]\nPath=/tmp/dropped.bin\n");

	QApplication app(argc, argv);
	theme::apply(app);
	Engine engine;
	engine.addModule(std::make_unique<SlowModule>());
	MainWindow window(engine);
	window.setConfirmBeforeCleaning(false);
	window.resize(1240, 820);
	window.show();

	auto* scanButton = window.findChild<QPushButton*>("scanButton");
	auto* stopButton = window.findChild<QPushButton*>("stopButton");
	auto* cleanButton = window.findChild<QPushButton*>("cleanButton");
	auto* selectAll = window.findChild<QPushButton*>("selectAllButton");
	auto* selectNone = window.findChild<QPushButton*>("selectNoneButton");
	auto* selectSafe = window.findChild<QPushButton*>("selectSafeButton");
	auto* sourcesNone = window.findChild<QPushButton*>("sourcesNoneButton");
	auto* tree = window.findChild<QTreeWidget*>("findingsTree");
	auto* log = window.findChild<QPlainTextEdit*>("activityLog");
	auto* summaryTitle = window.findChild<QLabel*>("summaryTitle");
	auto* minSize = window.findChild<QSpinBox*>("minSizeSpin");
	CHECK(scanButton && stopButton && cleanButton && selectAll && selectNone && selectSafe && sourcesNone && tree && log && summaryTitle && minSize);
	if (!scanButton || !stopButton || !cleanButton || !selectAll || !selectNone || !selectSafe || !sourcesNone || !tree || !log ||
		!summaryTitle || !minSize) return testing::finish("gui");

	// before any scan: nothing to select or clean
	CHECK(!cleanButton->isEnabled() && !selectAll->isEnabled());
	CHECK(scanButton->isEnabled() && !stopButton->isVisible());
	screenshot(window, "1-initial.png");

	// Only the sources this test cares about (the others depend on what the machine has installed).
	sourcesNone->click();
	for (const auto* name : {"source:rules", "source:home-deep-scan", "source:slow-test"}) {
		auto* check = window.findChild<QCheckBox*>(name);
		CHECK(check != nullptr);
		if (check != nullptr) check->setChecked(true);
	}
	minSize->setValue(1);

	// ---- scanning: the window stays responsive and the log fills up WHILE the scan runs --------------
	scanButton->click();
	CHECK(window.busy());
	CHECK(!scanButton->isEnabled());
	int responsiveTicks = 0;
	bool sawLiveStep = false;
	bool sawLiveStatus = false;
	bool stopShown = false;
	QElapsedTimer scanTimer;
	scanTimer.start();
	while (window.busy() && scanTimer.elapsed() < 40000) {
		QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
		QThread::msleep(10);
		++responsiveTicks;
		const auto text = log->toPlainText();
		if (window.busy() && text.contains("slow step 1") && !sawLiveStep) {
			sawLiveStep = true;
			screenshot(window, "2-scanning.png");
		}
		if (window.busy() && window.findChild<QLabel*>("statusLabel")->text().startsWith("Scanning")) sawLiveStatus = true;
		stopShown = stopShown || stopButton->isVisible();
	}
	CHECK(!window.busy());
	CHECK(sawLiveStep);       // a line written during the scan showed up before the scan was over
	CHECK(sawLiveStatus);     // and so did the status line
	CHECK(stopShown);         // the Stop button was offered while scanning
	CHECK(responsiveTicks > 20);

	CHECK(logHas(log, "Pre-selected for you"));
	const auto text = log->toPlainText();
	CHECK(text.contains("Scan started"));
	CHECK(text.contains("Scan finished"));
	CHECK(text.contains("Looked at"));         // how much was scanned
	CHECK(text.contains("You can clean"));     // how much could be cleaned, with sizes
	CHECK(text.contains("bytes)"));            // exact byte counts
	CHECK(text.contains("Test app cache"));    // per-finding lines with sizes appear in the log
	CHECK(text.contains("MiB"));

	// ---- findings ----------------------------------------------------------------------------------
	auto rows = tickableRows(tree);
	CHECK(rows.size() >= 8);
	const auto safeRows = static_cast<std::size_t>(std::ranges::count_if(rows, [](auto* row) { return row->text(2) == "Safe"; }));
	CHECK(safeRows >= 3 && safeRows < rows.size());
	CHECK(selectAll->isEnabled());
	screenshot(window, "3-results.png");

	// "Select all" really selects everything that can be selected
	selectAll->click();
	rows = tickableRows(tree);
	CHECK(checkedCount(rows) == rows.size());
	CHECK(summaryTitle->text().endsWith("selected") && summaryTitle->text().contains("MiB"));
	CHECK(cleanButton->isEnabled());
	CHECK(logHas(log, "Selected every item"));
	screenshot(window, "4-all-selected.png");

	selectNone->click();
	rows = tickableRows(tree);
	CHECK(checkedCount(rows) == 0);
	CHECK(summaryTitle->text() == "Nothing selected");
	CHECK(!cleanButton->isEnabled());

	selectSafe->click();
	rows = tickableRows(tree);
	std::size_t wronglyChecked = 0;
	for (auto* row : rows) {
		const bool shouldBeChecked = row->text(2) == "Safe";
		if ((row->checkState(0) == Qt::Checked) != shouldBeChecked) ++wronglyChecked;
	}
	CHECK(wronglyChecked == 0);

	// ticking a whole source ticks what is inside it
	QTreeWidgetItem* header = nullptr;
	for (int top = 0; top < tree->topLevelItemCount(); ++top)
		if (tree->topLevelItem(top)->text(0) == "Known caches and temporary data") header = tree->topLevelItem(top);
	CHECK(header != nullptr);
	if (header != nullptr) {
		selectNone->click();
		header->setCheckState(0, Qt::Checked);
		std::vector<QTreeWidgetItem*> inside;
		collectRows(header, inside);
		std::erase_if(inside, [](auto* row) { return !(row->flags() & Qt::ItemIsUserCheckable); });
		CHECK(!inside.empty() && checkedCount(inside) == inside.size());
		QCoreApplication::processEvents();
		QThread::msleep(300); // the summary refreshes a moment after a click
		QCoreApplication::processEvents();
		CHECK(summaryTitle->text() != "Nothing selected");
	}

	// ---- cleaning: only the ticked items are touched, the log reports sizes, the list is updated -----
	selectNone->click();
	auto* testCache = rowNamed(tree, "Test app cache");
	CHECK(testCache != nullptr);
	if (testCache != nullptr) {
		testCache->setCheckState(0, Qt::Checked);
		QThread::msleep(250);
		QCoreApplication::processEvents();
	}
	CHECK(cleanButton->isEnabled());
	cleanButton->click();
	CHECK(waitFor([&] { return !window.busy(); }, 20000));
	CHECK(logHas(log, "only frees disk space once you empty the Trash"));
	const auto cleanText = log->toPlainText();
	CHECK(cleanText.contains("Cleaning 1 item"));
	CHECK(cleanText.contains("Moved to Trash"));
	CHECK(cleanText.contains("Cleanup finished"));
	CHECK(cleanText.contains("6.0 MiB"));               // the size of what was cleaned
	CHECK(cleanText.contains("only frees disk space once you empty the Trash"));
	CHECK(!fs::exists(home / ".cache/test-app"));
	CHECK(fs::exists(home / ".config/test/Cookies"));   // unticked items are left alone
	CHECK(fs::exists(home / ".cache/appcache/blob.bin"));
	CHECK(rowNamed(tree, "Test app cache") == nullptr);
	screenshot(window, "5-after-clean.png");

	// ---- a file nested inside a folder finding can be cleaned on its own (it used to be skipped) -------
	scanButton->click();
	CHECK(waitFor([&] { return !window.busy(); }, 40000));
	selectNone->click();
	auto* nested = rowNamed(tree, "archive.bin");
	CHECK(nested != nullptr && nested->parent() != nullptr && nested->parent()->text(0) != "Home folder");
	if (nested != nullptr) {
		nested->setCheckState(0, Qt::Checked);
		QThread::msleep(250);
		QCoreApplication::processEvents();
		cleanButton->click();
		CHECK(waitFor([&] { return !window.busy(); }, 20000));
		CHECK(!fs::exists(home / ".cargo/registry/cache/archive.bin"));
		CHECK(fs::exists(home / ".cargo/registry/cache/other.bin"));
		CHECK(logHas(log, "archive.bin"));
	}

	// ---- stopping a scan -------------------------------------------------------------------------------
	log->clear();
	scanButton->click();
	CHECK(waitFor([&] { return log->toPlainText().contains("slow step 1"); }, 20000));
	stopButton->click();
	QElapsedTimer stopTimer;
	stopTimer.start();
	CHECK(waitFor([&] { return !window.busy(); }, 40000));
	CHECK(logHas(log, "Scan stopped"));
	CHECK(log->toPlainText().contains("Stop requested"));
	CHECK(!log->toPlainText().contains("slow step 3"));

	window.close();
	fs::remove_all(root);
	return testing::finish("gui");
}
