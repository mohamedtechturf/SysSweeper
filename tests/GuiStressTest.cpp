#include "TestSupport.hpp"

#include "core/Engine.hpp"
#include "ui/MainWindow.hpp"
#include "ui/Theme.hpp"

#include <QApplication>
#include <QCheckBox>
#include <QElapsedTimer>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QThread>
#include <QTreeWidget>

using namespace syssweeper;
namespace fs = std::filesystem;

namespace {
struct Pulse {
	QElapsedTimer clock;
	qint64 longest = 0;
	void begin() { clock.start(); longest = 0; }
	// Call once per event-loop turn: how long was the window unresponsive since the last turn?
	void turn() {
		const auto gap = clock.restart();
		longest = std::max(longest, gap);
	}
};

template <typename Predicate>
bool pump(Predicate&& done, int timeoutMs, Pulse& pulse) {
	QElapsedTimer timer;
	timer.start();
	pulse.begin();
	while (!done()) {
		if (timer.elapsed() > timeoutMs) return false;
		QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
		pulse.turn();
		QThread::msleep(2);
		pulse.clock.restart(); // do not count our own sleep
	}
	return true;
}
} // namespace

int main(int argc, char** argv) {
	constexpr int trashed = 6000; // more than a standard scan lists (5,000)
	const auto root = testing::makeRoot("guistress");
	const auto home = root / "home";
	::unsetenv("XDG_DATA_HOME");
	::unsetenv("XDG_CACHE_HOME");
	::setenv("HOME", home.c_str(), 1);
	for (int index = 0; index < trashed; ++index) {
		const auto name = "item" + std::to_string(index) + ".dat";
		testing::writeText(home / ".local/share/Trash/files" / name, std::string(1 + static_cast<std::size_t>(index % 97), 'x'));
		testing::writeText(home / ".local/share/Trash/info" / (name + ".trashinfo"), "[Trash Info]\nPath=/tmp/" + name + "\n");
	}

	QApplication app(argc, argv);
	theme::apply(app);
	Engine engine;
	MainWindow window(engine);
	window.setConfirmBeforeCleaning(false);
	window.resize(1240, 820);
	window.show();
	auto* scan = window.findChild<QPushButton*>("scanButton");
	auto* clean = window.findChild<QPushButton*>("cleanButton");
	auto* selectAll = window.findChild<QPushButton*>("selectAllButton");
	auto* sourcesNone = window.findChild<QPushButton*>("sourcesNoneButton");
	auto* tree = window.findChild<QTreeWidget*>("findingsTree");
	auto* log = window.findChild<QPlainTextEdit*>("activityLog");
	CHECK(scan && clean && selectAll && sourcesNone && tree && log);
	if (!scan || !clean || !selectAll || !sourcesNone || !tree || !log) return testing::finish("gui-stress");
	sourcesNone->click();
	window.findChild<QCheckBox*>("source:home-deep-scan")->setChecked(true);

	Pulse pulse;
	QElapsedTimer total;
	total.start();
	scan->click();
	CHECK(pump([&] { return !window.busy(); }, 120000, pulse));
	const auto scanMs = total.elapsed();
	const auto scanStall = pulse.longest;

	// thousands of findings must not mean thousands of log lines, and the list must hold them all
	QThread::msleep(100);
	QCoreApplication::processEvents();
	const int logLines = log->blockCount();
	int rows = 0;
	std::function<void(QTreeWidgetItem*)> count = [&](QTreeWidgetItem* item) {
		for (int index = 0; index < item->childCount(); ++index) { ++rows; count(item->child(index)); }
	};
	for (int top = 0; top < tree->topLevelItemCount(); ++top) count(tree->topLevelItem(top));
	std::cout << "scan + list of " << rows << " rows took " << scanMs << " ms; longest freeze " << scanStall
		<< " ms; log lines " << logLines << '\n';
	CHECK(rows >= 5000);
	CHECK(logLines < 200);
	CHECK(scanStall < 500);

	total.restart();
	selectAll->click();
	const auto selectMs = total.elapsed();
	std::cout << "Select all took " << selectMs << " ms\n";
	CHECK(selectMs < 3000);
	CHECK(clean->isEnabled());

	total.restart();
	clean->click();
	CHECK(pump([&] { return !window.busy(); }, 120000, pulse));
	std::cout << "cleaning took " << total.elapsed() << " ms; longest freeze " << pulse.longest << " ms\n";
	CHECK(pulse.longest < 1500);
	std::size_t left = 0;
	for (const auto& entry : fs::directory_iterator(home / ".local/share/Trash/files")) { (void)entry; ++left; }
	CHECK(left < static_cast<std::size_t>(trashed - 4990)); // the listed items are gone

	window.close();
	fs::remove_all(root);
	return testing::finish("gui-stress");
}
