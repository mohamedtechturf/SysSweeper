#pragma once

#include "core/Engine.hpp"

#include <QElapsedTimer>
#include <QFutureWatcher>
#include <QMainWindow>
#include <QString>
#include <QTime>
#include <QTimer>

#include <functional>
#include <memory>
#include <stop_token>
#include <unordered_map>
#include <vector>

class QCheckBox;
class QComboBox;
class QLabel;
class QPlainTextEdit;
class QProcess;
class QProgressBar;
class QPushButton;
class QSpinBox;
class QStackedWidget;
class QTreeWidget;
class QTreeWidgetItem;

namespace syssweeper {

class MainWindow : public QMainWindow {
public:
	explicit MainWindow(Engine& engine, QWidget* parent = nullptr);
	~MainWindow() override;

	[[nodiscard]] bool busy() const { return state_ != State::Idle; }
	// Tests turn the confirmation dialog off; users always get it.
	void setConfirmBeforeCleaning(bool confirm) { confirmBeforeCleaning_ = confirm; }

protected:
	void closeEvent(QCloseEvent* event) override;

private:
	enum class State { Idle, Scanning, Building, Cleaning };

	struct Source {
		const IModule* module{};
		QCheckBox* check{};
	};

	struct Finding {
		int module{};                       // index into reports_
		const ScanItem* item{};
		QTreeWidgetItem* widget{};
		std::uintmax_t bytes{};             // size as shown; shrinks when part of it was cleaned
		bool checked{};
		bool removed{};
	};

	struct PendingLog {
		QTime time;
		LogLevel level{};
		QString module;
		QString message;
	};

	struct CleanStep {
		int module{};
		std::vector<const ScanItem*> items;
	};

	// ---- construction
	void buildUi();
	QWidget* buildTopBar();
	QWidget* buildSourcesPanel();
	QWidget* buildFindingsPanel();
	QWidget* buildLogPanel();
	void buildStatusBar();

	// ---- state and status
	void setState(State state);
	void updateControls();
	void setStatus(const QString& text);
	void showEmptyState(const QString& title, const QString& text);

	// ---- logging
	void appendLog(LogLevel level, const QString& module, const QString& message);
	void queueLog(LogLevel level, QString module, QString message);
	void scheduleLogFlush();
	void flushLog();
	[[nodiscard]] QString titleFor(const std::string& moduleName) const;

	// ---- scanning
	void startScan();
	void stopScan();
	void onScanFinished();
	void onStatsTick();
	void logScanSummary(std::chrono::milliseconds elapsed);
	[[nodiscard]] ScanScale currentScale() const;
	void updateScaleHint();

	// ---- result tree
	void clearResults();
	void beginBuild();
	void buildChunk();
	void finishBuild();
	void createItem(std::size_t order);
	void onItemChanged(QTreeWidgetItem* widget, int column);
	void showDetail(QTreeWidgetItem* widget);
	void showContextMenu(const QPoint& position);

	// ---- selection
	void applySelection(const std::function<bool(const Finding&)>& wanted, const QString& what);
	void setModuleChecked(int module, bool checked);
	void selectAllFindings();
	void selectNoFindings();
	void selectSafeFindings();
	void refreshHeader(int module);
	void refreshHeaderTotals(int module);
	void scheduleSummary();
	void updateSummary();
	[[nodiscard]] std::vector<const ScanItem*> checkedItems() const;

	// ---- cleaning
	void startClean();
	void runNextCleanStep();
	void runLocalStep(const CleanStep& step);
	void runPrivilegedStep(const CleanStep& step);
	void finishStep(const CleanStep& step, std::vector<CleanItemResult> results, const QString& problem);
	void finishClean();
	void removeCleaned();
	void logCleanItem(const QString& module, const CleanItemResult& result);

	// ---- log tools
	void copyLog();
	void saveLog();

	Engine& engine_;
	State state_{State::Idle};

	// widgets
	QPushButton* scanButton_{};
	QPushButton* stopButton_{};
	QPushButton* cleanButton_{};
	QPushButton* sourcesAllButton_{};
	QPushButton* sourcesNoneButton_{};
	QPushButton* selectAllButton_{};
	QPushButton* selectNoneButton_{};
	QPushButton* selectSafeButton_{};
	QPushButton* expandButton_{};
	QPushButton* collapseButton_{};
	QComboBox* scaleCombo_{};
	QLabel* scaleHint_{};
	QSpinBox* minSizeSpin_{};
	QCheckBox* mountedCheck_{};
	QStackedWidget* findingsStack_{};
	QLabel* emptyTitle_{};
	QLabel* emptyText_{};
	QTreeWidget* tree_{};
	QLabel* findingsBadge_{};
	QLabel* detailLabel_{};
	QLabel* summaryTitle_{};
	QLabel* summaryDetail_{};
	QPlainTextEdit* log_{};
	QLabel* statusLabel_{};
	QLabel* statusStats_{};
	QProgressBar* progress_{};

	std::vector<Source> sources_;

	// scan
	std::stop_source stopSource_;
	std::shared_ptr<ScanStats> stats_;
	QFutureWatcher<std::shared_ptr<std::vector<ModuleReport>>> scanWatcher_;
	QTimer statsTimer_;
	QElapsedTimer scanClock_;
	std::vector<ModuleReport> reports_;
	std::unordered_map<std::string, QString> titles_;

	// results
	std::vector<Finding> findings_;
	std::vector<QTreeWidgetItem*> headers_;                       // one per report, may be null
	std::vector<std::vector<int>> moduleFindings_;                // finding indexes per report
	std::vector<std::unordered_map<std::string, QTreeWidgetItem*>> itemByPath_;
	std::vector<std::uintmax_t> moduleMaxBytes_;
	std::vector<std::size_t> buildOrder_;
	std::size_t buildIndex_{};
	SelectionSummary selection_{};
	bool confirmBeforeCleaning_{true};
	bool updatingChecks_{false};
	QTimer summaryTimer_;

	// log
	std::vector<PendingLog> pendingLog_;
	QTimer logTimer_;

	// cleaning
	std::vector<CleanStep> plan_;
	std::size_t stepIndex_{};
	std::vector<CleanItemResult> cleanResults_;
	QElapsedTimer cleanClock_;
	QFutureWatcher<std::shared_ptr<ModuleCleanReport>> cleanWatcher_;
	std::size_t loggedCleanItems_{};
	QProcess* helper_{};

	// settings of the last scan: the privileged helper must repeat exactly the same scan
	int lastMinSizeMiB_{250};
	ScanScale lastScale_{ScanScale::Standard};
	bool lastMounted_{false};
};

} // namespace syssweeper
