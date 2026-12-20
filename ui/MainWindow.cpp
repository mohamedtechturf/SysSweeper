#include "ui/MainWindow.hpp"

#include "core/PathUtil.hpp"
#include "core/Report.hpp"
#include "ui/Theme.hpp"

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QCloseEvent>
#include <QComboBox>
#include <QCoreApplication>
#include <QDate>
#include <QDesktopServices>
#include <QFile>
#include <QFileDialog>
#include <QFontDatabase>
#include <QFrame>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QMenu>
#include <QMessageBox>
#include <QMetaObject>
#include <QPainter>
#include <QPixmap>
#include <QPlainTextEdit>
#include <QProcess>
#include <QProgressBar>
#include <QPushButton>
#include <QScrollArea>
#include <QScrollBar>
#include <QShortcut>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QSplitter>
#include <QStackedWidget>
#include <QStatusBar>
#include <QStyle>
#include <QStyledItemDelegate>
#include <QTextStream>
#include <QTreeWidget>
#include <QUrl>
#include <QVBoxLayout>
#include <QtConcurrent>

#include <algorithm>
#include <numeric>
#include <unistd.h>
#include <unordered_set>

// Qt resources must be initialised from the global namespace so they are linked in from the static library.
static void initGuiResources() { Q_INIT_RESOURCE(resources); }

namespace syssweeper {
namespace {

constexpr int SizeRole = Qt::UserRole + 1;      // exact size in bytes
constexpr int FractionRole = Qt::UserRole + 2;  // size relative to the largest row of the source (0..1)
constexpr int FindingRole = Qt::UserRole + 3;   // index into findings_, -1 for source headers
constexpr int HeaderRole = Qt::UserRole + 4;    // index into reports_ for source headers, -1 otherwise
constexpr std::uintmax_t mebibyte = 1024ULL * 1024ULL;

QString qs(const std::string& value) { return QString::fromStdString(value); }
QString sizeText(std::uintmax_t bytes) { return qs(formatBytes(bytes)); }

QString shortPath(const std::filesystem::path& path) { return qs(displayPath(path)); }

QString elided(const QString& text, int maxLength) {
	return text.size() <= maxLength ? text : QString::fromUtf8("\xE2\x80\xA6") + text.right(maxLength - 1);
}

QPixmap dotPixmap(const QColor& color) {
	QPixmap pixmap(20, 20);
	pixmap.setDevicePixelRatio(2.0);
	pixmap.fill(Qt::transparent);
	QPainter painter(&pixmap);
	painter.setRenderHint(QPainter::Antialiasing);
	painter.setPen(Qt::NoPen);
	painter.setBrush(color);
	painter.drawEllipse(QRectF(1.0, 1.0, 8.0, 8.0));
	return pixmap;
}

const char* levelColor(LogLevel level) {
	switch (level) {
	case LogLevel::Success: return theme::safe;
	case LogLevel::Warning: return theme::caution;
	case LogLevel::Error: return theme::danger;
	case LogLevel::Info: break;
	}
	return theme::text;
}

void setRole(QWidget* widget, const char* role) { widget->setProperty("role", role); }

QPushButton* makeButton(const QString& text, const char* role, const QString& tooltip, const char* objectName) {
	auto* button = new QPushButton(text);
	if (role != nullptr) setRole(button, role);
	button->setToolTip(tooltip);
	button->setObjectName(objectName);
	button->setCursor(Qt::PointingHandCursor);
	return button;
}

QLabel* makeLabel(const QString& text, const char* role, bool wrap = false) {
	auto* label = new QLabel(text);
	setRole(label, role);
	label->setWordWrap(wrap);
	return label;
}

QFrame* makeCard() {
	auto* card = new QFrame;
	setRole(card, "card");
	return card;
}

QFrame* makeDivider() {
	auto* divider = new QFrame;
	setRole(divider, "divider");
	divider->setFrameShape(QFrame::HLine);
	return divider;
}

// Sorts numerically by size and case-insensitively by name.
class FindingItem : public QTreeWidgetItem {
public:
	using QTreeWidgetItem::QTreeWidgetItem;
	bool operator<(const QTreeWidgetItem& other) const override {
		const int column = treeWidget() != nullptr ? treeWidget()->sortColumn() : 0;
		if (column == 1) return data(1, SizeRole).toULongLong() < other.data(1, SizeRole).toULongLong();
		return text(column).localeAwareCompare(other.text(column)) < 0;
	}
};

// Draws the size right-aligned with a thin bar underneath that shows its share of the largest row.
class SizeDelegate : public QStyledItemDelegate {
public:
	using QStyledItemDelegate::QStyledItemDelegate;
	void paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const override {
		QStyleOptionViewItem opt(option);
		initStyleOption(&opt, index);
		const QString label = opt.text;
		opt.text.clear();
		const QWidget* widget = opt.widget;
		QStyle* style = widget != nullptr ? widget->style() : QApplication::style();
		style->drawControl(QStyle::CE_ItemViewItem, &opt, painter, widget);
		const QRect area = opt.rect.adjusted(8, 0, -12, 0);
		const double fraction = index.data(FractionRole).toDouble();
		if (fraction > 0.0) {
			painter->save();
			painter->setRenderHint(QPainter::Antialiasing);
			QColor color(theme::accent);
			color.setAlpha((opt.state & QStyle::State_Selected) != 0 ? 230 : 140);
			const QRectF bar(area.left(), area.bottom() - 4.0, std::max(2.0, area.width() * std::min(fraction, 1.0)), 3.0);
			painter->setPen(Qt::NoPen);
			painter->setBrush(color);
			painter->drawRoundedRect(bar, 1.5, 1.5);
			painter->restore();
		}
		painter->save();
		painter->setFont(opt.font);
		painter->setPen(opt.palette.color(QPalette::Text));
		painter->drawText(area.adjusted(0, 0, 0, -5), Qt::AlignRight | Qt::AlignVCenter, label);
		painter->restore();
	}
};

} // namespace

// ---------------------------------------------------------------------------------------------
// construction
// ---------------------------------------------------------------------------------------------

MainWindow::MainWindow(Engine& engine, QWidget* parent) : QMainWindow(parent), engine_(engine) {
	initGuiResources();
	for (const auto* module : engine_.availableModules()) titles_[module->name()] = qs(module->title());
	buildUi();

	connect(&scanWatcher_, &QFutureWatcher<std::shared_ptr<std::vector<ModuleReport>>>::finished, this,
		[this] { onScanFinished(); });
	connect(&cleanWatcher_, &QFutureWatcher<std::shared_ptr<ModuleCleanReport>>::finished, this, [this] {
		const auto report = cleanWatcher_.result();
		if (stepIndex_ >= plan_.size()) return;
		finishStep(plan_[stepIndex_], std::move(report->items), qs(report->error));
	});
	statsTimer_.setInterval(120);
	connect(&statsTimer_, &QTimer::timeout, this, [this] { onStatsTick(); });
	summaryTimer_.setSingleShot(true);
	summaryTimer_.setInterval(120);
	connect(&summaryTimer_, &QTimer::timeout, this, [this] { updateSummary(); });
	logTimer_.setSingleShot(true);
	logTimer_.setInterval(40);
	connect(&logTimer_, &QTimer::timeout, this, [this] { flushLog(); });

	setState(State::Idle);
	updateSummary();
	appendLog(LogLevel::Info, {}, "Ready. Choose what to scan, then press Scan. Nothing is changed until you press Clean.");
}

MainWindow::~MainWindow() {
	stopSource_.request_stop();
	scanWatcher_.waitForFinished();
	cleanWatcher_.waitForFinished();
	if (helper_ != nullptr) {
		helper_->disconnect();
		helper_->kill();
		helper_->waitForFinished(2000);
	}
}

void MainWindow::buildUi() {
	setWindowTitle("SysSweeper");
	setWindowIcon(QIcon(":/icons/syssweeper.png"));
	resize(1240, 820);
	setMinimumSize(1020, 660);

	auto* root = new QWidget;
	root->setObjectName("root");
	setCentralWidget(root);
	auto* layout = new QVBoxLayout(root);
	layout->setContentsMargins(0, 0, 0, 0);
	layout->setSpacing(0);
	layout->addWidget(buildTopBar());

	auto* body = new QWidget;
	auto* bodyLayout = new QHBoxLayout(body);
	bodyLayout->setContentsMargins(16, 16, 16, 12);
	auto* splitter = new QSplitter(Qt::Horizontal);
	splitter->setChildrenCollapsible(false);
	splitter->setHandleWidth(14);
	splitter->addWidget(buildSourcesPanel());
	auto* right = new QSplitter(Qt::Vertical);
	right->setChildrenCollapsible(false);
	right->setHandleWidth(14);
	right->addWidget(buildFindingsPanel());
	right->addWidget(buildLogPanel());
	right->setStretchFactor(0, 3);
	right->setStretchFactor(1, 2);
	splitter->addWidget(right);
	splitter->setStretchFactor(0, 0);
	splitter->setStretchFactor(1, 1);
	splitter->setSizes({340, 900});
	bodyLayout->addWidget(splitter);
	layout->addWidget(body, 1);
	buildStatusBar();

	auto* scanShortcut = new QShortcut(QKeySequence(Qt::Key_F5), this);
	connect(scanShortcut, &QShortcut::activated, this, [this] { startScan(); });
	auto* stopShortcut = new QShortcut(QKeySequence(Qt::Key_Escape), this);
	connect(stopShortcut, &QShortcut::activated, this, [this] { stopScan(); });
}

QWidget* MainWindow::buildTopBar() {
	auto* bar = new QFrame;
	bar->setObjectName("topBar");
	auto* layout = new QHBoxLayout(bar);
	layout->setContentsMargins(22, 12, 22, 12);
	layout->setSpacing(14);

	auto* icon = new QLabel;
	icon->setPixmap(QPixmap(":/icons/syssweeper.png").scaled(38, 38, Qt::KeepAspectRatio, Qt::SmoothTransformation));
	layout->addWidget(icon);
	auto* titles = new QVBoxLayout;
	titles->setSpacing(0);
	titles->addWidget(makeLabel("SysSweeper", "appTitle"));
	titles->addWidget(makeLabel("See what's using your disk space and clean it!", "appTagline"));
	layout->addLayout(titles);
	layout->addStretch(1);

	scanButton_ = makeButton("Scan", "primary",
		"Look through the selected sources for things you can clean (F5).\nThis only reads files; nothing is deleted.", "scanButton");
	stopButton_ = makeButton("Stop", nullptr, "Stop the scan that is running (Esc). Results found so far are kept.", "stopButton");
	layout->addWidget(stopButton_);
	layout->addWidget(scanButton_);
	connect(scanButton_, &QPushButton::clicked, this, [this] { startScan(); });
	connect(stopButton_, &QPushButton::clicked, this, [this] { stopScan(); });
	return bar;
}

QWidget* MainWindow::buildSourcesPanel() {
	auto* card = makeCard();
	card->setMinimumWidth(320);
	card->setMaximumWidth(420);
	auto* layout = new QVBoxLayout(card);
	layout->setContentsMargins(16, 14, 16, 14);
	layout->setSpacing(8);

	auto* header = new QHBoxLayout;
	header->addWidget(makeLabel("What to scan", "cardTitle"));
	header->addStretch(1);
	sourcesAllButton_ = makeButton("Check all", "link", "Tick every source below", "sourcesAllButton");
	sourcesNoneButton_ = makeButton("Uncheck all", "link", "Untick every source below", "sourcesNoneButton");
	header->addWidget(sourcesAllButton_);
	header->addWidget(sourcesNoneButton_);
	layout->addLayout(header);
	layout->addWidget(makeLabel("Tick the places SysSweeper should look in.", "muted", true));

	auto* scroll = new QScrollArea;
	scroll->setWidgetResizable(true);
	scroll->setFrameShape(QFrame::NoFrame);
	scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
	auto* content = new QWidget;
	auto* contentLayout = new QVBoxLayout(content);
	contentLayout->setContentsMargins(0, 4, 6, 4);
	contentLayout->setSpacing(10);

	const auto addGroup = [&](const QString& title, const QString& note, bool needsAdmin) {
		bool any = false;
		for (const auto* module : engine_.availableModules()) {
			if (module->requiresRoot() != needsAdmin) continue;
			if (!any) {
				contentLayout->addWidget(makeLabel(title, "sectionTitle"));
				if (!note.isEmpty()) contentLayout->addWidget(makeLabel(note, "faint", true));
				any = true;
			}
			auto* row = new QWidget;
			auto* rowLayout = new QVBoxLayout(row);
			rowLayout->setContentsMargins(0, 0, 0, 0);
			rowLayout->setSpacing(1);
			auto* check = new QCheckBox(qs(module->title()));
			setRole(check, "source");
			check->setChecked(true);
			check->setObjectName(qs("source:" + module->name()));
			check->setToolTip(qs(module->summary()));
			auto* description = makeLabel(qs(module->summary()), "muted", true);
			description->setContentsMargins(27, 0, 0, 0);
			rowLayout->addWidget(check);
			rowLayout->addWidget(description);
			contentLayout->addWidget(row);
			sources_.push_back(Source{module, check});
		}
	};
	addGroup("Your account", {}, false);
	addGroup("Whole system", "Cleaning these asks for your administrator password.", true);
	contentLayout->addStretch(1);
	scroll->setWidget(content);
	layout->addWidget(scroll, 1);

	layout->addWidget(makeDivider());
	auto* options = new QGridLayout;
	options->setContentsMargins(0, 2, 0, 0);
	options->setHorizontalSpacing(10);
	options->setVerticalSpacing(6);
	options->setColumnStretch(1, 1);

	options->addWidget(makeLabel("Scan size", "muted"), 0, 0);
	scaleCombo_ = new QComboBox;
	scaleCombo_->setObjectName("scaleCombo");
	scaleCombo_->addItem("Quick", static_cast<int>(ScanScale::Quick));
	scaleCombo_->addItem("Standard", static_cast<int>(ScanScale::Standard));
	scaleCombo_->addItem("Large", static_cast<int>(ScanScale::Large));
	scaleCombo_->addItem("Exhaustive", static_cast<int>(ScanScale::Exhaustive));
	scaleCombo_->setCurrentIndex(1);
	scaleCombo_->setToolTip("How many files and folders each deep scan may look at.\nBigger scans find more but take longer.");
	options->addWidget(scaleCombo_, 0, 1);
	scaleHint_ = makeLabel({}, "faint", true);
	options->addWidget(scaleHint_, 1, 0, 1, 2);

	options->addWidget(makeLabel("Large files", "muted"), 2, 0);
	minSizeSpin_ = new QSpinBox;
	minSizeSpin_->setObjectName("minSizeSpin");
	minSizeSpin_->setRange(1, 1048576);
	minSizeSpin_->setValue(250);
	minSizeSpin_->setSingleStep(50);
	minSizeSpin_->setSuffix(" MiB or bigger");
	minSizeSpin_->setGroupSeparatorShown(true);
	minSizeSpin_->setToolTip("Deep scans list files at least this big so you can decide what to do with them.");
	options->addWidget(minSizeSpin_, 2, 1);
	options->addWidget(makeLabel(
		"Minimum size for large-file results in deep scans. Lower it to find smaller files; every result is shown for review.",
		"faint", true), 3, 0, 1, 2);

	mountedCheck_ = new QCheckBox("Also scan mounted drives");
	mountedCheck_->setObjectName("mountedCheck");
	mountedCheck_->setToolTip("Include drives mounted under /mnt, /media or /run/media in the deep scan of your home folder.");
	options->addWidget(mountedCheck_, 4, 0, 1, 2);
	layout->addLayout(options);

	connect(sourcesAllButton_, &QPushButton::clicked, this, [this] { for (auto& source : sources_) source.check->setChecked(true); });
	connect(sourcesNoneButton_, &QPushButton::clicked, this, [this] { for (auto& source : sources_) source.check->setChecked(false); });
	connect(scaleCombo_, &QComboBox::currentIndexChanged, this, [this](int) { updateScaleHint(); });
	updateScaleHint();
	return card;
}

QWidget* MainWindow::buildFindingsPanel() {
	auto* card = makeCard();
	auto* layout = new QVBoxLayout(card);
	layout->setContentsMargins(16, 14, 16, 14);
	layout->setSpacing(8);

	auto* header = new QHBoxLayout;
	header->setSpacing(6);
	header->addWidget(makeLabel("Scan results", "cardTitle"));
	findingsBadge_ = makeLabel({}, "badge");
	findingsBadge_->hide();
	header->addWidget(findingsBadge_);
	header->addStretch(1);
	selectAllButton_ = makeButton("Select all", "link", "Tick every item in the list", "selectAllButton");
	selectNoneButton_ = makeButton("Select none", "link", "Untick every item in the list", "selectNoneButton");
	selectSafeButton_ = makeButton("Safe only", "link", "Tick only the items marked Safe and untick the rest", "selectSafeButton");
	expandButton_ = makeButton("Expand", "link", "Open every group in the list", "expandButton");
	collapseButton_ = makeButton("Collapse", "link", "Close every group in the list", "collapseButton");
	for (auto* button : {selectAllButton_, selectNoneButton_, selectSafeButton_, expandButton_, collapseButton_}) header->addWidget(button);
	layout->addLayout(header);

	findingsStack_ = new QStackedWidget;
	auto* empty = new QWidget;
	auto* emptyLayout = new QVBoxLayout(empty);
	emptyLayout->addStretch(1);
	emptyTitle_ = makeLabel({}, "emptyTitle");
	emptyTitle_->setAlignment(Qt::AlignCenter);
	emptyText_ = makeLabel({}, "emptyText", true);
	emptyText_->setAlignment(Qt::AlignCenter);
	emptyLayout->addWidget(emptyTitle_);
	emptyLayout->addWidget(emptyText_);
	emptyLayout->addStretch(2);
	findingsStack_->addWidget(empty);

	tree_ = new QTreeWidget;
	tree_->setObjectName("findingsTree");
	tree_->setColumnCount(4);
	tree_->setHeaderLabels({"Name", "Size", "Risk", "On clean"});
	tree_->setUniformRowHeights(true);
	tree_->setIndentation(18);
	tree_->setSelectionMode(QAbstractItemView::SingleSelection);
	tree_->setContextMenuPolicy(Qt::CustomContextMenu);
	tree_->setItemDelegateForColumn(1, new SizeDelegate(tree_));
	tree_->header()->setStretchLastSection(false);
	tree_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
	for (const auto& [column, width] : {std::pair{1, 150}, std::pair{2, 96}, std::pair{3, 84}}) {
		tree_->header()->setSectionResizeMode(column, QHeaderView::Fixed);
		tree_->header()->resizeSection(column, width);
	}
	tree_->header()->setSortIndicatorShown(true);
	tree_->setToolTip({});
	findingsStack_->addWidget(tree_);
	layout->addWidget(findingsStack_, 1);

	detailLabel_ = makeLabel({}, "detail", true);
	detailLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse);
	detailLabel_->setMinimumHeight(38);
	detailLabel_->setText("Select a row to see its full path and what cleaning it does.");
	layout->addWidget(detailLabel_);
	layout->addWidget(makeDivider());

	auto* footer = new QHBoxLayout;
	footer->setSpacing(14);
	auto* summaryBox = new QVBoxLayout;
	summaryBox->setSpacing(0);
	summaryTitle_ = makeLabel({}, "bigNumber");
	summaryTitle_->setObjectName("summaryTitle");
	summaryDetail_ = makeLabel({}, "detail", true);
	summaryDetail_->setObjectName("summaryDetail");
	summaryBox->addWidget(summaryTitle_);
	summaryBox->addWidget(summaryDetail_);
	footer->addLayout(summaryBox, 1);
	cleanButton_ = makeButton("Clean selected", "danger",
		"Move the ticked items to the Trash or delete them, as shown in the \"On clean\" column.\nYou are asked to confirm first.",
		"cleanButton");
	footer->addWidget(cleanButton_);
	layout->addLayout(footer);

	connect(selectAllButton_, &QPushButton::clicked, this, [this] { selectAllFindings(); });
	connect(selectNoneButton_, &QPushButton::clicked, this, [this] { selectNoFindings(); });
	connect(selectSafeButton_, &QPushButton::clicked, this, [this] { selectSafeFindings(); });
	connect(expandButton_, &QPushButton::clicked, this, [this] { tree_->expandAll(); });
	connect(collapseButton_, &QPushButton::clicked, this, [this] { tree_->collapseAll(); tree_->expandToDepth(-1); });
	connect(cleanButton_, &QPushButton::clicked, this, [this] { startClean(); });
	connect(tree_, &QTreeWidget::itemChanged, this, [this](QTreeWidgetItem* widget, int column) { onItemChanged(widget, column); });
	connect(tree_, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem* current, QTreeWidgetItem*) { showDetail(current); });
	connect(tree_, &QWidget::customContextMenuRequested, this, [this](const QPoint& position) { showContextMenu(position); });

	showEmptyState("Ready when you are",
		"Choose what to scan on the left, then press Scan.\nSysSweeper only looks at first. Nothing is deleted until you press Clean selected.");
	return card;
}

QWidget* MainWindow::buildLogPanel() {
	auto* card = makeCard();
	auto* layout = new QVBoxLayout(card);
	layout->setContentsMargins(16, 14, 16, 14);
	layout->setSpacing(8);
	auto* header = new QHBoxLayout;
	header->addWidget(makeLabel("Activity", "cardTitle"));
	header->addWidget(makeLabel("live log of everything SysSweeper does", "faint"));
	header->addStretch(1);
	auto* copy = makeButton("Copy", "link", "Copy the whole log to the clipboard", "copyLogButton");
	auto* save = makeButton("Save\xE2\x80\xA6", "link", "Save the log as a text file", "saveLogButton");
	auto* clear = makeButton("Clear", "link", "Empty the log", "clearLogButton");
	for (auto* button : {copy, save, clear}) header->addWidget(button);
	layout->addLayout(header);

	log_ = new QPlainTextEdit;
	log_->setObjectName("activityLog");
	log_->setReadOnly(true);
	log_->setMaximumBlockCount(20000);
	log_->setLineWrapMode(QPlainTextEdit::WidgetWidth);
	auto font = QFontDatabase::systemFont(QFontDatabase::FixedFont);
	font.setPointSizeF(std::max(9.0, font.pointSizeF() - 0.5));
	log_->setFont(font);
	layout->addWidget(log_, 1);

	connect(copy, &QPushButton::clicked, this, [this] { copyLog(); });
	connect(save, &QPushButton::clicked, this, [this] { saveLog(); });
	connect(clear, &QPushButton::clicked, this, [this] { log_->clear(); });
	return card;
}

void MainWindow::buildStatusBar() {
	statusLabel_ = new QLabel;
	statusLabel_->setObjectName("statusLabel");
	statusStats_ = new QLabel;
	statusStats_->setObjectName("statusStats");
	progress_ = new QProgressBar;
	progress_->setFixedWidth(170);
	progress_->setTextVisible(false);
	statusBar()->setSizeGripEnabled(false);
	statusBar()->addWidget(statusLabel_, 1);
	statusBar()->addPermanentWidget(statusStats_);
	statusBar()->addPermanentWidget(progress_);
}

// ---------------------------------------------------------------------------------------------
// state and status
// ---------------------------------------------------------------------------------------------

void MainWindow::setState(State state) {
	state_ = state;
	updateControls();
}

void MainWindow::updateControls() {
	const bool idle = state_ == State::Idle;
	const bool hasFindings = !findings_.empty();
	scanButton_->setEnabled(idle);
	stopButton_->setEnabled(state_ == State::Scanning && !stopSource_.stop_requested());
	stopButton_->setVisible(state_ == State::Scanning);
	for (auto& source : sources_) source.check->setEnabled(idle);
	for (auto* widget : std::initializer_list<QWidget*>{sourcesAllButton_, sourcesNoneButton_, scaleCombo_,
			minSizeSpin_, mountedCheck_}) widget->setEnabled(idle);
	for (auto* button : {selectAllButton_, selectNoneButton_, selectSafeButton_, expandButton_, collapseButton_})
		button->setEnabled(idle && hasFindings);
	cleanButton_->setEnabled(idle && selection_.items != 0);
	progress_->setVisible(!idle);
	if (idle) statusStats_->clear();
}

void MainWindow::setStatus(const QString& text) { statusLabel_->setText(text); }

void MainWindow::showEmptyState(const QString& title, const QString& text) {
	emptyTitle_->setText(title);
	emptyText_->setText(text);
	findingsStack_->setCurrentIndex(0);
}

ScanScale MainWindow::currentScale() const {
	return static_cast<ScanScale>(scaleCombo_->currentData().toInt());
}

void MainWindow::updateScaleHint() {
	const auto limits = ScanLimits::forScale(currentScale());
	const QString files = limits.maxEntries == 0 ? QString("any number of files") :
		QString("up to %1 files").arg(qs(formatCount(limits.maxEntries)));
	QString speed;
	switch (currentScale()) {
	case ScanScale::Quick: speed = "Finishes fast; may miss things on large drives."; break;
	case ScanScale::Standard: speed = "A good balance for most computers."; break;
	case ScanScale::Large: speed = "Can take several minutes on big drives."; break;
	case ScanScale::Exhaustive: speed = "No limit. Covers everything but can take a long time."; break;
	}
	scaleHint_->setText(QString("%1 per area, %2 folders deep. %3").arg(files.left(1).toUpper() + files.mid(1)).arg(limits.maxDepth).arg(speed));
}

// ---------------------------------------------------------------------------------------------
// logging
// ---------------------------------------------------------------------------------------------

QString MainWindow::titleFor(const std::string& moduleName) const {
	const auto found = titles_.find(moduleName);
	return found != titles_.end() ? found->second : qs(moduleName);
}

void MainWindow::appendLog(LogLevel level, const QString& module, const QString& message) {
	pendingLog_.push_back(PendingLog{QTime::currentTime(), level, module, message});
	scheduleLogFlush();
}

// Safe to call from any thread: scanning threads report here while they work.
void MainWindow::queueLog(LogLevel level, QString module, QString message) {
	const QTime now = QTime::currentTime();
	QMetaObject::invokeMethod(this, [this, now, level, module = std::move(module), message = std::move(message)]() mutable {
		pendingLog_.push_back(PendingLog{now, level, std::move(module), std::move(message)});
		scheduleLogFlush();
	}, Qt::QueuedConnection);
}

void MainWindow::scheduleLogFlush() {
	if (!logTimer_.isActive()) logTimer_.start();
}

void MainWindow::flushLog() {
	if (pendingLog_.empty()) return;
	auto* bar = log_->verticalScrollBar();
	const bool atBottom = bar->value() >= bar->maximum() - 4;
	log_->setUpdatesEnabled(false);
	for (const auto& line : pendingLog_) {
		QString html = QString("<span style='color:%1'>%2</span>&nbsp;&nbsp;").arg(theme::faint, line.time.toString("HH:mm:ss"));
		if (!line.module.isEmpty())
			html += QString("<span style='color:%1'>%2</span>&nbsp;&nbsp;").arg(theme::accent, line.module.toHtmlEscaped());
		QString message = line.message.toHtmlEscaped();
		message.replace("  ", "&nbsp;&nbsp;");
		html += QString("<span style='color:%1'>%2</span>").arg(levelColor(line.level), message);
		log_->appendHtml(html);
	}
	pendingLog_.clear();
	log_->setUpdatesEnabled(true);
	if (atBottom) bar->setValue(bar->maximum());
}

void MainWindow::copyLog() {
	flushLog();
	QApplication::clipboard()->setText(log_->toPlainText());
	setStatus("Log copied to the clipboard.");
}

void MainWindow::saveLog() {
	flushLog();
	const auto suggested = QString("syssweeper-log-%1.txt").arg(QDate::currentDate().toString("yyyy-MM-dd"));
	const auto path = QFileDialog::getSaveFileName(this, "Save log", suggested, "Text files (*.txt)");
	if (path.isEmpty()) return;
	QFile file(path);
	if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
		QMessageBox::warning(this, "Save log", "The log could not be saved to " + path);
		return;
	}
	QTextStream(&file) << log_->toPlainText() << '\n';
	setStatus("Log saved to " + path);
}

// ---------------------------------------------------------------------------------------------
// scanning
// ---------------------------------------------------------------------------------------------

void MainWindow::startScan() {
	if (state_ != State::Idle) return;
	std::vector<std::string> names;
	QStringList chosenTitles;
	for (const auto& source : sources_) {
		if (!source.check->isChecked()) continue;
		names.push_back(source.module->name());
		chosenTitles << qs(source.module->title());
	}
	if (names.empty()) {
		setStatus("Tick at least one source on the left, then press Scan.");
		appendLog(LogLevel::Warning, {}, "Nothing to scan: no source is ticked.");
		return;
	}

	clearResults();
	reports_.clear();
	showEmptyState("Scanning\xE2\x80\xA6", "Results appear here when the scan finishes.\nWatch the Activity log below for live progress.");

	ScanOptions options;
	options.deep = true;
	options.includeMountedDrives = mountedCheck_->isChecked();
	options.minSizeBytes = static_cast<std::uintmax_t>(minSizeSpin_->value()) * mebibyte;
	options.limits = ScanLimits::forScale(currentScale());
	lastMinSizeMiB_ = minSizeSpin_->value();
	lastScale_ = currentScale();
	lastMounted_ = mountedCheck_->isChecked();
	stopSource_ = std::stop_source{};
	options.stopToken = stopSource_.get_token();
	stats_ = std::make_shared<ScanStats>();
	options.stats = stats_;
	options.log = [this](LogLevel level, const std::string& module, const std::string& message) {
		queueLog(level, titleFor(module), qs(message));
	};

	appendLog(LogLevel::Info, {}, "Scan started: " + chosenTitles.join(", "));
	appendLog(LogLevel::Info, {}, QString("Scan size: %1. Files bigger than %2 are reported%3.")
		.arg(scaleCombo_->currentText(), sizeText(options.minSizeBytes),
			options.includeMountedDrives ? ", mounted drives are included" : ""));
	scanClock_.start();
	setState(State::Scanning);
	progress_->setRange(0, 0);
	setStatus("Scanning\xE2\x80\xA6");
	statsTimer_.start();
	scanWatcher_.setFuture(QtConcurrent::run([this, options, names]() {
		return std::make_shared<std::vector<ModuleReport>>(engine_.scan(options, names));
	}));
}

void MainWindow::stopScan() {
	if (state_ != State::Scanning || stopSource_.stop_requested()) return;
	stopSource_.request_stop();
	stopButton_->setEnabled(false);
	setStatus("Stopping\xE2\x80\xA6");
	appendLog(LogLevel::Warning, {}, "Stop requested. Finishing what is in progress; results found so far are kept.");
}

void MainWindow::onStatsTick() {
	if (!stats_) return;
	const auto entries = stats_->entries.load(std::memory_order_relaxed);
	const auto bytes = stats_->bytes.load(std::memory_order_relaxed);
	const auto [module, path] = stats_->current();
	const auto elapsed = qs(formatDuration(std::chrono::milliseconds(scanClock_.elapsed())));
	setStatus(QString("%1  \xC2\xB7  %2  \xC2\xB7  %3 files and folders looked at")
		.arg(stopSource_.stop_requested() ? "Stopping" : "Scanning", elapsed, qs(formatCount(entries))));
	QString where = QString("%1 of file data").arg(sizeText(bytes));
	if (!path.empty()) where += "   in " + elided(shortPath(path), 52);
	statusStats_->setText(where);
}

void MainWindow::onScanFinished() {
	statsTimer_.stop();
	const auto elapsed = std::chrono::milliseconds(scanClock_.elapsed());
	const auto result = scanWatcher_.result();
	reports_ = std::move(*result);
	logScanSummary(elapsed);
	beginBuild();
}

void MainWindow::logScanSummary(std::chrono::milliseconds elapsed) {
	const bool stopped = stopSource_.stop_requested();
	const auto entries = stats_ ? stats_->entries.load() : 0;
	const auto bytes = stats_ ? stats_->bytes.load() : 0;
	appendLog(stopped ? LogLevel::Warning : LogLevel::Success, {},
		QString("Scan %1 in %2").arg(stopped ? "stopped" : "finished", qs(formatDuration(elapsed))));
	appendLog(LogLevel::Info, {}, QString("Looked at %1 files and folders holding %2 (%3 bytes)")
		.arg(qs(formatCount(entries)), sizeText(bytes), qs(formatCount(bytes))));

	std::vector<const ScanItem*> all;
	std::vector<const ScanItem*> preselected;
	for (const auto& report : reports_) {
		const QString title = titleFor(report.name);
		if (!report.result) {
			appendLog(LogLevel::Error, {}, QString("  %1: failed: %2").arg(title, qs(report.result.error().message)));
			continue;
		}
		std::vector<const ScanItem*> mine;
		for (const auto& item : *report.result) {
			if (!item.selectable) continue;
			mine.push_back(&item);
			all.push_back(&item);
			if (item.checkedByDefault && item.risk == RiskLevel::Safe) preselected.push_back(&item);
		}
		const auto summary = summarize(mine);
		appendLog(LogLevel::Info, {}, QString("  %1%2%3").arg(title.leftJustified(40, ' ', true),
			QString("%1 items").arg(qs(formatCount(summary.items))).rightJustified(14),
			sizeText(summary.bytes).rightJustified(12)));
	}
	const auto total = summarize(all);
	if (total.items == 0) {
		appendLog(LogLevel::Info, {}, "Nothing to clean was found in the selected sources.");
		return;
	}
	appendLog(LogLevel::Success, {}, "You can clean " + qs(describe(total)));
	appendLog(LogLevel::Info, {}, QString("  Safe     %1 items, %2").arg(qs(formatCount(total.safeItems)), sizeText(total.safeBytes)));
	appendLog(LogLevel::Info, {}, QString("  Caution  %1 items, %2  (review these before cleaning)")
		.arg(qs(formatCount(total.cautionItems)), sizeText(total.cautionBytes)));
	const auto ticked = summarize(preselected);
	appendLog(LogLevel::Info, {}, "Pre-selected for you: " + (ticked.items == 0 ? QString("nothing") : qs(describe(ticked))));
	appendLog(LogLevel::Info, {}, "Nothing has been changed yet. Tick what you want to clean, then press Clean selected.");
}

// ---------------------------------------------------------------------------------------------
// result tree
// ---------------------------------------------------------------------------------------------

void MainWindow::clearResults() {
	tree_->setSortingEnabled(false);
	{
		const QSignalBlocker blocker(tree_);
		tree_->clear();
	}
	findings_.clear();
	headers_.clear();
	moduleFindings_.clear();
	itemByPath_.clear();
	moduleMaxBytes_.clear();
	buildOrder_.clear();
	buildIndex_ = 0;
	selection_ = {};
	findingsBadge_->hide();
	detailLabel_->clear();
	updateSummary();
}

void MainWindow::beginBuild() {
	const auto count = reports_.size();
	headers_.assign(count, nullptr);
	moduleFindings_.assign(count, {});
	itemByPath_.assign(count, {});
	moduleMaxBytes_.assign(count, 0);
	findings_.clear();
	for (std::size_t m = 0; m < count; ++m) {
		if (!reports_[m].result) continue;
		for (const auto& item : *reports_[m].result) {
			moduleFindings_[m].push_back(static_cast<int>(findings_.size()));
			findings_.push_back(Finding{static_cast<int>(m), &item, nullptr, item.bytes, false, false});
			moduleMaxBytes_[m] = std::max(moduleMaxBytes_[m], item.bytes);
		}
	}

	setState(State::Building);
	const QBrush muted{QColor(theme::muted)};
	for (std::size_t m = 0; m < count; ++m) {
		auto* header = new FindingItem(tree_);
		header->setText(0, titleFor(reports_[m].name));
		header->setData(0, FindingRole, -1);
		header->setData(0, HeaderRole, static_cast<int>(m));
		auto font = header->font(0);
		font.setBold(true);
		header->setFont(0, font);
		header->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable);
		header->setToolTip(0, qs(engine_.findModule(reports_[m].name) != nullptr ?
			engine_.findModule(reports_[m].name)->summary() : std::string{}));
		if (!reports_[m].result) {
			header->setText(1, "Failed");
			header->setForeground(1, QBrush(QColor(theme::danger)));
			header->setToolTip(1, qs(reports_[m].result.error().message));
		} else if (moduleFindings_[m].empty()) {
			header->setText(1, reports_[m].cancelled ? "Stopped" : "Nothing found");
			header->setForeground(1, muted);
		}
		headers_[m] = header;
	}

	// Parents must exist before their children: shallow paths first, big ones before small ones.
	std::vector<std::size_t> depth(findings_.size());
	for (std::size_t i = 0; i < findings_.size(); ++i)
		depth[i] = static_cast<std::size_t>(std::distance(findings_[i].item->path.begin(), findings_[i].item->path.end()));
	buildOrder_.resize(findings_.size());
	std::iota(buildOrder_.begin(), buildOrder_.end(), std::size_t{0});
	std::ranges::stable_sort(buildOrder_, [&](std::size_t left, std::size_t right) {
		if (depth[left] != depth[right]) return depth[left] < depth[right];
		return findings_[left].bytes > findings_[right].bytes;
	});
	buildIndex_ = 0;

	findingsStack_->setCurrentIndex(1);
	progress_->setRange(0, static_cast<int>(std::min<std::size_t>(buildOrder_.size(), 2'000'000'000)));
	progress_->setValue(0);
	if (buildOrder_.empty()) finishBuild();
	else QTimer::singleShot(0, this, [this] { buildChunk(); });
}

void MainWindow::buildChunk() {
	if (state_ != State::Building) return;
	QElapsedTimer budget;
	budget.start();
	tree_->setUpdatesEnabled(false);
	while (buildIndex_ < buildOrder_.size() && budget.elapsed() < 20) createItem(buildOrder_[buildIndex_++]);
	tree_->setUpdatesEnabled(true);
	progress_->setValue(static_cast<int>(std::min<std::size_t>(buildIndex_, 2'000'000'000)));
	setStatus(QString("Building the list\xE2\x80\xA6  %1 of %2").arg(qs(formatCount(buildIndex_)), qs(formatCount(buildOrder_.size()))));
	if (buildIndex_ < buildOrder_.size()) QTimer::singleShot(0, this, [this] { buildChunk(); });
	else finishBuild();
}

void MainWindow::createItem(std::size_t index) {
	Finding& finding = findings_[index];
	const ScanItem& item = *finding.item;
	const auto module = static_cast<std::size_t>(finding.module);

	QTreeWidgetItem* parent = headers_[module];
	for (auto path = item.path.parent_path(); !path.empty();) {
		if (const auto found = itemByPath_[module].find(path.string()); found != itemByPath_[module].end()) {
			parent = found->second;
			break;
		}
		const auto next = path.parent_path();
		if (next == path) break;
		path = next;
	}

	auto* widget = new FindingItem(parent);
	static const QIcon folderIcon = QApplication::style()->standardIcon(QStyle::SP_DirIcon);
	static const QIcon fileIcon = QApplication::style()->standardIcon(QStyle::SP_FileIcon);
	static const QIcon safeDot(dotPixmap(QColor(theme::safe)));
	static const QIcon cautionDot(dotPixmap(QColor(theme::caution)));
	std::error_code error;
	widget->setIcon(0, std::filesystem::is_directory(item.path, error) ? folderIcon : fileIcon);

	QString label = qs(item.label.empty() ? item.path.filename().string() : item.label);
	if (label.isEmpty()) label = qs(item.path.string());
	widget->setText(0, label);
	widget->setToolTip(0, shortPath(item.path) + "\n" + qs(item.description));
	widget->setData(0, FindingRole, static_cast<int>(index));
	widget->setData(0, HeaderRole, -1);
	widget->setText(1, item.bytes == 0 ? QString("\xE2\x80\x94") : sizeText(item.bytes));
	widget->setData(1, SizeRole, QVariant::fromValue<qulonglong>(item.bytes));
	widget->setData(1, FractionRole, moduleMaxBytes_[module] == 0 ? 0.0 :
		static_cast<double>(item.bytes) / static_cast<double>(moduleMaxBytes_[module]));

	if (item.selectable) {
		widget->setFlags(widget->flags() | Qt::ItemIsUserCheckable);
		finding.checked = item.checkedByDefault && item.risk == RiskLevel::Safe;
		widget->setCheckState(0, finding.checked ? Qt::Checked : Qt::Unchecked);
		widget->setText(2, item.risk == RiskLevel::Safe ? "Safe" : "Caution");
		widget->setIcon(2, item.risk == RiskLevel::Safe ? safeDot : cautionDot);
		widget->setText(3, item.permanent ? "Delete" : "Trash");
		if (item.permanent) widget->setForeground(3, QBrush(QColor(theme::caution)));
	} else {
		const QBrush muted{QColor(theme::muted)};
		widget->setForeground(0, muted);
		widget->setForeground(1, muted);
	}
	finding.widget = widget;
	itemByPath_[module][item.path.string()] = widget;
}

void MainWindow::finishBuild() {
	tree_->setSortingEnabled(true);
	tree_->sortByColumn(1, Qt::DescendingOrder);
	for (int m = 0; m < static_cast<int>(reports_.size()); ++m) {
		refreshHeader(m);
		refreshHeaderTotals(m);
	}
	tree_->expandToDepth(0);

	std::size_t selectable = 0;
	for (const auto& finding : findings_) selectable += finding.item->selectable ? 1 : 0;
	if (selectable == 0) {
		showEmptyState("Nothing to clean here", "The selected sources did not find anything you can clean.\nTry a bigger scan size or tick more sources.");
		findingsBadge_->hide();
	} else {
		findingsStack_->setCurrentIndex(1);
		findingsBadge_->setText(QString("%1 items").arg(qs(formatCount(selectable))));
		findingsBadge_->show();
	}
	setState(State::Idle);
	updateSummary();
	showDetail(tree_->currentItem());
	setStatus(stopSource_.stop_requested() ? "Scan stopped. Showing what was found so far." :
		QString("Scan finished. %1 items can be cleaned.").arg(qs(formatCount(selectable))));
}

void MainWindow::refreshHeader(int module) {
	auto* header = headers_[static_cast<std::size_t>(module)];
	if (header == nullptr) return;
	int selectable = 0;
	int checked = 0;
	for (const int index : moduleFindings_[static_cast<std::size_t>(module)]) {
		const auto& finding = findings_[static_cast<std::size_t>(index)];
		if (finding.removed || !finding.item->selectable) continue;
		++selectable;
		if (finding.checked) ++checked;
	}
	const bool before = std::exchange(updatingChecks_, true);
	if (selectable == 0) {
		header->setFlags(header->flags() & ~Qt::ItemIsUserCheckable);
		header->setData(0, Qt::CheckStateRole, QVariant());
	} else {
		header->setFlags(header->flags() | Qt::ItemIsUserCheckable);
		header->setCheckState(0, checked == 0 ? Qt::Unchecked : checked == selectable ? Qt::Checked : Qt::PartiallyChecked);
	}
	updatingChecks_ = before;
}

void MainWindow::refreshHeaderTotals(int module) {
	auto* header = headers_[static_cast<std::size_t>(module)];
	if (header == nullptr || !reports_[static_cast<std::size_t>(module)].result) return;
	std::vector<const ScanItem*> items;
	for (const int index : moduleFindings_[static_cast<std::size_t>(module)]) {
		const auto& finding = findings_[static_cast<std::size_t>(index)];
		if (!finding.removed && finding.item->selectable) items.push_back(finding.item);
	}
	if (items.empty()) {
		header->setText(1, reports_[static_cast<std::size_t>(module)].cancelled ? "Stopped" : "Nothing found");
		header->setText(2, {});
		header->setData(1, SizeRole, QVariant::fromValue<qulonglong>(0));
		return;
	}
	const auto summary = summarize(items);
	header->setText(1, sizeText(summary.bytes));
	header->setData(1, SizeRole, QVariant::fromValue<qulonglong>(summary.bytes));
	header->setText(2, QString("%1 items").arg(qs(formatCount(summary.items))));
	header->setForeground(1, QBrush(QColor(theme::text)));
}

void MainWindow::onItemChanged(QTreeWidgetItem* widget, int column) {
	if (column != 0 || updatingChecks_ || state_ == State::Building) return;
	const int header = widget->data(0, HeaderRole).toInt();
	if (widget->data(0, FindingRole).toInt() < 0 && header >= 0) {
		setModuleChecked(header, widget->checkState(0) == Qt::Checked);
		return;
	}
	const int index = widget->data(0, FindingRole).toInt();
	if (index < 0 || static_cast<std::size_t>(index) >= findings_.size()) return;
	auto& finding = findings_[static_cast<std::size_t>(index)];
	finding.checked = widget->checkState(0) == Qt::Checked;
	refreshHeader(finding.module);
	scheduleSummary();
}

void MainWindow::showDetail(QTreeWidgetItem* widget) {
	if (widget == nullptr) {
		detailLabel_->setText("Select a row to see its full path and what cleaning it does.");
		return;
	}
	const int index = widget->data(0, FindingRole).toInt();
	if (index < 0) {
		const int module = widget->data(0, HeaderRole).toInt();
		const auto* source = engine_.findModule(reports_[static_cast<std::size_t>(module)].name);
		detailLabel_->setText(source != nullptr ? qs(source->summary()) : QString{});
		return;
	}
	const auto& item = *findings_[static_cast<std::size_t>(index)].item;
	QString what;
	if (!item.selectable) what = "Information only. This row cannot be cleaned.";
	else what = QString("%1  \xC2\xB7  %2").arg(item.risk == RiskLevel::Safe ? "Safe to clean" : "Caution: review before cleaning",
		item.permanent ? "Deleted permanently" : "Moved to the Trash");
	detailLabel_->setText(shortPath(item.path) + "\n" + qs(item.description) + ".  " + what);
}

void MainWindow::showContextMenu(const QPoint& position) {
	auto* widget = tree_->itemAt(position);
	if (widget == nullptr) return;
	const int index = widget->data(0, FindingRole).toInt();
	if (index < 0) return;
	const auto path = findings_[static_cast<std::size_t>(index)].item->path;
	QMenu menu(this);
	menu.addAction("Copy path", [path] { QApplication::clipboard()->setText(qs(path.string())); });
	menu.addAction("Show in file manager", [path] {
		std::error_code error;
		const auto folder = std::filesystem::is_directory(path, error) ? path : path.parent_path();
		QDesktopServices::openUrl(QUrl::fromLocalFile(qs(folder.string())));
	});
	menu.exec(tree_->viewport()->mapToGlobal(position));
}

// ---------------------------------------------------------------------------------------------
// selection
// ---------------------------------------------------------------------------------------------

std::vector<const ScanItem*> MainWindow::checkedItems() const {
	std::vector<const ScanItem*> items;
	for (const auto& finding : findings_) {
		if (finding.checked && !finding.removed && finding.item->selectable) items.push_back(finding.item);
	}
	return items;
}

void MainWindow::applySelection(const std::function<bool(const Finding&)>& wanted, const QString& what) {
	if (state_ != State::Idle) return;
	tree_->setUpdatesEnabled(false);
	const bool before = std::exchange(updatingChecks_, true);
	for (auto& finding : findings_) {
		if (finding.removed || !finding.item->selectable) continue;
		const bool want = wanted(finding);
		if (finding.checked == want) continue;
		finding.checked = want;
		if (finding.widget != nullptr) finding.widget->setCheckState(0, want ? Qt::Checked : Qt::Unchecked);
	}
	updatingChecks_ = before;
	for (int m = 0; m < static_cast<int>(reports_.size()); ++m) refreshHeader(m);
	tree_->setUpdatesEnabled(true);
	summaryTimer_.stop();
	updateSummary();
	appendLog(LogLevel::Info, {}, what + (selection_.items == 0 ? QString{} : ": " + qs(describe(selection_))));
}

void MainWindow::selectAllFindings() {
	applySelection([](const Finding&) { return true; }, "Selected every item");
}
void MainWindow::selectNoFindings() {
	applySelection([](const Finding&) { return false; }, "Selection cleared");
}
void MainWindow::selectSafeFindings() {
	applySelection([](const Finding& finding) { return finding.item->risk == RiskLevel::Safe; }, "Selected the safe items");
}

void MainWindow::setModuleChecked(int module, bool checked) {
	tree_->setUpdatesEnabled(false);
	const bool before = std::exchange(updatingChecks_, true);
	for (const int index : moduleFindings_[static_cast<std::size_t>(module)]) {
		auto& finding = findings_[static_cast<std::size_t>(index)];
		if (finding.removed || !finding.item->selectable || finding.checked == checked) continue;
		finding.checked = checked;
		if (finding.widget != nullptr) finding.widget->setCheckState(0, checked ? Qt::Checked : Qt::Unchecked);
	}
	updatingChecks_ = before;
	refreshHeader(module);
	tree_->setUpdatesEnabled(true);
	scheduleSummary();
}

void MainWindow::scheduleSummary() { summaryTimer_.start(); }

void MainWindow::updateSummary() {
	selection_ = summarize(checkedItems());
	if (selection_.items == 0) {
		summaryTitle_->setText("Nothing selected");
		summaryDetail_->setText(findings_.empty() ? "Run a scan to see what can be cleaned." :
			"Tick the items you want to clean, or use Select all.");
		cleanButton_->setText("Clean selected");
	} else {
		summaryTitle_->setText(sizeText(selection_.bytes) + " selected");
		QStringList parts{QString("%1 item%2").arg(qs(formatCount(selection_.items)), selection_.items == 1 ? "" : "s")};
		if (selection_.trashItems != 0) parts << sizeText(selection_.trashBytes) + " to the Trash";
		if (selection_.permanentItems != 0) parts << sizeText(selection_.permanentBytes) + " deleted permanently";
		if (selection_.cautionItems != 0) parts << QString("%1 marked Caution").arg(qs(formatCount(selection_.cautionItems)));
		summaryDetail_->setText(parts.join("  \xC2\xB7  "));
		cleanButton_->setText(QString("Clean %1 item%2").arg(qs(formatCount(selection_.items)), selection_.items == 1 ? "" : "s"));
	}
	updateControls();
}

// ---------------------------------------------------------------------------------------------
// cleaning
// ---------------------------------------------------------------------------------------------

namespace {
LogLevel levelFromText(const QString& text) {
	if (text == "success") return LogLevel::Success;
	if (text == "warning") return LogLevel::Warning;
	if (text == "error") return LogLevel::Error;
	return LogLevel::Info;
}
} // namespace

void MainWindow::startClean() {
	if (state_ != State::Idle) return;
	const auto chosen = collapseNested(checkedItems());
	if (chosen.empty()) return;

	std::unordered_map<const ScanItem*, int> moduleOf;
	for (const auto& finding : findings_) moduleOf[finding.item] = finding.module;
	plan_.clear();
	bool needsAdmin = false;
	for (const ScanItem* item : chosen) {
		const int module = moduleOf[item];
		auto step = std::ranges::find(plan_, module, &CleanStep::module);
		if (step == plan_.end()) {
			step = plan_.insert(plan_.end(), CleanStep{module, {}});
			const auto* source = engine_.findModule(reports_[static_cast<std::size_t>(module)].name);
			if (source != nullptr && source->requiresRoot() && ::geteuid() != 0) needsAdmin = true;
		}
		step->items.push_back(item);
	}
	const auto summary = summarize(chosen);
	const QString count = QString("%1 item%2").arg(qs(formatCount(summary.items)), summary.items == 1 ? "" : "s");

	if (confirmBeforeCleaning_) {
		QMessageBox box(this);
		box.setIcon(QMessageBox::Warning);
		box.setWindowTitle("Clean selected items?");
		box.setText(QString("Clean %1 (%2)?").arg(count, sizeText(summary.bytes)));
		QStringList notes;
		if (summary.trashItems != 0)
			notes << QString("%1 (%2) will be moved to the Trash. That only frees disk space once you empty the Trash.")
				.arg(QString("%1 item%2").arg(qs(formatCount(summary.trashItems)), summary.trashItems == 1 ? "" : "s"), sizeText(summary.trashBytes));
		if (summary.permanentItems != 0)
			notes << QString("%1 (%2) will be deleted permanently and cannot be recovered.")
				.arg(QString("%1 item%2").arg(qs(formatCount(summary.permanentItems)), summary.permanentItems == 1 ? "" : "s"), sizeText(summary.permanentBytes));
		if (summary.cautionItems != 0)
			notes << QString("%1 of the items are marked Caution. Make sure you recognise them.").arg(qs(formatCount(summary.cautionItems)));
		if (needsAdmin) notes << "Some items are system files. You will be asked for your administrator password.";
		box.setInformativeText(notes.join("\n\n"));
		QStringList lines;
		for (std::size_t index = 0; index < chosen.size() && index < 300; ++index) {
			lines << QString("%1  %2  %3").arg(sizeText(chosen[index]->bytes).rightJustified(10),
				QString(chosen[index]->permanent ? "Delete" : "Trash ").leftJustified(6), shortPath(chosen[index]->path));
		}
		if (chosen.size() > 300) lines << QString("... and %1 more").arg(qs(formatCount(chosen.size() - 300)));
		box.setDetailedText(lines.join("\n"));
		auto* go = box.addButton(QString("Clean %1").arg(count), QMessageBox::DestructiveRole);
		auto* cancel = box.addButton("Cancel", QMessageBox::RejectRole);
		box.setDefaultButton(cancel);
		box.setEscapeButton(cancel);
		box.exec();
		if (box.clickedButton() != go) {
			plan_.clear();
			appendLog(LogLevel::Info, {}, "Cleanup cancelled. Nothing was changed.");
			return;
		}
	}

	cleanResults_.clear();
	stepIndex_ = 0;
	loggedCleanItems_ = 0;
	cleanClock_.start();
	setState(State::Cleaning);
	progress_->setRange(0, 0);
	setStatus("Cleaning\xE2\x80\xA6");
	appendLog(LogLevel::Info, {}, "Cleaning " + qs(describe(summary)));
	runNextCleanStep();
}

void MainWindow::runNextCleanStep() {
	if (stepIndex_ >= plan_.size()) {
		finishClean();
		return;
	}
	const auto& step = plan_[stepIndex_];
	const auto& name = reports_[static_cast<std::size_t>(step.module)].name;
	const auto* source = engine_.findModule(name);
	const auto summary = summarize(step.items);
	appendLog(LogLevel::Info, titleFor(name), QString("Cleaning %1 item%2 (%3)\xE2\x80\xA6")
		.arg(qs(formatCount(summary.items)), summary.items == 1 ? "" : "s", sizeText(summary.bytes)));
	setStatus(QString("Cleaning: %1 (step %2 of %3)").arg(titleFor(name)).arg(stepIndex_ + 1).arg(plan_.size()));
	if (source == nullptr) {
		finishStep(step, {}, "This source is no longer available.");
		return;
	}
	if (source->requiresRoot() && ::geteuid() != 0) runPrivilegedStep(step);
	else runLocalStep(step);
}

void MainWindow::runLocalStep(const CleanStep& step) {
	const auto& name = reports_[static_cast<std::size_t>(step.module)].name;
	const auto* source = engine_.findModule(name);
	const QString title = titleFor(name);
	auto lookup = std::make_shared<std::unordered_map<std::string, const ScanItem*>>();
	for (const ScanItem* item : step.items) lookup->emplace(item->path.string(), item);

	CleanOptions options;
	options.dryRun = false;
	options.onResult = [this, lookup, title](const CleanEvent& event) {
		CleanItemResult result;
		result.path = event.path;
		result.ok = event.ok;
		result.message = event.message;
		if (const auto found = lookup->find(event.path.string()); found != lookup->end()) {
			result.bytes = event.freed.value_or(found->second->bytes);
			result.permanent = found->second->permanent;
		}
		QMetaObject::invokeMethod(this, [this, result = std::move(result), title] { logCleanItem(title, result); },
			Qt::QueuedConnection);
	};
	const auto items = step.items;
	cleanWatcher_.setFuture(QtConcurrent::run([this, source, items, options] {
		return std::make_shared<ModuleCleanReport>(engine_.clean(*source, items, options));
	}));
}

void MainWindow::runPrivilegedStep(const CleanStep& step) {
	const auto& name = reports_[static_cast<std::size_t>(step.module)].name;
	const QString title = titleFor(name);
	bool anyCaution = false;
	QByteArray input;
	auto lookup = std::make_shared<std::unordered_map<std::string, const ScanItem*>>();
	for (const ScanItem* item : step.items) {
		anyCaution = anyCaution || item->risk == RiskLevel::Caution;
		lookup->emplace(item->path.string(), item);
		input += QByteArray::fromStdString(item->path.string());
		input.append('\0');
	}
	// The helper scans again as root and only touches paths its own scan reports, so it must be
	// started with the same settings as the scan that produced these items.
	QStringList arguments{QCoreApplication::applicationFilePath(), "--clean", "--privileged", "--module", qs(name),
		"--json", "--paths-from-stdin", "--deep", "--min-size", QString::number(lastMinSizeMiB_), "--scale",
		qs(std::string(scaleName(lastScale_)))};
	if (anyCaution) arguments << "--include-caution";
	if (lastMounted_) arguments << "--mounted";

	struct Session {
		QByteArray buffer;
		std::vector<CleanItemResult> results;
		QString doneMessage;
		bool concluded{false};
	};
	auto session = std::make_shared<Session>();
	auto* process = new QProcess(this);
	helper_ = process;

	const auto handleLine = [this, session, title, lookup](const QByteArray& line) {
		const auto document = QJsonDocument::fromJson(line);
		if (!document.isObject()) return;
		const auto event = document.object();
		const QString kind = event.value("event").toString();
		if (kind == "log") {
			appendLog(levelFromText(event.value("level").toString()), title, event.value("message").toString());
		} else if (kind == "item") {
			CleanItemResult result;
			result.path = event.value("path").toString().toStdString();
			result.bytes = static_cast<std::uintmax_t>(event.value("bytes").toDouble());
			result.permanent = event.value("permanent").toBool();
			result.ok = event.value("ok").toBool();
			result.message = event.value("message").toString().toStdString();
			if (result.bytes == 0) {
				if (const auto found = lookup->find(result.path.string()); found != lookup->end()) result.bytes = found->second->bytes;
			}
			session->results.push_back(result);
			logCleanItem(title, result);
		} else if (kind == "done") {
			session->doneMessage = event.value("message").toString();
		}
	};
	const auto conclude = [this, process, session, step, handleLine](const QString& problem) {
		if (session->concluded) return;
		session->concluded = true;
		if (!session->buffer.isEmpty()) handleLine(session->buffer);
		session->buffer.clear();
		helper_ = nullptr;
		process->deleteLater();
		finishStep(step, std::move(session->results), problem);
	};

	connect(process, &QProcess::started, this, [process, input] {
		process->write(input);
		process->closeWriteChannel();
	});
	connect(process, &QProcess::readyReadStandardOutput, this, [process, session, handleLine] {
		session->buffer.append(process->readAllStandardOutput());
		for (qsizetype newline = session->buffer.indexOf('\n'); newline >= 0; newline = session->buffer.indexOf('\n')) {
			handleLine(session->buffer.left(newline));
			session->buffer.remove(0, newline + 1);
		}
	});
	connect(process, &QProcess::finished, this, [process, session, conclude](int exitCode, QProcess::ExitStatus status) {
		QString problem;
		if (status == QProcess::CrashExit) {
			problem = "The cleanup helper stopped unexpectedly.";
		} else if (exitCode == 126 || exitCode == 127) {
			problem = "Administrator authentication was cancelled or refused, so nothing was cleaned.";
		} else if (exitCode != 0 && session->results.empty()) {
			const auto error = QString::fromUtf8(process->readAllStandardError()).trimmed();
			problem = !session->doneMessage.isEmpty() ? session->doneMessage : !error.isEmpty() ? error :
				QString("The cleanup helper failed (exit code %1).").arg(exitCode);
		}
		conclude(problem);
	});
	connect(process, &QProcess::errorOccurred, this, [conclude](QProcess::ProcessError error) {
		if (error == QProcess::FailedToStart)
			conclude("Could not start pkexec. Install polkit (pkexec) to clean system files.");
	});
	process->start("pkexec", arguments);
}

void MainWindow::finishStep(const CleanStep& step, std::vector<CleanItemResult> results, const QString& problem) {
	const QString title = titleFor(reports_[static_cast<std::size_t>(step.module)].name);
	std::unordered_set<std::string> reported;
	for (const auto& result : results) reported.insert(result.path.string());
	if (!problem.isEmpty()) appendLog(LogLevel::Error, title, problem);
	for (const ScanItem* item : step.items) {
		if (reported.contains(item->path.string())) continue;
		CleanItemResult missing;
		missing.path = item->path;
		missing.bytes = item->bytes;
		missing.permanent = item->permanent;
		missing.ok = false;
		missing.message = problem.isEmpty() ? "No result was reported for this item" : problem.toStdString();
		results.push_back(missing);
		logCleanItem(title, missing);
	}
	cleanResults_.insert(cleanResults_.end(), std::make_move_iterator(results.begin()), std::make_move_iterator(results.end()));
	++stepIndex_;
	QTimer::singleShot(0, this, [this] { runNextCleanStep(); });
}

void MainWindow::logCleanItem(const QString& module, const CleanItemResult& result) {
	constexpr std::size_t shown = 300;
	++loggedCleanItems_;
	if (loggedCleanItems_ == shown + 1)
		appendLog(LogLevel::Info, module, "Further items are cleaned without a line each; failures are still listed.");
	if (loggedCleanItems_ > shown && result.ok) return;
	const QString size = sizeText(result.bytes).rightJustified(10);
	if (result.ok)
		appendLog(LogLevel::Success, module, QString("%1  %2  %3").arg(
			QString(result.permanent ? "Deleted" : "Moved to Trash").leftJustified(14), size, shortPath(result.path)));
	else
		appendLog(LogLevel::Error, module, QString("%1  %2  %3: %4").arg(QString("Failed").leftJustified(14), size,
			shortPath(result.path), qs(result.message)));
}

void MainWindow::finishClean() {
	const auto totals = summarizeClean(cleanResults_);
	const auto elapsed = qs(formatDuration(std::chrono::milliseconds(cleanClock_.elapsed())));
	appendLog(totals.failedItems != 0 ? LogLevel::Warning : LogLevel::Success, {}, "Cleanup finished in " + elapsed);
	appendLog(totals.failedItems != 0 ? LogLevel::Warning : LogLevel::Success, {}, qs(describe(totals, false)));
	if (totals.failedItems != 0)
		appendLog(LogLevel::Warning, {}, "The lines marked Failed above say why an item could not be cleaned.");
	if (totals.trashBytes != 0)
		appendLog(LogLevel::Info, {}, QString("The %1 moved to the Trash only frees disk space once you empty the Trash.")
			.arg(sizeText(totals.trashBytes)));
	removeCleaned();
	plan_.clear();
	setState(State::Idle);
	updateSummary();
	setStatus(QString("Cleanup finished: %1 cleaned, %2 failed.").arg(qs(formatCount(totals.okItems)), qs(formatCount(totals.failedItems))));
}

// Takes cleaned items out of the list and shrinks the folders that contained them.
void MainWindow::removeCleaned() {
	std::unordered_set<std::string> okPaths;
	for (const auto& result : cleanResults_) {
		if (result.ok) okPaths.insert(result.path.string());
	}

	// An item is gone when it, or any folder above it, was cleaned.
	std::vector<char> gone(findings_.size(), 0);
	for (std::size_t i = 0; i < findings_.size(); ++i) {
		if (findings_[i].removed) continue;
		auto path = findings_[i].item->path;
		for (;;) {
			if (okPaths.contains(path.string())) {
				gone[i] = 1;
				break;
			}
			auto parent = path.parent_path();
			if (parent == path || parent.empty()) break;
			path = std::move(parent);
		}
	}

	for (const auto& result : cleanResults_) {
		if (!result.ok || result.bytes == 0) continue;
		const auto key = result.path.string();
		for (auto& lookup : itemByPath_) {
			const auto found = lookup.find(key);
			if (found == lookup.end()) continue;
			for (QTreeWidgetItem* ancestor = found->second->parent(); ancestor != nullptr; ancestor = ancestor->parent()) {
				const int index = ancestor->data(0, FindingRole).toInt();
				if (index < 0 || gone[static_cast<std::size_t>(index)] != 0) continue;
				auto& finding = findings_[static_cast<std::size_t>(index)];
				finding.bytes = finding.bytes > result.bytes ? finding.bytes - result.bytes : 0;
				ancestor->setText(1, finding.bytes == 0 ? QString("\xE2\x80\x94") : sizeText(finding.bytes));
				ancestor->setData(1, SizeRole, QVariant::fromValue<qulonglong>(finding.bytes));
			}
		}
	}

	{
		const QSignalBlocker blocker(tree_);
		std::vector<QTreeWidgetItem*> topmost;
		for (std::size_t i = 0; i < findings_.size(); ++i) {
			if (gone[i] == 0 || findings_[i].widget == nullptr) continue;
			const QTreeWidgetItem* parent = findings_[i].widget->parent();
			const int parentIndex = parent != nullptr ? parent->data(0, FindingRole).toInt() : -1;
			if (parentIndex >= 0 && gone[static_cast<std::size_t>(parentIndex)] != 0) continue;
			topmost.push_back(findings_[i].widget);
		}
		for (std::size_t i = 0; i < findings_.size(); ++i) {
			if (gone[i] == 0) continue;
			itemByPath_[static_cast<std::size_t>(findings_[i].module)].erase(findings_[i].item->path.string());
			findings_[i].removed = true;
			findings_[i].checked = false;
			findings_[i].widget = nullptr;
		}
		for (auto* widget : topmost) delete widget;
	}

	for (const auto& result : cleanResults_) {
		if (result.ok) continue;
		for (auto& lookup : itemByPath_) {
			const auto found = lookup.find(result.path.string());
			if (found == lookup.end()) continue;
			found->second->setText(3, "Failed");
			found->second->setForeground(3, QBrush(QColor(theme::danger)));
			found->second->setToolTip(3, qs(result.message));
		}
	}

	std::size_t remaining = 0;
	for (int m = 0; m < static_cast<int>(reports_.size()); ++m) {
		refreshHeader(m);
		refreshHeaderTotals(m);
	}
	for (const auto& finding : findings_) remaining += (!finding.removed && finding.item->selectable) ? 1 : 0;
	if (remaining == 0) {
		findingsBadge_->hide();
		showEmptyState("All done", "Everything you selected was cleaned.\nRun a new scan to see what is left.");
	} else {
		findingsBadge_->setText(QString("%1 items").arg(qs(formatCount(remaining))));
	}
}

void MainWindow::closeEvent(QCloseEvent* event) {
	if (state_ == State::Cleaning) {
		QMessageBox::information(this, "Cleanup in progress", "Please wait for the cleanup to finish before closing SysSweeper.");
		event->ignore();
		return;
	}
	if (state_ == State::Scanning) {
		stopSource_.request_stop();
		scanWatcher_.waitForFinished();
	}
	event->accept();
}

} // namespace syssweeper
