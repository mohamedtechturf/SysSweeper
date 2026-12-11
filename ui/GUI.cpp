#include "ui/GUI.hpp"

#include "core/Engine.hpp"

#include <QApplication>
#include <QDateTime>
#include <QColor>
#include <QCheckBox>
#include <QFutureWatcher>
#include <QHBoxLayout>
#include <QIcon>
#include <QCoreApplication>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProgressBar>
#include <QProcess>
#include <QPushButton>
#include <QSplitter>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QStyle>
#include <QTreeWidget>
#include <QTreeWidgetItemIterator>
#include <QVBoxLayout>
#include <QWidget>
#include <QtConcurrent/QtConcurrentRun>

#include <atomic>
#include <map>
#include <memory>
#include <exception>
#include <ranges>
#include <stop_token>
#include <vector>

namespace syssweeper {
namespace {
using ModuleScan = std::pair<QString, std::expected<ScanResult, Error>>;
using ScanBatch = std::vector<ModuleScan>;

enum ItemRole {
    ModuleNameRole = Qt::UserRole,
    FindingPathRole,
    FindingRiskRole
};

QString displayName(const std::string& moduleName) {
    if (moduleName == "rules") return "Application cache rules";
    if (moduleName == "pacman-cache") return "Pacman package cache";
    if (moduleName == "flatpak-cache") return "Flatpak application caches";
    if (moduleName == "steam-shader-cache") return "Steam shader cache";
    if (moduleName == "systemd-journal") return "Systemd journal";
    if (moduleName == "btrfs-snapshots") return "Btrfs snapshots";
    if (moduleName == "home-deep-scan") return "Deep home scan";
    if (moduleName == "system-deep-scan") return "Deep system scan";
    return QString::fromStdString(moduleName);
}

class FindingTreeItem final : public QTreeWidgetItem {
public:
	using QTreeWidgetItem::QTreeWidgetItem;
	bool operator<(const QTreeWidgetItem& other) const override {
		return data(1, Qt::UserRole).toULongLong() < other.data(1, Qt::UserRole).toULongLong();
	}
};

QString formatBytes(std::uintmax_t bytes) {
    constexpr double kibibyte = 1024.0;
    constexpr double mebibyte = kibibyte * 1024.0;
    constexpr double gibibyte = mebibyte * 1024.0;
    if (bytes >= static_cast<std::uintmax_t>(gibibyte))
        return QString::number(bytes / gibibyte, 'f', 1) + " GiB";
    if (bytes >= static_cast<std::uintmax_t>(mebibyte))
        return QString::number(bytes / mebibyte, 'f', 1) + " MiB";
    if (bytes >= static_cast<std::uintmax_t>(kibibyte))
        return QString::number(bytes / kibibyte, 'f', 1) + " KiB";
    return QString::number(bytes) + " B";
}

void appendLog(QPlainTextEdit* log, const QString& message) {
    log->appendPlainText(QDateTime::currentDateTime().toString("HH:mm:ss") + "  " + message);
}
}

int runGui(int argc, char** argv) {
    QApplication application(argc, argv);
    application.setApplicationName("SysSweeper");
    application.setWindowIcon(QIcon(":/icons/syssweeper.png"));
    Engine engine;
    QWidget window;
    window.setWindowTitle("SysSweeper");
    window.resize(1040, 680);
    window.setMinimumSize(780, 500);
    window.setStyleSheet(R"(
        QWidget { background: #141923; color: #d3deea; font-family: "Noto Sans", sans-serif; font-size: 13px; }
        QFrame#toolbar { background: #1b2232; border-bottom: 1px solid #2d3a4b; }
        QLabel#brand { color: #35c5e8; font-size: 16px; font-weight: 600; }
        QLabel#sectionTitle { color: #8da1b7; font-size: 11px; font-weight: 600; }
        QTreeWidget, QPlainTextEdit { background: #111720; border: 1px solid #293747; selection-background-color: #174e67; }
        QTreeWidget::item { min-height: 27px; padding: 2px 4px; }
        QTreeWidget::item:hover { background: #1b2b3a; }
        QHeaderView::section { background: #1b2232; color: #8da1b7; border: 0; padding: 6px; }
        QPushButton { background: #202b3b; border: 1px solid #34465b; border-radius: 3px; padding: 7px 12px; }
        QPushButton:hover { background: #29394c; border-color: #35c5e8; }
        QPushButton:disabled { color: #617185; background: #1a202b; border-color: #29313d; }
        QPushButton#preview { color: #4bd0ed; }
        QPushButton#clean { color: #7ed9ad; }
        QPushButton#aborting { color: #e3a16d; }
        QProgressBar { max-height: 3px; border: 0; background: #202b3b; }
        QProgressBar::chunk { background: #35c5e8; }
        QSplitter::handle { background: #293747; width: 1px; }
        QCheckBox::indicator { width: 14px; height: 14px; }
        QCheckBox::indicator:checked { background: #1684a4; border: 1px solid #55d0e9; }
        QCheckBox::indicator:unchecked { background: #10151d; border: 1px solid #627186; }
    )");

    auto* rootLayout = new QVBoxLayout(&window);
    rootLayout->setContentsMargins(0, 0, 0, 0);
    rootLayout->setSpacing(0);
    auto* toolbar = new QFrame(&window);
    toolbar->setObjectName("toolbar");
    auto* toolbarLayout = new QHBoxLayout(toolbar);
    toolbarLayout->setContentsMargins(10, 8, 10, 8);
    auto* previewButton = new QPushButton("Preview", toolbar);
    previewButton->setObjectName("preview");
    previewButton->setIcon(window.style()->standardIcon(QStyle::SP_FileDialogContentsView));
    auto* cleanButton = new QPushButton("Clean", toolbar);
    cleanButton->setObjectName("clean");
    cleanButton->setIcon(window.style()->standardIcon(QStyle::SP_DialogApplyButton));
    cleanButton->setEnabled(false);
    auto* abortButton = new QPushButton("Abort", toolbar);
    abortButton->setObjectName("aborting");
    abortButton->setIcon(window.style()->standardIcon(QStyle::SP_BrowserStop));
    abortButton->setEnabled(false);
    auto* brand = new QLabel("SysSweeper", toolbar);
    brand->setObjectName("brand");
    toolbarLayout->addWidget(previewButton);
    toolbarLayout->addWidget(cleanButton);
    toolbarLayout->addWidget(abortButton);
    toolbarLayout->addStretch(1);
    toolbarLayout->addWidget(brand);
    toolbarLayout->addStretch(1);
    rootLayout->addWidget(toolbar);

    auto* splitter = new QSplitter(Qt::Horizontal, &window);
    splitter->setChildrenCollapsible(false);
    auto* sourcePanel = new QWidget(splitter);
    auto* sourceLayout = new QVBoxLayout(sourcePanel);
    sourceLayout->setContentsMargins(10, 12, 8, 10);
    auto* sourceTitle = new QLabel("SCAN SOURCES", sourcePanel);
    sourceTitle->setObjectName("sectionTitle");
    sourceLayout->addWidget(sourceTitle);
    auto* scanOptions = new QHBoxLayout;
    auto* mountedCheck = new QCheckBox("Mounted drives", sourcePanel);
    auto* minSizeSpin = new QSpinBox(sourcePanel);
    minSizeSpin->setRange(1, 1048576);
    minSizeSpin->setValue(250);
    minSizeSpin->setSuffix(" MiB");
    scanOptions->addWidget(mountedCheck);
    scanOptions->addStretch(1);
    scanOptions->addWidget(new QLabel("Large files:", sourcePanel));
    scanOptions->addWidget(minSizeSpin);
    sourceLayout->addLayout(scanOptions);
    auto* sourceTree = new QTreeWidget(sourcePanel);
    sourceTree->setColumnCount(3);
    sourceTree->setHeaderLabels({"Source / finding", "Size", "Risk"});
    sourceTree->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    sourceTree->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    sourceTree->header()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    sourceTree->setRootIsDecorated(true);
    sourceTree->setUniformRowHeights(true);
    sourceLayout->addWidget(sourceTree, 1);
    auto* selectionButtons = new QHBoxLayout;
    auto* selectAllButton = new QPushButton("Select all", sourcePanel);
    auto* selectNoneButton = new QPushButton("Clear", sourcePanel);
    selectionButtons->addWidget(selectAllButton);
    selectionButtons->addWidget(selectNoneButton);
    sourceLayout->addLayout(selectionButtons);

    auto* logPanel = new QWidget(splitter);
    auto* logLayout = new QVBoxLayout(logPanel);
    logLayout->setContentsMargins(8, 12, 10, 10);
    auto* logTitle = new QLabel("ACTIVITY LOG", logPanel);
    logTitle->setObjectName("sectionTitle");
    logLayout->addWidget(logTitle);
    auto* log = new QPlainTextEdit(logPanel);
    log->setReadOnly(true);
    log->setPlaceholderText("Preview and cleanup activity will appear here.");
    logLayout->addWidget(log, 1);
    splitter->addWidget(sourcePanel);
    splitter->addWidget(logPanel);
    splitter->setStretchFactor(0, 4);
    splitter->setStretchFactor(1, 7);
    splitter->setSizes({360, 640});
    rootLayout->addWidget(splitter, 1);

    auto* progress = new QProgressBar(&window);
    progress->setTextVisible(false);
    progress->setRange(0, 1);
    progress->setValue(0);
    rootLayout->addWidget(progress);

    auto* userGroup = new QTreeWidgetItem(sourceTree, {"User space"});
    auto* systemGroup = new QTreeWidgetItem(sourceTree, {"System"});
    userGroup->setExpanded(true);
    systemGroup->setExpanded(true);
    std::map<QString, QTreeWidgetItem*> moduleItems;
    for (const auto* module : engine.availableModules()) {
        const auto moduleName = QString::fromStdString(module->name());
        auto* parent = module->requiresRoot() ? systemGroup : userGroup;
        auto* item = new QTreeWidgetItem(parent, {displayName(module->name())});
        item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
        item->setCheckState(0, Qt::Unchecked);
        item->setData(0, ModuleNameRole, moduleName);
        moduleItems.emplace(moduleName, item);
    }
    if (moduleItems.empty()) appendLog(log, "No supported scan sources were detected.");
    else appendLog(log, "Choose scan sources, then select Preview.");

    using Watcher = QFutureWatcher<ScanBatch>;
    Watcher watcher;
    auto stopRequested = std::make_shared<std::stop_source>();
    auto updateCleanButton = [sourceTree, cleanButton, &watcher] {
        bool hasSelection = false;
        for (auto item = QTreeWidgetItemIterator(sourceTree); *item; ++item) {
            if ((*item)->data(0, FindingPathRole).isValid() && (*item)->checkState(0) == Qt::Checked) {
                hasSelection = true;
                break;
            }
        }
        cleanButton->setEnabled(!watcher.isRunning() && hasSelection);
    };

    QObject::connect(selectAllButton, &QPushButton::clicked, &window, [&moduleItems] {
        for (const auto& [name, item] : moduleItems) {
            (void)name;
            item->setCheckState(0, Qt::Checked);
        }
    });
    QObject::connect(selectNoneButton, &QPushButton::clicked, &window, [&moduleItems] {
        for (const auto& [name, item] : moduleItems) {
            (void)name;
            item->setCheckState(0, Qt::Unchecked);
        }
    });
    QObject::connect(sourceTree, &QTreeWidget::itemChanged, &window,
                     [sourceTree, updateCleanButton](QTreeWidgetItem* item, int column) {
        if (column == 0 && item->data(0, FindingPathRole).isValid() &&
            item->data(0, Qt::UserRole + 10).toBool() && item->childCount() > 0) {
            const QSignalBlocker blocker(sourceTree);
            for (QTreeWidgetItemIterator child(item); *child; ++child) {
                if ((*child)->data(0, FindingPathRole).isValid() &&
                    (*child)->data(0, Qt::UserRole + 10).toBool())
                    (*child)->setCheckState(0, item->checkState(0));
            }
        }
        updateCleanButton();
    });

    QObject::connect(previewButton, &QPushButton::clicked, &window,
                     [&engine, &moduleItems, &watcher, &stopRequested, previewButton,
                      cleanButton, abortButton, progress, log, mountedCheck, minSizeSpin] {
        if (watcher.isRunning()) return;
        QStringList selectedModules;
        for (const auto& [name, item] : moduleItems) {
            if (item->checkState(0) == Qt::Checked) {
                selectedModules.push_back(name);
                while (item->childCount() > 0) delete item->takeChild(0);
            }
        }
        if (selectedModules.empty()) {
            appendLog(log, "Select at least one scan source first.");
            return;
        }
        stopRequested = std::make_shared<std::stop_source>();
        auto taskStop = stopRequested;
        previewButton->setEnabled(false);
        cleanButton->setEnabled(false);
        abortButton->setEnabled(true);
        progress->setRange(0, 0);
        appendLog(log, "Preview started for " + QString::number(selectedModules.size()) + " source(s).");
        ScanOptions options;
        options.deep = true;
        options.includeMountedDrives = mountedCheck->isChecked();
        options.minSizeBytes = static_cast<std::uintmax_t>(minSizeSpin->value()) * 1024ULL * 1024ULL;
        options.stopToken = taskStop->get_token();
        watcher.setFuture(QtConcurrent::run([&engine, selectedModules, taskStop, options] {
            ScanBatch batch;
            for (const auto& moduleName : selectedModules) {
                if (taskStop->stop_requested()) break;
                try {
                    auto scan = engine.scan(options, moduleName.toStdString());
                    if (!scan.empty()) batch.emplace_back(moduleName, std::move(scan.front().second));
                } catch (const std::exception& exception) {
                    batch.emplace_back(moduleName, std::unexpected(Error{exception.what()}));
                }
            }
            return batch;
        }));
    });

    QObject::connect(&watcher, &Watcher::finished, &window,
                     [&watcher, &moduleItems, &stopRequested, previewButton, cleanButton,
                      abortButton, progress, log, updateCleanButton] {
        const auto batch = watcher.result();
        std::size_t findingCount = 0;
        for (const auto& [moduleName, result] : batch) {
            const auto moduleItem = moduleItems.find(moduleName);
            if (moduleItem == moduleItems.end()) continue;
            if (!result) {
                appendLog(log, displayName(moduleName.toStdString()) + " failed: " +
                               QString::fromStdString(result.error().message));
                continue;
            }
            std::vector<const ScanItem*> orderedFindings;
            orderedFindings.reserve(result->size());
            for (const auto& finding : *result) orderedFindings.push_back(&finding);
            std::ranges::sort(orderedFindings, [](const ScanItem* left, const ScanItem* right) {
                const auto leftDepth = std::distance(left->path.begin(), left->path.end());
                const auto rightDepth = std::distance(right->path.begin(), right->path.end());
                if (leftDepth != rightDepth) return leftDepth < rightDepth;
                return left->bytes > right->bytes;
            });
            std::map<std::filesystem::path, QTreeWidgetItem*> treeItems;
            for (const auto* findingPointer : orderedFindings) {
                const auto& finding = *findingPointer;
                const QString path = QString::fromStdString(finding.path.string());
                const QString risk = finding.risk == RiskLevel::Safe ? "Safe" : "Caution";
                QTreeWidgetItem* parent = moduleItem->second;
                auto parentPath = finding.parentPath;
                while (!parentPath.empty()) {
                    const auto parentFound = treeItems.find(parentPath);
                    if (parentFound != treeItems.end()) {
                        parent = parentFound->second;
                        break;
                    }
                    const auto nextParent = parentPath.parent_path();
                    if (nextParent == parentPath) break;
                    parentPath = nextParent;
                }
                const auto label = finding.description == "Home directory overview"
                    ? QString("Home directory") : QString::fromStdString(finding.path.filename().string());
                auto* item = new FindingTreeItem(parent, {label, formatBytes(finding.bytes), risk});
                item->setData(1, Qt::UserRole, QVariant::fromValue<qulonglong>(finding.bytes));
                if (finding.selectable) {
                    item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
                    const bool checked = finding.risk == RiskLevel::Safe && finding.checkedByDefault;
                    item->setCheckState(0, checked ? Qt::Checked : Qt::Unchecked);
                }
                item->setData(0, FindingPathRole, path);
                item->setData(0, FindingRiskRole,
                              finding.risk == RiskLevel::Safe ? Qt::Unchecked : Qt::Checked);
                item->setData(0, Qt::UserRole + 10, finding.selectable);
                item->setToolTip(0, path + "\n" + QString::fromStdString(finding.description));
                if (finding.risk == RiskLevel::Caution) item->setForeground(2, QColor("#e9ad72"));
                treeItems.insert_or_assign(finding.path, item);
                ++findingCount;
                appendLog(log, displayName(moduleName.toStdString()) + ": " + path + "  " +
                               formatBytes(finding.bytes) + "  " + risk);
            }
            moduleItem->second->setExpanded(true);
            moduleItem->second->sortChildren(1, Qt::DescendingOrder);
            for (const auto& [path, treeItem] : treeItems) {
                (void)path;
                treeItem->sortChildren(1, Qt::DescendingOrder);
            }
        }
        previewButton->setEnabled(true);
        abortButton->setEnabled(false);
        progress->setRange(0, 1);
        progress->setValue(0);
        if (stopRequested->stop_requested()) appendLog(log, "Preview aborted after the active source completed.");
        else appendLog(log, "Preview complete: " + QString::number(findingCount) + " finding(s).");
        updateCleanButton();
    });

    QObject::connect(abortButton, &QPushButton::clicked, &window, [&stopRequested, abortButton, log] {
        stopRequested->request_stop();
        abortButton->setEnabled(false);
        appendLog(log, "Abort requested; finishing the active source scan.");
    });

    QObject::connect(cleanButton, &QPushButton::clicked, &window,
                     [&engine, &moduleItems, sourceTree, log, cleanButton, updateCleanButton,
					  minSizeSpin, mountedCheck, &window] {
        std::map<QString, std::vector<QTreeWidgetItem*>> selected;
        for (QTreeWidgetItemIterator item(sourceTree); *item; ++item) {
            if ((*item)->data(0, FindingPathRole).isValid() && (*item)->checkState(0) == Qt::Checked)
                selected[(*item)->parent()->data(0, ModuleNameRole).toString()].push_back(*item);
        }
        if (selected.empty()) return;
        if (QMessageBox::question(&window, "Confirm cleanup",
                "Clean only the checked findings? User files move to Trash. Selected Trash-bin items, system logs, or snapshots may be permanently removed.",
                QMessageBox::Yes | QMessageBox::Cancel) != QMessageBox::Yes) return;

        cleanButton->setEnabled(false);
        for (const auto& [moduleName, findings] : selected) {
            const auto* module = engine.findModule(moduleName.toStdString());
            if (module == nullptr) continue;
            std::vector<std::filesystem::path> paths;
            for (const auto* finding : findings)
                paths.emplace_back(finding->data(0, FindingPathRole).toString().toStdString());
            std::ranges::sort(paths, [](const auto& left, const auto& right) {
                return std::distance(left.begin(), left.end()) < std::distance(right.begin(), right.end());
            });
            std::vector<std::filesystem::path> nonOverlappingPaths;
            for (const auto& path : paths) {
                const bool covered = std::ranges::any_of(nonOverlappingPaths, [&path](const auto& parent) {
                    const auto relative = path.lexically_relative(parent);
                    return path != parent && !relative.empty() && *relative.begin() != "..";
                });
                if (!covered) nonOverlappingPaths.push_back(path);
            }
            paths = std::move(nonOverlappingPaths);

            bool succeeded = false;
            QString details;
            if (module->requiresRoot()) {
                QStringList arguments{QCoreApplication::applicationFilePath(), "--clean", "--privileged",
                        "--module", moduleName, "--json", "--deep",
						"--min-size", QString::number(minSizeSpin->value())};
				if (mountedCheck->isChecked()) arguments << "--mounted";
                const bool hasCaution = std::ranges::any_of(findings, [](const QTreeWidgetItem* finding) {
                    return finding->data(0, FindingRiskRole).toInt() == Qt::Checked;
                });
                if (hasCaution) arguments << "--include-caution";
                for (const auto& path : paths) {
                    arguments << "--path" << QString::fromStdString(path.string());
                }
                QProcess process;
                process.start("pkexec", arguments);
                if (process.waitForStarted() && process.waitForFinished(-1)) {
                    succeeded = process.exitStatus() == QProcess::NormalExit && process.exitCode() == 0;
                    details = QString::fromLocal8Bit(process.readAllStandardOutput() +
                                                     process.readAllStandardError()).trimmed();
                } else {
                    details = "Could not start pkexec.";
                }
            } else {
                const auto result = module->clean(paths, false);
                succeeded = result.has_value();
                if (!result) details = QString::fromStdString(result.error().message);
            }

            if (succeeded) {
                appendLog(log, displayName(moduleName.toStdString()) + ": cleaned " +
                               QString::number(paths.size()) + " selected item(s).");
                for (const auto& path : paths) {
                    for (QTreeWidgetItemIterator item(sourceTree); *item; ++item) {
                        if ((*item)->data(0, FindingPathRole).toString().toStdString() != path.string()) continue;
                        auto* parent = (*item)->parent();
                        if (parent != nullptr) delete parent->takeChild(parent->indexOfChild(*item));
                        break;
                    }
                }
            } else {
                appendLog(log, displayName(moduleName.toStdString()) + " cleanup failed: " + details);
            }
        }
        updateCleanButton();
    });

    window.show();
    return application.exec();
}
} // namespace syssweeper