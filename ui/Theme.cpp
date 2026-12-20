#include "ui/Theme.hpp"

#include <QApplication>
#include <QColor>
#include <QFont>
#include <QPalette>

// Resources must be initialised from the global namespace; the stylesheet below uses them.
static void initThemeResources() { Q_INIT_RESOURCE(resources); }

namespace syssweeper::theme {

QString styleSheet() {
	QString sheet = R"CSS(
QWidget { color: @text; }
QMainWindow, QWidget#root { background: @window; }
QToolTip { background: @raised; color: @text; border: 1px solid @line; padding: 6px 8px; }

QFrame#topBar { background: @panel; border: none; border-bottom: 1px solid @line; }
QLabel[role="appTitle"] { font-size: 19px; font-weight: 700; }
QLabel[role="appTagline"] { color: @muted; }

QFrame[role="card"] { background: @panel; border: 1px solid @line; border-radius: 12px; }
QFrame[role="divider"] { background: @line; border: none; max-height: 1px; min-height: 1px; }
QLabel[role="cardTitle"] { font-size: 14px; font-weight: 700; }
QLabel[role="sectionTitle"] { color: @muted; font-size: 12px; font-weight: 600; }
QLabel[role="muted"] { color: @muted; }
QLabel[role="faint"] { color: @faint; }
QLabel[role="badge"] { background: @raised; color: @muted; border-radius: 9px; padding: 1px 9px; font-size: 11px; }
QLabel[role="bigNumber"] { font-size: 24px; font-weight: 700; }
QLabel[role="detail"] { color: @muted; }
QLabel[role="emptyTitle"] { font-size: 18px; font-weight: 700; }
QLabel[role="emptyText"] { color: @muted; font-size: 13px; }

QPushButton { background: @raised; border: 1px solid @line; border-radius: 8px; padding: 7px 14px; color: @text; }
QPushButton:hover { background: @hover; }
QPushButton:pressed { background: @card; }
QPushButton:disabled { color: @faint; background: @panel; border-color: @line; }
QPushButton[role="primary"] { background: @accent; color: #06222B; border: 1px solid @accent; font-weight: 700; padding: 8px 24px; }
QPushButton[role="primary"]:hover { background: #62D3F0; border-color: #62D3F0; }
QPushButton[role="primary"]:pressed { background: #2AA9CC; }
QPushButton[role="primary"]:disabled { background: #1B3B47; color: #5F8493; border-color: #1B3B47; }
QPushButton[role="danger"] { background: @danger; color: #2A0C0F; border: 1px solid @danger; font-weight: 700; padding: 8px 22px; }
QPushButton[role="danger"]:hover { background: #F4868D; border-color: #F4868D; }
QPushButton[role="danger"]:pressed { background: #D4545C; }
QPushButton[role="danger"]:disabled { background: #34242A; color: #7D5A60; border-color: #34242A; }
QPushButton[role="link"] { background: transparent; border: none; color: @accent; padding: 3px 7px; border-radius: 5px; }
QPushButton[role="link"]:hover { background: @raised; }
QPushButton[role="link"]:disabled { color: @faint; background: transparent; }

QCheckBox { spacing: 9px; }
QCheckBox[role="source"] { font-weight: 600; }
QCheckBox::indicator, QTreeView::indicator { width: 16px; height: 16px; border: 1px solid #4D6182; border-radius: 4px; background: @window; }
QCheckBox::indicator:hover, QTreeView::indicator:hover { border-color: @accent; }
QCheckBox::indicator:checked, QTreeView::indicator:checked { background: @accent; border-color: @accent; image: url(:/icons/check.png); }
QCheckBox::indicator:indeterminate, QTreeView::indicator:indeterminate { background: @accent; border-color: @accent; image: url(:/icons/partial.png); }
QCheckBox::indicator:disabled { border-color: @line; background: @panel; }
QCheckBox::indicator:checked:disabled { background: #2B5C6B; border-color: #2B5C6B; }

QTreeWidget { background: @panel; border: none; outline: 0; }
QTreeWidget::item { padding: 4px 2px; border: none; }
QTreeWidget::item:hover { background: #1F2B3E; }
QTreeWidget::item:selected { background: @accentDeep; color: white; }
QHeaderView::section { background: @panel; color: @muted; border: none; border-bottom: 1px solid @line; padding: 7px 8px; font-weight: 600; }

QPlainTextEdit#activityLog { background: #0F141D; border: 1px solid @line; border-radius: 10px; padding: 8px; selection-background-color: @accentDeep; }
QScrollArea { background: transparent; border: none; }
QScrollArea > QWidget > QWidget { background: transparent; }

QScrollBar:vertical { background: transparent; width: 12px; margin: 2px; }
QScrollBar::handle:vertical { background: #34445F; border-radius: 4px; min-height: 28px; }
QScrollBar::handle:vertical:hover { background: #46597A; }
QScrollBar:horizontal { background: transparent; height: 12px; margin: 2px; }
QScrollBar::handle:horizontal { background: #34445F; border-radius: 4px; min-width: 28px; }
QScrollBar::handle:horizontal:hover { background: #46597A; }
QScrollBar::add-line, QScrollBar::sub-line { height: 0; width: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: none; }

QProgressBar { background: @raised; border: none; border-radius: 3px; max-height: 6px; min-height: 6px; text-align: center; }
QProgressBar::chunk { background: @accent; border-radius: 3px; }

QStatusBar { background: #0F141D; border-top: 1px solid @line; color: @muted; }
QStatusBar::item { border: none; }
QSplitter::handle { background: transparent; }
QMenu { background: @card; border: 1px solid @line; padding: 4px; }
QMenu::item { padding: 6px 18px; border-radius: 5px; }
QMenu::item:selected { background: @accentDeep; }
)CSS";
	const std::pair<const char*, const char*> tokens[] = {
		{"@window", window}, {"@panel", panel}, {"@card", card}, {"@raised", raised}, {"@hover", hover},
		{"@line", line}, {"@text", text}, {"@muted", muted}, {"@faint", faint}, {"@accentDeep", accentDeep},
		{"@accent", accent}, {"@danger", danger}};
	for (const auto& [token, value] : tokens) sheet.replace(QLatin1String(token), QLatin1String(value));
	return sheet;
}

void apply(QApplication& application) {
	initThemeResources();
	application.setStyle("Fusion");
	QPalette palette;
	const QColor windowColor(window);
	const QColor textColor(text);
	const QColor disabledText(faint);
	palette.setColor(QPalette::Window, windowColor);
	palette.setColor(QPalette::WindowText, textColor);
	palette.setColor(QPalette::Base, QColor(panel));
	palette.setColor(QPalette::AlternateBase, QColor(card));
	palette.setColor(QPalette::Text, textColor);
	palette.setColor(QPalette::Button, QColor(raised));
	palette.setColor(QPalette::ButtonText, textColor);
	palette.setColor(QPalette::ToolTipBase, QColor(raised));
	palette.setColor(QPalette::ToolTipText, textColor);
	palette.setColor(QPalette::PlaceholderText, disabledText);
	palette.setColor(QPalette::Highlight, QColor(accentDeep));
	palette.setColor(QPalette::HighlightedText, Qt::white);
	palette.setColor(QPalette::Link, QColor(accent));
	palette.setColor(QPalette::Mid, QColor(line));
	palette.setColor(QPalette::Dark, QColor(window).darker(130));
	palette.setColor(QPalette::Light, QColor(hover));
	for (const auto role : {QPalette::WindowText, QPalette::Text, QPalette::ButtonText})
		palette.setColor(QPalette::Disabled, role, disabledText);
	application.setPalette(palette);

	QFont font = application.font();
	if (font.pointSizeF() < 10.0) font.setPointSizeF(10.0);
	application.setFont(font);
	application.setStyleSheet(styleSheet());
}

} // namespace syssweeper::theme
