#pragma once

#include <QString>

class QApplication;

namespace syssweeper::theme {

// Colors shared by the stylesheet and the custom painting code.
inline constexpr const char* window = "#121721";
inline constexpr const char* panel = "#171E2B";
inline constexpr const char* card = "#1C2433";
inline constexpr const char* raised = "#243044";
inline constexpr const char* hover = "#2B3A52";
inline constexpr const char* line = "#2B374B";
inline constexpr const char* text = "#DCE5F0";
inline constexpr const char* muted = "#8A9BB3";
inline constexpr const char* faint = "#5F7089";
inline constexpr const char* accent = "#3CC4E8";
inline constexpr const char* accentDeep = "#1F6F8A";
inline constexpr const char* safe = "#5CD3A0";
inline constexpr const char* caution = "#F0A85A";
inline constexpr const char* danger = "#EF6B73";

// Applies the Fusion style, the dark palette and the stylesheet to the whole application.
void apply(QApplication& application);
[[nodiscard]] QString styleSheet();

} // namespace syssweeper::theme
