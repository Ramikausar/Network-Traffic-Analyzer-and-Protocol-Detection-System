"""Light and dark theme definitions and Qt stylesheet (QSS) builders."""

from __future__ import annotations

from dataclasses import dataclass
from PySide6.QtWidgets import QApplication


@dataclass(frozen=True)
class ThemePalette:
    """Color tokens for a desktop UI theme."""

    name: str
    window_bg: str
    sidebar_bg: str
    header_bg: str
    surface_bg: str
    surface_alt_bg: str
    border: str
    text_primary: str
    text_secondary: str
    text_muted: str
    accent: str
    accent_hover: str
    accent_soft: str
    success: str
    warning: str
    danger: str
    nav_hover: str
    nav_active_bg: str


DARK_PALETTE = ThemePalette(
    name="dark",
    window_bg="#0F172A",
    sidebar_bg="#111827",
    header_bg="#131C31",
    surface_bg="#1E293B",
    surface_alt_bg="#263349",
    border="#334155",
    text_primary="#F1F5F9",
    text_secondary="#CBD5E1",
    text_muted="#94A3B8",
    accent="#38BDF8",
    accent_hover="#0EA5E9",
    accent_soft="rgba(56, 189, 248, 0.14)",
    success="#22C55E",
    warning="#F59E0B",
    danger="#EF4444",
    nav_hover="#1E293B",
    nav_active_bg="#1E3A5F",
)

LIGHT_PALETTE = ThemePalette(
    name="light",
    window_bg="#F1F5F9",
    sidebar_bg="#FFFFFF",
    header_bg="#FFFFFF",
    surface_bg="#FFFFFF",
    surface_alt_bg="#F8FAFC",
    border="#CBD5E1",
    text_primary="#0F172A",
    text_secondary="#334155",
    text_muted="#64748B",
    accent="#0284C7",
    accent_hover="#0369A1",
    accent_soft="rgba(2, 132, 199, 0.10)",
    success="#16A34A",
    warning="#D97706",
    danger="#DC2626",
    nav_hover="#F1F5F9",
    nav_active_bg="#E0F2FE",
)

THEMES: dict[str, ThemePalette] = {
    "dark": DARK_PALETTE,
    "light": LIGHT_PALETTE,
}


def get_palette(theme_name: str) -> ThemePalette:
    """Return the ThemePalette for 'light' or 'dark', defaulting to dark."""
    return THEMES.get(theme_name.lower(), DARK_PALETTE)


def build_stylesheet(palette: ThemePalette) -> str:
    """Generate a cohesive QSS stylesheet from the given ThemePalette."""
    p = palette
    return f"""
    QMainWindow, QWidget#CentralRoot {{
        background-color: {p.window_bg};
        color: {p.text_primary};
        font-family: "Segoe UI", "Inter", sans-serif;
        font-size: 13px;
    }}

    QWidget {{
        color: {p.text_primary};
    }}

    QFrame#Sidebar {{
        background-color: {p.sidebar_bg};
        border-right: 1px solid {p.border};
    }}

    QFrame#TopHeader {{
        background-color: {p.header_bg};
        border-bottom: 1px solid {p.border};
    }}

    QLabel#AppTitle {{
        font-size: 15px;
        font-weight: 700;
        color: {p.text_primary};
    }}

    QLabel#AppSubtitle {{
        font-size: 11px;
        color: {p.text_muted};
    }}

    QLabel#PageTitle {{
        font-size: 20px;
        font-weight: 700;
        color: {p.text_primary};
    }}

    QLabel#SectionTitle {{
        font-size: 14px;
        font-weight: 600;
        color: {p.text_primary};
    }}

    QLabel#MutedText {{
        color: {p.text_muted};
        font-size: 12px;
    }}

    QLabel#StatusBadgeIdle {{
        background-color: {p.surface_alt_bg};
        color: {p.text_secondary};
        border: 1px solid {p.border};
        border-radius: 11px;
        padding: 3px 10px;
        font-size: 11px;
        font-weight: 600;
    }}

    QLabel#StatusBadgeActive {{
        background-color: rgba(34, 197, 94, 0.16);
        color: {p.success};
        border: 1px solid {p.success};
        border-radius: 11px;
        padding: 3px 10px;
        font-size: 11px;
        font-weight: 700;
    }}

    QLabel#StatusBadgePaused {{
        background-color: rgba(245, 158, 11, 0.16);
        color: {p.warning};
        border: 1px solid {p.warning};
        border-radius: 11px;
        padding: 3px 10px;
        font-size: 11px;
        font-weight: 700;
    }}

    QLabel#StatusBadgeError {{
        background-color: rgba(239, 68, 68, 0.16);
        color: {p.danger};
        border: 1px solid {p.danger};
        border-radius: 11px;
        padding: 3px 10px;
        font-size: 11px;
        font-weight: 700;
    }}

    QLabel#ErrorBanner {{
        background-color: rgba(239, 68, 68, 0.12);
        color: {p.danger};
        border: 1px solid {p.danger};
        border-radius: 8px;
        padding: 10px 14px;
        font-size: 12px;
        font-weight: 500;
    }}

    QLabel#WarningBanner {{
        background-color: rgba(245, 158, 11, 0.12);
        color: {p.warning};
        border: 1px solid {p.warning};
        border-radius: 8px;
        padding: 8px 12px;
        font-size: 12px;
        font-weight: 500;
    }}

    QLabel#InfoChip {{
        background-color: {p.surface_alt_bg};
        color: {p.text_secondary};
        border: 1px solid {p.border};
        border-radius: 6px;
        padding: 4px 10px;
        font-size: 12px;
    }}

    QPushButton#NavButton {{
        text-align: left;
        padding: 9px 14px;
        border: none;
        border-radius: 8px;
        background-color: transparent;
        color: {p.text_secondary};
        font-size: 13px;
        font-weight: 500;
    }}

    QPushButton#NavButton:hover {{
        background-color: {p.nav_hover};
        color: {p.text_primary};
    }}

    QPushButton#NavButton[active="true"] {{
        background-color: {p.nav_active_bg};
        color: {p.accent};
        font-weight: 600;
        border-left: 3px solid {p.accent};
    }}

    QFrame#Card {{
        background-color: {p.surface_bg};
        border: 1px solid {p.border};
        border-radius: 10px;
    }}

    QFrame#SubtleCard {{
        background-color: {p.surface_alt_bg};
        border: 1px solid {p.border};
        border-radius: 8px;
    }}

    QLabel#StatValue {{
        font-size: 22px;
        font-weight: 700;
        color: {p.text_primary};
    }}

    QLabel#StatLabel {{
        font-size: 12px;
        font-weight: 600;
        color: {p.text_muted};
    }}

    QPushButton {{
        background-color: {p.surface_alt_bg};
        color: {p.text_primary};
        border: 1px solid {p.border};
        border-radius: 6px;
        padding: 6px 14px;
        font-weight: 500;
    }}

    QPushButton:hover {{
        border-color: {p.accent};
    }}

    QPushButton#PrimaryButton {{
        background-color: {p.accent};
        color: #FFFFFF;
        border: none;
        font-weight: 600;
    }}

    QPushButton#PrimaryButton:hover {{
        background-color: {p.accent_hover};
    }}

    QPushButton#DangerButton {{
        background-color: rgba(239, 68, 68, 0.14);
        color: {p.danger};
        border: 1px solid {p.danger};
        font-weight: 600;
    }}

    QPushButton#DangerButton:hover {{
        background-color: {p.danger};
        color: #FFFFFF;
    }}

    QPushButton:disabled {{
        opacity: 0.45;
        color: {p.text_muted};
    }}

    QTableView, QTableWidget, QTreeWidget {{
        background-color: {p.surface_bg};
        alternate-background-color: {p.surface_alt_bg};
        color: {p.text_primary};
        border: 1px solid {p.border};
        border-radius: 8px;
        selection-background-color: {p.nav_active_bg};
        selection-color: {p.text_primary};
        gridline-color: {p.border};
    }}

    QPlainTextEdit {{
        background-color: {p.surface_alt_bg};
        color: {p.text_primary};
        border: 1px solid {p.border};
        border-radius: 6px;
        padding: 8px;
    }}

    QTabWidget::pane {{
        border: 1px solid {p.border};
        border-radius: 6px;
        background-color: {p.surface_bg};
    }}

    QTabBar::tab {{
        background-color: {p.surface_alt_bg};
        color: {p.text_secondary};
        border: 1px solid {p.border};
        padding: 6px 12px;
        margin-right: 4px;
        border-top-left-radius: 6px;
        border-top-right-radius: 6px;
    }}

    QTabBar::tab:selected {{
        background-color: {p.surface_bg};
        color: {p.accent};
        font-weight: 600;
    }}

    QHeaderView::section {{
        background-color: {p.surface_alt_bg};
        color: {p.text_secondary};
        border: none;
        border-bottom: 1px solid {p.border};
        border-right: 1px solid {p.border};
        padding: 6px 8px;
        font-weight: 600;
        font-size: 12px;
    }}

    QCheckBox {{
        color: {p.text_secondary};
        spacing: 6px;
    }}

    QComboBox, QSpinBox, QLineEdit {{
        background-color: {p.surface_alt_bg};
        color: {p.text_primary};
        border: 1px solid {p.border};
        border-radius: 6px;
        padding: 5px 10px;
        min-height: 20px;
    }}

    QComboBox:focus, QSpinBox:focus, QLineEdit:focus {{
        border-color: {p.accent};
    }}

    QStatusBar {{
        background-color: {p.header_bg};
        color: {p.text_muted};
        border-top: 1px solid {p.border};
        font-size: 12px;
    }}

    QScrollArea {{
        border: none;
        background-color: transparent;
    }}
    """


def apply_theme(app: QApplication, theme_name: str) -> ThemePalette:
    """Apply the selected theme stylesheet to the running QApplication."""
    palette = get_palette(theme_name)
    app.setStyleSheet(build_stylesheet(palette))
    return palette
