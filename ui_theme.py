"""Temas centralizados (Escuro/Claro)."""

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices, QFont
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

PALETAS: dict[str, dict[str, str]] = {
    "light": {
        "bg": "#f1f5f9",
        "fg": "#0f172a",
        "surface": "#ffffff",
        "alt_surface": "#f8fafc",
        "border": "#cbd5e1",
        "header_bg": "#e2e8f0",
        "header_fg": "#334155",
        "tab_bg": "#e2e8f0",
        "tab_fg": "#475569",
        "tab_hover": "#cbd5e1",
        "tab_sel_bg": "#0284c7",
        "tab_sel_fg": "#ffffff",
        "btn_bg": "#e2e8f0",
        "btn_fg": "#0f172a",
        "btn_hover": "#cbd5e1",
        "btn_disabled_bg": "#e2e8f0",
        "btn_disabled_fg": "#94a3b8",
        "primary_bg": "#0284c7",
        "primary_fg": "#ffffff",
        "primary_hover": "#0369a1",
        "accent": "#0369a1",
        "muted": "#475569",
        "ok": "#047857",
        "warn": "#b45309",
        "err": "#dc2626",
        "rose": "#be123c",
        "scroll_track": "#e2e8f0",
        "scroll_handle": "#94a3b8",
        "scroll_hover": "#64748b",
        "status_bg": "#e2e8f0",
        "splitter": "#cbd5e1",
    },
    "dark": {
        "bg": "#0f172a",
        "fg": "#f8fafc",
        "surface": "#1e293b",
        "alt_surface": "#162032",
        "border": "#334155",
        "header_bg": "#0b1120",
        "header_fg": "#94a3b8",
        "tab_bg": "#1e293b",
        "tab_fg": "#94a3b8",
        "tab_hover": "#334155",
        "tab_sel_bg": "#0284c7",
        "tab_sel_fg": "#ffffff",
        "btn_bg": "#334155",
        "btn_fg": "#f8fafc",
        "btn_hover": "#475569",
        "btn_disabled_bg": "#1e293b",
        "btn_disabled_fg": "#64748b",
        "primary_bg": "#38bdf8",
        "primary_fg": "#0f172a",
        "primary_hover": "#0284c7",
        "accent": "#38bdf8",
        "muted": "#94a3b8",
        "ok": "#34d399",
        "warn": "#fbbf24",
        "err": "#f87171",
        "rose": "#fb7185",
        "scroll_track": "#0b1120",
        "scroll_handle": "#334155",
        "scroll_hover": "#475569",
        "status_bg": "#0b1120",
        "splitter": "#334155",
    },
}


def paleta_tema(tema: str) -> dict[str, str]:
    return PALETAS["light" if tema == "light" else "dark"]


def gerar_stylesheet_principal(tema: str) -> str:
    p = paleta_tema(tema)
    return f"""
        QMainWindow, QWidget, QDialog {{
            background-color: {p['bg']};
            color: {p['fg']};
        }}
        QLabel, QPushButton, QLineEdit, QComboBox, QListWidget, QTabBar, QStatusBar,
        QCheckBox, QGroupBox, QTreeWidget, QTableWidget, QTextBrowser {{
            font-family: 'Segoe UI', sans-serif;
            font-size: 12px;
        }}
        QToolTip {{
            background-color: {p['surface']};
            color: {p['fg']};
            border: 1px solid {p['border']};
            padding: 4px 6px;
        }}
        QGroupBox {{
            border: 1px solid {p['border']};
            border-radius: 6px;
            margin-top: 10px;
            padding-top: 10px;
            font-weight: bold;
            color: {p['accent']};
        }}
        QGroupBox::title {{
            subcontrol-origin: margin;
            left: 10px;
            padding: 0 4px;
        }}
        QSplitter::handle {{
            background-color: {p['splitter']};
            border-radius: 2px;
        }}
        QSplitter::handle:horizontal {{
            width: 4px;
            margin: 2px 1px;
        }}
        QSplitter::handle:vertical {{
            height: 4px;
            margin: 1px 2px;
        }}
        QSplitter::handle:hover {{
            background-color: {p['accent']};
        }}
        QTreeWidget, QTableWidget, QTextBrowser {{
            background-color: {p['surface']};
            border: 1px solid {p['border']};
            border-radius: 5px;
            color: {p['fg']};
            gridline-color: {p['border']};
            alternate-background-color: {p['alt_surface']};
        }}
        QTreeWidget::item:hover, QTableWidget::item:hover {{
            background-color: {p['tab_hover']};
        }}
        QTreeWidget::item:selected, QTableWidget::item:selected {{
            background-color: {p['tab_sel_bg']};
            color: {p['tab_sel_fg']};
        }}
        QHeaderView::section {{
            background-color: {p['header_bg']};
            color: {p['header_fg']};
            border: 1px solid {p['border']};
            padding: 5px 6px;
            font-weight: bold;
        }}
        QScrollArea {{
            border: none;
            background-color: transparent;
        }}
        QScrollBar:vertical {{
            background: {p['scroll_track']};
            width: 10px;
            margin: 0px;
        }}
        QScrollBar::handle:vertical {{
            background: {p['scroll_handle']};
            min-height: 24px;
            border-radius: 5px;
        }}
        QScrollBar::handle:vertical:hover {{
            background: {p['scroll_hover']};
        }}
        QScrollBar:horizontal {{
            background: {p['scroll_track']};
            height: 10px;
            margin: 0px;
        }}
        QScrollBar::handle:horizontal {{
            background: {p['scroll_handle']};
            min-width: 24px;
            border-radius: 5px;
        }}
        QScrollBar::handle:horizontal:hover {{
            background: {p['scroll_hover']};
        }}
        QScrollBar::add-line, QScrollBar::sub-line {{
            width: 0px;
            height: 0px;
        }}
        QTabWidget::pane {{
            border: 1px solid {p['border']};
            border-radius: 5px;
            background-color: {p['bg']};
        }}
        QTabBar::tab {{
            background-color: {p['tab_bg']};
            color: {p['tab_fg']};
            padding: 8px 14px;
            margin-right: 2px;
            border-top-left-radius: 5px;
            border-top-right-radius: 5px;
            font-weight: 600;
        }}
        QTabBar::tab:hover:!selected {{
            background-color: {p['tab_hover']};
            color: {p['fg']};
        }}
        QTabBar::tab:selected {{
            background-color: {p['tab_sel_bg']};
            color: {p['tab_sel_fg']};
        }}
        QLineEdit, QComboBox, QListWidget, QPlainTextEdit {{
            background-color: {p['surface']};
            border: 1px solid {p['border']};
            border-radius: 5px;
            padding: 6px 8px;
            color: {p['fg']};
        }}
        QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus {{
            border: 1px solid {p['accent']};
        }}
        QListWidget::item {{
            padding: 7px 8px;
            border-radius: 4px;
        }}
        QListWidget::item:hover:!selected {{
            background-color: {p['tab_hover']};
        }}
        QListWidget::item:selected {{
            background-color: {p['tab_sel_bg']};
            color: {p['tab_sel_fg']};
            font-weight: bold;
        }}
        QPushButton {{
            background-color: {p['btn_bg']};
            border: 1px solid {p['border']};
            border-radius: 5px;
            padding: 6px 12px;
            font-weight: 600;
            color: {p['btn_fg']};
        }}
        QPushButton:hover {{
            background-color: {p['btn_hover']};
        }}
        QPushButton[compact="true"] {{
            padding: 4px 8px;
        }}
        QPushButton#PrimaryBtn {{
            background-color: {p['primary_bg']};
            border-color: {p['primary_bg']};
            color: {p['primary_fg']};
        }}
        QPushButton#PrimaryBtn:hover {{
            background-color: {p['primary_hover']};
            border-color: {p['primary_hover']};
            color: #ffffff;
        }}
        QPushButton#InjectBtn {{
            background-color: #f59e0b;
            border-color: #d97706;
            color: #0f172a;
        }}
        QPushButton#InjectBtn:hover {{
            background-color: #d97706;
            color: #ffffff;
        }}
        QPushButton#SuccessBtn {{
            background-color: #10b981;
            border-color: #059669;
            color: #052e16;
        }}
        QPushButton#SuccessBtn:hover {{
            background-color: #059669;
            color: #ffffff;
        }}
        QPushButton#PresetBtn {{
            background-color: transparent;
            border: 1px solid {p['border']};
            color: {p['accent']};
            padding: 4px 10px;
        }}
        QPushButton#PresetBtn:hover {{
            border-color: {p['accent']};
        }}
        QPushButton:disabled,
        QPushButton#PrimaryBtn:disabled,
        QPushButton#InjectBtn:disabled,
        QPushButton#SuccessBtn:disabled {{
            background-color: {p['btn_disabled_bg']};
            color: {p['btn_disabled_fg']};
            border: 1px solid {p['border']};
        }}
        QStatusBar {{
            background-color: {p['status_bg']};
            color: {p['muted']};
        }}
    """
