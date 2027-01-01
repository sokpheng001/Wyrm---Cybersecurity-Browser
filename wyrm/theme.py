#------------------------------------------------------------------------------
# Wyrm — wyrm/theme.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""Carbon-style themes (IBM Carbon Design System tokens): Gray 100 (dark) and White (light).

Carbon traits applied here: IBM Plex type, square corners, flat layers instead of borders/shadows,
bottom-border fields, 2px focus outlines, line tabs, and a dark UI-shell header in both themes.
"""
from __future__ import annotations

from pathlib import Path
import sys
from string import Template

from PySide6.QtCore import QEvent, QObject, Qt
from PySide6.QtGui import QColor, QFont, QFontDatabase, QPalette
from PySide6.QtWidgets import QAbstractButton, QComboBox, QMenu, QMessageBox, QProxyStyle, QTabBar, QTableView, QTreeWidget, QWidget

FONT_DIR = Path(__file__).parent / "assets" / "fonts"
SANS = "IBM Plex Sans"
MONO = "IBM Plex Mono"

SHELL = dict(shell="#161616", shell_text="#f4f4f4", shell_muted="#c6c6c6", shell_hover="#2c2c2c",
             shell_active="#393939", shell_border="#393939")

PALETTES = {
    "dark": dict(SHELL, bg="#161616", layer="#262626", layer2="#393939", zebra="#2c2c2c", hover="#333333", selected="#393939",
                 field="#262626", text="#f4f4f4", muted="#c6c6c6", placeholder="#6f6f6f", border="#393939",
                 strong="#6f6f6f", interactive="#4589ff", button="#0f62fe", button_hover="#0353e9",
                 secondary="#6f6f6f", secondary_hover="#606060", link="#78a9ff", focus="#ffffff", icon="#f4f4f4",
                 error="#fa4d56", success="#42be65", warning="#f1c21b",
                 tag_ok_bg="#044317", tag_ok_fg="#6fdc8c", tag_bad_bg="#750e13", tag_bad_fg="#ffb3b8",
                 banner="#3d3100", banner_text="#f1c21b", banner_border="#8e6a00"),
    "light": dict(SHELL, bg="#ffffff", layer="#f4f4f4", layer2="#e0e0e0", zebra="#ededed", hover="#e8e8e8", selected="#e0e0e0",
                  field="#f4f4f4", text="#161616", muted="#525252", placeholder="#a8a8a8", border="#e0e0e0",
                  strong="#8d8d8d", interactive="#0f62fe", button="#0f62fe", button_hover="#0353e9",
                  secondary="#393939", secondary_hover="#4c4c4c", link="#0f62fe", focus="#0f62fe", icon="#161616",
                  error="#da1e28", success="#24a148", warning="#f1c21b",
                  tag_ok_bg="#a7f0ba", tag_ok_fg="#0e6027", tag_bad_bg="#ffd7d9", tag_bad_fg="#a2191f",
                  banner="#fcf4d6", banner_text="#161616", banner_border="#f1c21b"),
    # Hacker: the dark "pro tool" look used by professional testing tools (graphite neutrals, orange accent, as in
    # Burp Suite's dark theme), with mono type in the address bar and data views (see HACKER_QSS).
    "hacker": dict(shell="#0b0d10", shell_text="#e6e8eb", shell_muted="#9aa3ad", shell_hover="#1a1e23",
                   shell_active="#23282e", shell_border="#2a3037",
                   bg="#111418", layer="#181c21", layer2="#21262c", zebra="#1c2127", hover="#1f242a", selected="#2a2f36",
                   field="#14181c", text="#e6e8eb", muted="#9aa3ad", placeholder="#5f6873", border="#2a3037",
                   strong="#4b545e", interactive="#ff7a1a", button="#e8620c", button_hover="#ff7a1a",
                   secondary="#2f353c", secondary_hover="#3a4149", link="#ffa45c", focus="#ff7a1a", icon="#d5d9de",
                   error="#ff5c5c", success="#3fb950", warning="#f0b429",
                   tag_ok_bg="#0f2e1a", tag_ok_fg="#7ee2a0", tag_bad_bg="#4a1414", tag_bad_fg="#ffb0b0",
                   banner="#2b1d0e", banner_text="#ffc078", banner_border="#e8620c"),
    # Venom: Wyrm's signature theme — a near-black, green-tinted shell with an emerald accent and a faint acid-green
    # glow on the things you act on (address-bar caret, primary buttons, focus). Mono type in data views, like Hacker.
    "venom": dict(shell="#070b09", shell_text="#e6f2ec", shell_muted="#8fa89b", shell_hover="#10231a",
                  shell_active="#163026", shell_border="#1b2a22",
                  bg="#0a0f0d", layer="#101713", layer2="#18241d", zebra="#121a15", hover="#15211b", selected="#1d2f26",
                  field="#0d130f", text="#e6f2ec", muted="#8fa89b", placeholder="#5a6d62", border="#1f2e26",
                  strong="#3c4f45", interactive="#2ee6a6", button="#13b981", button_hover="#2ee6a6",
                  secondary="#1b2a22", secondary_hover="#24352b", link="#5bf0c0", focus="#2ee6a6", icon="#cfe6db",
                  error="#ff5c6c", success="#3fe08f", warning="#f0b429",
                  tag_ok_bg="#06301f", tag_ok_fg="#6ff0bd", tag_bad_bg="#3d1116", tag_bad_fg="#ffb0b8",
                  banner="#07261a", banner_text="#7ff0c4", banner_border="#13b981"),
}

# Red/Blue team modes: Red (default, offensive) uses the red accent; Blue (defensive) swaps it to blue.
MODE_ACCENT = {
    "blue": {"dark": {}, "light": {}},
    "red": {
        "dark": dict(interactive="#fa4d56", button="#da1e28", button_hover="#ba1b23", link="#ff8389", select="#da1e28"),
        "light": dict(interactive="#da1e28", button="#da1e28", button_hover="#ba1b23", link="#da1e28",
                      select="#da1e28", focus="#da1e28"),
        "hacker": dict(interactive="#ff4d4f", button="#d9363e", button_hover="#ff4d4f", link="#ff8a8c",
                       select="#ff4d4f", focus="#ff4d4f"),
        # Venom keeps a green soul; Red-team mode shifts the accent to a hot coral-red so offensive mode still reads.
        "venom": dict(interactive="#ff4d6d", button="#e11d48", button_hover="#ff4d6d", link="#ff8fa3",
                      select="#ff4d6d", focus="#ff4d6d"),
    },
}


def resolve_palette(theme: str, mode: str = "blue") -> dict:
    p = dict(PALETTES[theme])
    p.update(MODE_ACCENT.get(mode, MODE_ACCENT["blue"]).get(theme, {}))
    return p


# Carbon status scale for findings / grades
SEVERITY = {"critical": "#da1e28", "high": "#ff832b", "medium": "#b28600", "low": "#4589ff", "info": "#8d8d8d"}
GRADE = {"A": "#24a148", "B": "#42be65", "C": "#f1c21b", "D": "#ff832b", "E": "#fa4d56", "F": "#da1e28"}

# Corner radii: IBM Carbon colours, type, spacing and focus rings, with softly rounded corners on one scale.
# Just a little round. xs: checkboxes · sm: controls (buttons, fields, menu items) · md: containers and tabs
# (address bar, browser tabs, lists, find bar, toolbar tiles) · lg: large surfaces (command palette, popups). Menus and tooltips are separate OS windows: they
# get rounded corners only where the window can be transparent (macOS, Windows); on Linux they stay square, since
# without a compositor the corners would paint black.
ROUNDED_POPUPS = sys.platform in ("darwin", "win32")
# Frameless pop-up windows that get see-through rounded corners (each has a background + radius rule above/below).
ROUNDED_WINDOWS = {"ConfirmDialog", "ClearDataDialog", "CmdPalette", "TabSearchPopup", "DownloadsPopup"}
RADII = dict(r_xs="2px", r_sm="3px", r_md="6px", r_lg="8px",
             r_pop="6px" if ROUNDED_POPUPS else "0", r_tip="8px" if ROUNDED_POPUPS else "0")

QSS = Template("""
* { font-family: "$sans"; }
QWidget { color: $text; font-size: 13px; }
/* the window background shows only through the 1px native frame gaps; paint it the shell colour so the top
   frame line matches the dark title bar instead of flashing white (the content area is painted by #Root) */
QMainWindow { background: $shell; }
#Root { background: $bg; }
QMainWindow::separator { background: $border; width: 1px; height: 1px; }

/* ---------- UI shell header (always dark, like Carbon) ---------- */
QToolBar#ShellBar, QToolBar#NavToolBar { border: none; padding: 0; margin: 0; spacing: 0; }
QToolBar#ShellBar { background: $shell; }
QToolBar#NavToolBar { background: $layer; }
QTabBar#MainTabs::close-button { image: url("$close"); subcontrol-position: right; width: 16px; height: 16px; margin: 0 4px; }
QTabBar#MainTabs::close-button:hover { background: $shell_active; }
#TabStrip { background: $shell; border-bottom: 1px solid $shell_border; }
#Brand { padding: 0; }
#TorTag { background: #8a3ffc; color: #ffffff; font-size: 12px; padding: 1px 8px; border-radius: $r_sm; }
#PrivateTag { background: #525252; color: #ffffff; font-size: 12px; font-weight: 600; padding: 1px 8px; border-radius: $r_sm; }
#BrandDivider { background: $shell_border; }
#TabStrip QToolButton { border: none; border-radius: 0; padding: 0; background: transparent; min-width: 40px; min-height: 40px; }
#TabStrip QToolButton:hover { background: $shell_hover; }
#TabStrip QToolButton#CloseButton:hover { background: #c42b1c; }
#TabStrip QToolButton#CaptionButton, #TabStrip QToolButton#CloseButton { min-width: 46px; }
#Content { background: $bg; }
/* ---------- bookmarks bar (top, like other browsers) ---------- */
QToolBar#BookmarksToolBar { background: $layer; border: none; padding: 0; margin: 0; }
#BookmarksBar { background: $layer; border-bottom: 1px solid $border; }
#BookmarksBar QToolButton#BmBtn { border: none; border-radius: 6px; padding: 3px 8px; margin: 0; background: transparent; color: $text; font-size: 12px; }
#BookmarksBar QToolButton#BmBtn:hover { background: $hover; }
#BookmarksBar QLabel#BmHint { color: $muted; font-size: 12px; padding: 2px 8px; }
QTabBar#MainTabs { background: transparent; }
QTabBar#MainTabs::tab {
    background: transparent; color: $shell_muted; padding: 0 8px 0 16px; height: 38px; margin: 3px 2px 0 2px;
    border: none; border-top-left-radius: $r_md; border-top-right-radius: $r_md;
    border-bottom-left-radius: 0; border-bottom-right-radius: 0;
    min-width: 72px; max-width: 220px; font-size: 13px;   /* QA-U2: shrink (and elide) before scrolling */
}
QTabBar#MainTabs::tab:hover:!selected { background: $shell_hover; color: $shell_text; }
/* the accent line is painted into the background (not a border): a border-top bends down the rounded corners
   into thick hooks, while the background is clipped cleanly to the rounded tab shape */
QTabBar#MainTabs::tab:selected { color: $text; border: none;
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 $interactive, stop:0.075 $interactive,
                                stop:0.0751 $layer, stop:1 $layer); }
/* QA-U2: the tab bar's own scroll arrows — give them a visible style (the generic #TabStrip rule made them
   blend into the dark strip) so hidden tabs can be reached with the mouse. More specific -> wins. */
QTabBar#MainTabs QToolButton { background: $shell_active; min-width: 22px; min-height: 36px; margin: 3px 0 0 0; }
QTabBar#MainTabs QToolButton:hover { background: $shell_hover; }
/* vertical tabs (left panel, Edge/Arc-style) */
#VTabs { background: $shell; border-right: 1px solid $shell_border; }
#VTabList { background: transparent; border: none; outline: none; }
#VTabList::item { color: $shell_muted; padding: 7px 8px; border-radius: $r_md; margin: 1px 0; }
#VTabList::item:hover { color: $shell_text; background: $shell_hover; }
#VTabList::item:selected { color: $text; background: $layer; }
#VTabNew { background: transparent; color: $shell_muted; border: none; text-align: left; padding: 8px; border-radius: $r_md; font-size: 13px; }
#VTabNew:hover { background: $shell_hover; color: $shell_text; }

/* ---------- navigation bar (soft, rounded, pill address bar) ---------- */
#NavBar { background: $layer; border-bottom: 1px solid $border; }
/* fixed 36x36 rounded tiles with a 2px margin (40px pitch): the hover/checked background is always centred on the icon */
#NavBar QToolButton { border: none; border-radius: $r_md; padding: 0; background: transparent; min-width: 36px; min-height: 36px; max-width: 36px; max-height: 36px; margin: 2px; }
#NavBar QToolButton:hover { background: $hover; }
/* "Update" pill, shown only when a newer release exists (like Brave's) */
#NavBar QPushButton#UpdateButton { background: $button; color: #ffffff; font-weight: 600; font-size: 13px;
    border: none; border-radius: 15px; padding: 0 14px 0 10px; min-height: 30px; max-height: 30px; margin: 0 6px; }
#NavBar QPushButton#UpdateButton:hover { background: $button_hover; }
/* Urgency tint, like Brave's menu button: green when fresh, amber after ~2 days, red after a week */
#NavBar QPushButton#UpdateButton[age="fresh"] { background: #1a9d4f; }
#NavBar QPushButton#UpdateButton[age="fresh"]:hover { background: #1fb259; }
#NavBar QPushButton#UpdateButton[age="aging"] { background: #d98324; }
#NavBar QPushButton#UpdateButton[age="aging"]:hover { background: #e8902c; }
#NavBar QPushButton#UpdateButton[age="stale"] { background: #d0392f; }
#NavBar QPushButton#UpdateButton[age="stale"]:hover { background: #e24338; }
#NavBar QLabel#Badge { background: $interactive; color: #ffffff; font-size: 10px; font-weight: 600;
    border-radius: 8px; padding: 0 4px; min-width: 8px; }
#NavBar QToolButton:checked { background: $selected; }
#NavBar QToolButton:focus { border: 2px solid $focus; }
QLineEdit#UrlBar {
    background: $field; border: 1px solid transparent; border-radius: $r_md; padding: 0 18px;
    min-height: 34px; font-size: 14px; color: $text; selection-background-color: $interactive;
}
QLineEdit#UrlBar:hover { background: $hover; }
QLineEdit#UrlBar:focus { background: $bg; border: 2px solid $interactive; padding: 0 17px; }
QComboBox#Engine, QComboBox#Engagement {
    background: $field; border: 1px solid transparent; border-radius: $r_md; padding: 0 14px;
    min-height: 34px; color: $text; font-size: 13px;
}
QComboBox#Engagement { font-weight: 600; }
QComboBox#Engine:hover, QComboBox#Engagement:hover { background: $hover; }
QComboBox#Engine:focus, QComboBox#Engagement:focus { border: 1px solid $focus; }
QLabel#ScopeBadge { border-radius: 12px; padding: 2px 10px; font-size: 12px; }
QLabel#ZoomBadge { border-radius: 12px; padding: 2px 10px; font-size: 12px; background: $layer2; color: $text;
    border: 1px solid $border; }
QLabel#ZoomBadge:hover { background: $hover; }
QLabel#UrlIcon { background: transparent; }
LoadingBar { background: $layer; }
#OfflineBanner { background: $banner; border-left: 3px solid $banner_border; }
#OfflineBanner QLabel { color: $banner_text; }
#CmdPalette { background: $bg; border: 1px solid $border; border-radius: $r_lg; }
#CmdPalette QLineEdit#CmdInput { padding: 9px 11px; font-size: 15px; border: 1px solid $border;
    border-radius: 8px; background: $field; color: $text; }
#CmdPalette QListWidget#CmdList { background: transparent; border: none; outline: none; font-size: 13.5px; }
#CmdPalette QListWidget#CmdList::item { padding: 8px 10px; border-radius: 6px; color: $text; }
#CmdPalette QListWidget#CmdList::item:selected,
#CmdPalette QListWidget#CmdList::item:hover { background: $hover; color: $text; }
#TabSearchPopup { background: $bg; border: 1px solid $border; border-radius: $r_lg; }
#TabSearchPopup QLineEdit#TabSearchInput { padding: 8px 10px; font-size: 14px; border: 1px solid $border;
    border-radius: 8px; background: $field; color: $text; }
#TabSearchPopup QListWidget#TabSearchList { background: transparent; border: none; outline: none; font-size: 13.5px; }
#TabSearchPopup QListWidget#TabSearchList::item { padding: 8px 10px; border-radius: 6px; color: $text; }
#TabSearchPopup QListWidget#TabSearchList::item:selected,
#TabSearchPopup QListWidget#TabSearchList::item:hover { background: $hover; color: $text; }
#DownloadsPopup { background: $bg; border: 1px solid $border; border-radius: $r_pop; }
#DownloadsPopup QFrame#DlRow { background: $layer; border: 1px solid $border; border-radius: $r_sm; }
#DownloadsPopup QLabel#DlName { font-weight: 600; color: $text; }
#DownloadsPopup QProgressBar { border: 1px solid $border; text-align: center; height: 16px; background: $field; }
#DownloadsPopup QProgressBar::chunk { background: $interactive; }
#InfoBanner { background: $banner; border-left: 3px solid $interactive; }
#InfoBanner QLabel { color: $banner_text; }

/* ---------- panels ---------- */
QDockWidget { color: $text; font-size: 14px; }
QWidget#NavColumn { background: $layer; border-right: 1px solid $border; }
QScrollArea#PanelNav { background: $layer; border: none; }
QWidget#NavBody { background: $layer; }
QLineEdit#NavSearch { padding: 5px 6px; font-size: 13px; }
QPushButton#NavGroup { color: $strong; font-size: 10.5px; font-weight: 700; letter-spacing: 0.4px; background: transparent;
    border: none; border-radius: 0; text-align: left; padding: 14px 8px 4px 10px; }
QPushButton#NavGroup:hover { color: $text; }
/* Tools tab: Burp-style vertical tool sidebar (grouped list on the left, tool page on the right) */
QWidget#ToolSidebar, QScrollArea#ToolSidebarScroll { background: $layer; }
QScrollArea#ToolSidebarScroll { border: none; border-right: 1px solid $border; }
QSplitter#ToolSplit::handle { background: $border; }
QLabel#ToolGroup { color: $strong; font-size: 10px; font-weight: 700; letter-spacing: 0.4px;
    padding: 4px 8px 2px 9px; }
QLabel#ToolGroup[spaced="true"] { padding-top: 12px; }
QPushButton#ToolRow { background: transparent; color: $muted; border: none; border-left: 3px solid transparent;
    border-radius: 0; text-align: left; padding: 6px 10px 6px 11px; font-size: 13px; font-weight: 400; }
QPushButton#ToolRow:hover { color: $text; background: $hover; }
QPushButton#ToolRow:checked { color: $text; background: $hover; border-left: 3px solid $interactive; font-weight: 600; }
QPushButton#NavItem { background: transparent; border: none; border-left: 3px solid transparent; border-radius: 0;
    text-align: left; padding: 8px 12px 8px 14px; color: $muted; font-weight: 400; }
QPushButton#NavItem:hover { background: $hover; color: $text; }
QPushButton#NavItem:checked { background: $hover; color: $text; border-left: 3px solid $interactive; font-weight: 600; }
QPushButton#DocsLink { background: transparent; border: none; color: $muted; font-size: 12px; padding: 2px 6px; }
QPushButton#DocsLink:hover { color: $interactive; text-decoration: underline; }

/* address-bar suggestion / history dropdown */
QListView#UrlPopup { background: $layer; border: 1px solid $border; outline: none;
    padding: 5px; font-size: 13.5px; color: $text; }
QListView#UrlPopup::item { padding: 7px 10px; border: none; border-radius: 0; color: $text; }
QListView#UrlPopup::item:selected, QListView#UrlPopup::item:hover {
    background: $hover; color: $text; border-left: 3px solid $interactive; padding-left: 7px; }
/* when a panel is detached into its own window, frame it so it's clearly separate */
QDockWidget[detached="true"] { border: 2px solid $interactive; }
QDockWidget[detached="true"] > #DockTitle { border-bottom: 1px solid $border; }
#DockTitle { background: $bg; }
#DockTitleLabel { font-size: 14px; font-weight: 600; color: $text; }
#DockTitle QToolButton { background: transparent; border: none; border-radius: 0; }
#DockTitle QToolButton:hover { background: $hover; }
#DockTitle QToolButton#DockClose:hover { background: #da1e28; }
QDockWidget > QWidget, QDialog, QMessageBox { background: $bg; }
QTabWidget::pane { border: none; background: $bg; }
QTabWidget > QTabBar::tab {
    background: transparent; color: $muted; padding: 9px 11px; border: none; border-radius: 0;
    border-bottom: 2px solid $border; font-size: 12.5px;
}
QTabWidget > QTabBar::tab:selected { color: $text; font-weight: 600; border-bottom: 2px solid $interactive; }
QTabWidget > QTabBar::tab:hover:!selected { color: $text; border-bottom: 2px solid $strong; }
QTabWidget > QTabBar QToolButton {  /* overflow scroll arrows */
    background: $layer; border: none; border-bottom: 2px solid $border; margin: 0; width: 18px;
}
QTabWidget > QTabBar QToolButton:hover { background: $hover; }
QTabWidget > QTabBar QToolButton:disabled { color: $placeholder; }

/* ---------- form controls (rounded, soft) ---------- */
QLineEdit, QPlainTextEdit, QTextBrowser, QSpinBox, QComboBox {
    background: $field; border: 1px solid $border; border-radius: $r_sm; padding: 7px 12px;
    color: $text; selection-background-color: $interactive; selection-color: #ffffff;
}
QLineEdit:focus, QPlainTextEdit:focus, QSpinBox:focus, QComboBox:focus { border: 1px solid $focus; }
/* Spin boxes use PlusMinus button symbols (set in code) for clear, usable +/- steppers. The subcontrols are
   left to the native style on purpose — styling ::up-button here blanked the arrows (QA-U6 regression). */
/* combobox-popup: 0 = plain drop-down list BELOW the box on every OS (macOS otherwise pops the list over
   the box, centred on the current item, covering the input) */
QComboBox { combobox-popup: 0; }
QMessageBox, QDialog#ClearDataDialog, QDialog#ConfirmDialog { background: $bg; border: 1px solid $border;
    border-radius: $r_pop; }  /* frameless message boxes keep a visible edge */
QLabel#DialogTitle { font-size: 18px; font-weight: 600; color: $text; }
QLabel#DialogBody { font-size: 14px; color: $text; }
#WnHead { background: $layer; border-bottom: 1px solid $border; border-top-left-radius: $r_pop;
    border-top-right-radius: $r_pop; }
#InsecureBanner { background: #b3261e; }
#InsecureBanner QLabel { color: #ffffff; }
QComboBox::drop-down { border: none; width: 24px; }
QComboBox::down-arrow { image: url("$chevron"); width: 12px; height: 12px; }
QComboBox QAbstractItemView { background: $layer; border: 1px solid $border; border-radius: 0;
    selection-background-color: $hover; selection-color: $text; outline: none; padding: 4px; }
QComboBox QAbstractItemView::item { padding: 6px 10px; min-height: 20px; border-radius: $r_sm; }
QComboBox QAbstractItemView::item:hover, QComboBox QAbstractItemView::item:selected { background: $hover; color: $text; }
/* dropdown list scrollbar: always drawn with a visible track so users can see there is more to scroll */
QComboBox QAbstractItemView QScrollBar:vertical { background: $field; width: 12px; margin: 0; border-left: 1px solid $border; }
QComboBox QAbstractItemView QScrollBar::handle:vertical { background: $strong; min-height: 28px; margin: 2px; }
QComboBox QAbstractItemView QScrollBar::handle:vertical:hover { background: $text; }
QPushButton {
    background: $secondary; color: #ffffff; border: none; border-radius: $r_sm; padding: 9px 18px; min-height: 15px;
    text-align: center; font-weight: 500;
}
QPushButton:hover { background: $secondary_hover; }
QPushButton:focus { border: 2px solid $focus; padding: 7px 16px; }
QPushButton:disabled { background: $layer2; color: $placeholder; }
QPushButton#Primary { background: $button; color: #ffffff; font-weight: 600; }
QPushButton#Primary:hover { background: $button_hover; }
QPushButton#Primary:disabled { background: $layer2; color: $placeholder; }
/* a QPushButton that owns a drop-down menu (e.g. Repeater's "Copy as") gets a clean chevron on the right,
   matching the combo-box arrow, instead of the platform's default triangle */
QPushButton::menu-indicator { image: url("$chevron"); subcontrol-origin: padding; subcontrol-position: right center;
    width: 11px; height: 11px; left: -8px; }
#FindBar { background: $layer; border: 1px solid $border; border-radius: $r_md; }
#FindBar QLineEdit { background: transparent; color: $text; }
#FindBar QToolButton { background: transparent; border: none; border-radius: $r_sm; color: $text; min-width: 24px; min-height: 24px; }
#FindBar QToolButton:hover { background: $hover; }
QPushButton#Danger { background: #da1e28; color: #ffffff; font-weight: 600; }
QPushButton#Danger:hover { background: #b81922; }
QPushButton#Danger:disabled { background: $layer2; color: $placeholder; }
QCheckBox { spacing: 8px; }
QCheckBox::indicator { width: 16px; height: 16px; border: 1.5px solid $strong; border-radius: $r_xs; background: transparent; }
QCheckBox::indicator:checked { background: $interactive; border-color: $interactive; image: url("$check"); }
QCheckBox::indicator:focus { border: 2px solid $focus; }

/* ---------- data tables / lists (soft rounded surfaces) ---------- */
QTreeWidget, QTableView, QListWidget {
    background: $layer; alternate-background-color: $zebra; border: 1px solid $border; border-radius: $r_md;
    selection-background-color: $selected; selection-color: $text; outline: none; padding: 4px;
}
QTreeWidget::item, QListWidget::item { padding: 5px 6px; border-radius: $r_sm; }
QTableView::item { padding: 5px 6px; }
QTreeWidget::item:hover, QListWidget::item:hover, QTableView::item:hover { background: $hover; }
QTreeWidget::item:selected, QListWidget::item:selected, QTableView::item:selected { background: $selected; color: $text; }
QHeaderView { background: transparent; }
QHeaderView::section { background: transparent; color: $muted; border: none; padding: 8px; font-weight: 600; font-size: 12px; }

/* ---------- misc ---------- */
QLabel#LinkBubble { background: $layer; color: $text; border: 1px solid $border; border-radius: $r_sm; padding: 5px 10px; font-size: 12px; }
QLabel#Muted { color: $muted; font-size: 12px; }
QLabel#PaneLabel { color: $muted; font-size: 11px; font-weight: 600; }
/* Segment: small inline action/toggle chips. Given readable text + a defined border + a blue hover so they
   clearly read as clickable (they used to be muted/borderless and looked disabled). Checked stays solid blue
   so toggle groups still show which one is active. */
QPushButton#Segment { background: $field; color: $text; border: 1px solid $strong; border-radius: $r_sm;
    padding: 3px 10px; font-size: 12px; font-weight: 500; }
QPushButton#Segment:hover { background: $hover; color: $text; border-color: $interactive; }
QPushButton#Segment:checked { background: $interactive; color: #ffffff; border-color: $interactive; }
QPushButton#Segment:disabled { background: $layer2; color: $placeholder; border-color: $border; }
/* SegmentDanger: a Segment chip for a destructive action (e.g. Intruder 'Clear §'). Red text + red border so
   it reads as "remove / clear", filling solid red on hover to confirm the destructive intent. */
QPushButton#SegmentDanger { background: $field; color: #da1e28; border: 1px solid #da1e28; border-radius: $r_sm;
    padding: 3px 10px; font-size: 12px; font-weight: 500; }
QPushButton#SegmentDanger:hover { background: #da1e28; color: #ffffff; border-color: #da1e28; }
QPushButton#SegmentDanger:disabled { background: $layer2; color: $placeholder; border-color: $border; }
/* Intruder inline result viewer: two editors fused into one rounded panel — left editor rounds only its left
   corners, right editor only its right, and the 1px splitter handle is the single divider line between them. */
QPlainTextEdit#ResultPaneL { border-top-right-radius: 0; border-bottom-right-radius: 0; border-right: 0; }
QPlainTextEdit#ResultPaneR { border-top-left-radius: 0; border-bottom-left-radius: 0; border-left: 0; }
QSplitter#ResultSplit::handle:horizontal { background: $border; }
QMenu { background: $layer; border: 1px solid $border; border-radius: $r_pop; padding: 6px; }
QMenu::item { padding: 8px 18px; border-radius: $r_sm; }
QMenu::item:selected { background: $hover; }
QMenu::separator { height: 1px; background: $border; margin: 6px 8px; }
QToolTip { background: $text; color: $bg; border: none; padding: 5px 9px; border-radius: $r_tip; }
QScrollBar:vertical { background: transparent; width: 10px; margin: 2px; }
QScrollBar::handle:vertical { background: $strong; min-height: 32px; border-radius: 3px; }
QScrollBar:horizontal { background: transparent; height: 10px; margin: 2px; }
QScrollBar::handle:horizontal { background: $strong; min-width: 32px; border-radius: 3px; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: none; }
QSplitter::handle { background: $border; height: 1px; }
QStatusBar { background: $layer; color: $text; border-top: 1px solid $border; }
""")


def load_fonts() -> bool:
    ok = True
    for f in FONT_DIR.glob("*.ttf"):
        ok &= QFontDatabase.addApplicationFont(str(f)) >= 0
    return ok


def app_font() -> QFont:
    f = QFont(SANS)
    f.setPixelSize(13)
    f.setHintingPreference(QFont.HintingPreference.PreferNoHinting)
    return f


def _write_svg(cache_dir: Path, name: str, body: str) -> str:
    cache_dir.mkdir(parents=True, exist_ok=True)
    p = cache_dir / name
    svg = f"<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'>{body}</svg>"
    try:   # skip the write when unchanged (a red↔blue switch keeps the same theme SVGs) — avoids needless disk I/O
        if p.read_text(encoding="utf-8") == svg:
            return p.as_posix()
    except OSError:
        pass
    p.write_text(svg, encoding="utf-8")
    return p.as_posix()


def stylesheet(theme: str, cache_dir: Path, mode: str = "blue") -> str:
    p = resolve_palette(theme, mode)
    check = _write_svg(cache_dir, f"check-{theme}.svg",
                       f"<path d='M3.5 8.2l3 3 6-6.4' fill='none' stroke='{p['bg']}' stroke-width='1.6'/>")
    chevron = _write_svg(cache_dir, f"chevron-{theme}.svg",
                         f"<path d='M3 6l5 5 5-5' fill='none' stroke='{p['text']}' stroke-width='1.4'/>")
    close = _write_svg(cache_dir, "close.svg",
                       "<path d='M4.5 4.5l7 7M11.5 4.5l-7 7' fill='none' stroke='#c6c6c6' stroke-width='1.3'/>")
    dclose = _write_svg(cache_dir, f"dclose-{theme}.svg",
                        f"<path d='M4 4l8 8M12 4l-8 8' fill='none' stroke='{p['text']}' stroke-width='1.5'/>")
    dfloat = _write_svg(cache_dir, f"dfloat-{theme}.svg",
                        f"<rect x='4' y='5' width='8' height='7' fill='none' stroke='{p['text']}' stroke-width='1.3'/>"
                        f"<path d='M6 5V3h7v7h-2' fill='none' stroke='{p['text']}' stroke-width='1.3'/>")
    qss = QSS.substitute(p, sans=SANS, check=check, chevron=chevron, close=close, dclose=dclose, dfloat=dfloat,
                         **RADII)
    if theme in ("hacker", "venom"):
        qss += HACKER_QSS.substitute(p, mono=MONO)   # mono data views + accent edges, shared pro-tool base
    if theme == "venom":
        qss += VENOM_QSS.substitute(p)               # emerald signature: glow on actions, scale-chevron headers
    return qss


# Extra rules for the Hacker theme: mono type where you read data, accent edges, flatter controls.
HACKER_QSS = Template("""
QLineEdit#UrlBar { font-family: "$mono"; letter-spacing: 0.2px; border: 1px solid $border; }
QLineEdit#UrlBar:focus { border: 1px solid $interactive; }
QPlainTextEdit, QTextBrowser, QTextEdit, QTreeView, QTreeWidget, QTableView, QListWidget { font-family: "$mono"; }
QTreeView::item:selected, QTableView::item:selected, QListWidget::item:selected {
    background: $selected; color: $interactive; }
QHeaderView::section { font-family: "$mono"; text-transform: uppercase; color: $muted; }
QPushButton#Primary { border: 1px solid $interactive; }
QPushButton:hover { border-color: $interactive; }
QToolTip { background: $layer; color: $text; border: 1px solid $interactive; font-family: "$mono"; }
QTabBar::tab:selected { border-top: 2px solid $interactive; }
QDockWidget::title { font-family: "$mono"; color: $interactive; }
""")


# Venom signature layer (on top of HACKER_QSS). Qt QSS has no box-shadow, so the "glow" is an emerald edge:
# a gradient-filled primary button with an emerald border, emerald selection, and an emerald leading-column
# accent. Pure cosmetics — colours only, no layout changes.
VENOM_QSS = Template("""
QLineEdit#UrlBar { selection-background-color: $interactive; selection-color: $bg; }
QLineEdit#UrlBar:focus { border: 1px solid $interactive; }
QPushButton#Primary {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 $button_hover, stop:1 $button);
    border: 1px solid $interactive;
}
QPushButton#Primary:hover { border-color: $focus; }
QProgressBar::chunk { background: $interactive; }
QTabBar::tab:selected { border-top: 2px solid $interactive; color: $interactive; }
QHeaderView::section:first { border-left: 2px solid $interactive; }
QScrollBar::handle:vertical:hover, QScrollBar::handle:horizontal:hover { background: $interactive; }
""")


def palette(theme: str, mode: str = "blue") -> QPalette:
    p = resolve_palette(theme, mode)
    pal = QPalette()
    R = QPalette.ColorRole
    for role, key in ((R.Window, "bg"), (R.Base, "field"), (R.AlternateBase, "layer"), (R.Button, "layer"),
                      (R.WindowText, "text"), (R.Text, "text"), (R.ButtonText, "text"), (R.ToolTipBase, "text"),
                      (R.ToolTipText, "bg"), (R.Highlight, "interactive"), (R.PlaceholderText, "placeholder"),
                      (R.Link, "link")):
        pal.setColor(role, QColor(p[key]))
    pal.setColor(R.HighlightedText, QColor("#ffffff"))
    pal.setColor(QPalette.ColorGroup.Disabled, R.Text, QColor(p["placeholder"]))
    pal.setColor(QPalette.ColorGroup.Disabled, R.ButtonText, QColor(p["placeholder"]))
    return pal


class _MenuInWindow(QObject):
    """Installed on each QMenu only (not app-wide): when a menu or submenu opens, keep it inside the browser
    window instead of letting it spill over the desktop. Submenus flip to the left when there's no room."""

    def eventFilter(self, menu, ev):
        try:
            if ev.type() == QEvent.Type.Show and isinstance(menu, QMenu):
                self._clamp(menu)
        except Exception:  # noqa: BLE001 - never let an error escape into Qt
            pass
        return False

    @staticmethod
    def _clamp(menu):
        host = menu.parentWidget()
        while host is not None and host.windowType() == Qt.WindowType.Popup:
            host = host.parentWidget()
        if host is None:
            return
        win = host.window().frameGeometry()
        g = menu.geometry()
        x, y = g.x(), g.y()
        parent_menu = menu.parentWidget() if isinstance(menu.parentWidget(), QMenu) else None
        if g.right() > win.right():
            x = (parent_menu.geometry().left() - g.width() + 2) if parent_menu else win.right() - g.width()
        x = max(win.left(), min(x, win.right() - g.width()))
        if g.bottom() > win.bottom():
            y = win.bottom() - g.height()
        y = max(win.top(), y)
        if (x, y) != (g.x(), g.y()):
            menu.move(x, y)


class _RoundedWindow(QObject):
    """Paints the rounded background and 1px edge of a see-through pop-up window (dialogs, message boxes, the
    command palette...) before its children draw; the corners outside the radius stay transparent. A rounded
    mask is kept in step with the window size so a child widget's square corner (or the stylesheet's own 1px
    border) can't poke out past the rounded edge — the stray square corners users were seeing."""

    @staticmethod
    def _radius(w):
        return 8 if w.objectName() in ("CmdPalette", "TabSearchPopup") else 6

    def _apply_mask(self, w):
        from PySide6.QtCore import QRectF
        from PySide6.QtGui import QPainterPath, QRegion
        if w.width() <= 0 or w.height() <= 0:
            return
        r = self._radius(w)
        path = QPainterPath()
        path.addRoundedRect(QRectF(0, 0, w.width(), w.height()), r, r)
        w.setMask(QRegion(path.toFillPolygon().toPolygon()))

    def eventFilter(self, w, ev):
        try:
            t = ev.type()
            if t in (QEvent.Type.Resize, QEvent.Type.Show):
                self._apply_mask(w)
            elif t == QEvent.Type.Paint:
                from PySide6.QtGui import QPainter, QPen
                pal = w.palette()
                bg, fg = pal.color(QPalette.ColorRole.Window), pal.color(QPalette.ColorRole.WindowText)
                edge = QColor(fg)
                edge.setAlpha(60)
                r = float(self._radius(w))
                with QPainter(w) as qp:
                    qp.setRenderHint(QPainter.RenderHint.Antialiasing)
                    qp.setPen(QPen(edge, 1))
                    qp.setBrush(bg)
                    qp.drawRoundedRect(w.rect().adjusted(0, 0, -1, -1).toRectF().adjusted(0.5, 0.5, 0.5, 0.5), r, r)
        except Exception:  # noqa: BLE001 - never let an error escape into Qt
            pass
        return False


class _RoundMask(QObject):
    """Clips a translucent pop-up (a QMenu, whose stylesheet rounds it with border-radius: $r_pop) to that same
    rounded rectangle, so the square top-level window behind it can't show at the corners — the dark square behind
    the rounded menu users were still seeing. Mask only: it never paints over the menu's own stylesheet background
    or items, and is kept in step with the menu's size on Show/Resize."""

    _R = 6   # default matches QMenu's border-radius ($r_pop on rounded-popup platforms)

    def __init__(self, r: int = 6):
        super().__init__()
        self._R = r   # per-instance radius so tooltips (8px) and menus (6px) can each match their own fill

    def eventFilter(self, w, ev):
        try:
            if ev.type() in (QEvent.Type.Resize, QEvent.Type.Show) and w.width() > 0 and w.height() > 0:
                from PySide6.QtCore import QRectF
                from PySide6.QtGui import QPainterPath, QRegion
                path = QPainterPath()
                path.addRoundedRect(QRectF(0, 0, w.width(), w.height()), self._R, self._R)
                w.setMask(QRegion(path.toFillPolygon().toPolygon()))
        except Exception:  # noqa: BLE001 - never let an error escape into Qt
            pass
        return False


class AppStyle(QProxyStyle):
    """Fusion everywhere (same look on every OS); every clickable control (buttons, checkboxes, tabs, dropdowns)
    gets the pointing-hand cursor, and dropdown lists a visible scrollbar. Done in polish(), which Qt calls once per widget; an app-wide event filter is NOT safe here
    (it runs for every QObject event, including QtQuick internals, and recursed until the app crashed)."""

    def __init__(self):
        super().__init__("Fusion")

    _menu_filter = None
    _menu_mask = None
    _tip_mask = None
    _round_filter = None

    def polish(self, *args):
        res = super().polish(*args)
        w = args[0] if args else None
        if isinstance(w, (QAbstractButton, QTabBar)):  # buttons, tool buttons, checkboxes, radios, tabs
            w.setCursor(Qt.CursorShape.PointingHandCursor)
        if isinstance(w, (QTreeWidget, QTableView)):   # data tables get a quiet zebra stripe for row scanning
            w.setAlternatingRowColors(True)            # (nav/command lists are QListWidget — unaffected)
        if isinstance(w, QMessageBox) and not w.property("wyrm_frameless"):
            # message boxes have their own Cancel / Close buttons: no OS title bar with a second close button
            w.setProperty("wyrm_frameless", True)
            w.setWindowFlags(Qt.WindowType.Dialog | Qt.WindowType.FramelessWindowHint)
        # (polish is also called with a QPalette or the QApplication: only touch widgets)
        if ROUNDED_POPUPS and isinstance(w, QWidget) and (
                isinstance(w, (QMenu, QMessageBox)) or w.metaObject().className() == "QTipLabel"
                or (w.isWindow() and w.objectName() in ROUNDED_WINDOWS)):
            if not w.testAttribute(Qt.WidgetAttribute.WA_TranslucentBackground):
                w.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)   # see-through rounded corners
                if not isinstance(w, QMenu) and w.metaObject().className() != "QTipLabel":
                    # Qt skips stylesheet backgrounds on see-through windows: paint the rounded panel ourselves
                    import shiboken6
                    if AppStyle._round_filter is None or not shiboken6.isValid(AppStyle._round_filter):
                        AppStyle._round_filter = _RoundedWindow()
                    w.installEventFilter(AppStyle._round_filter)
        if ROUNDED_POPUPS and isinstance(w, QWidget) and w.metaObject().className() == "QTipLabel":
            # A tooltip is a separate top-level window: the QToolTip border-radius only rounds the painted fill, so
            # the square window corners still showed behind it. Clip it to the same rounded shape menus use.
            import shiboken6
            if AppStyle._tip_mask is None or not shiboken6.isValid(AppStyle._tip_mask):
                AppStyle._tip_mask = _RoundMask(8)   # matches QToolTip's border-radius ($r_tip = 8px)
            try:
                w.removeEventFilter(AppStyle._tip_mask)
                w.installEventFilter(AppStyle._tip_mask)
            except RuntimeError:  # the tooltip is being destroyed
                pass
        if isinstance(w, QMenu):
            import shiboken6
            # one shared instance, kept alive on the class; recreated if Qt already destroyed it (app shutdown)
            if AppStyle._menu_filter is None or not shiboken6.isValid(AppStyle._menu_filter):
                AppStyle._menu_filter = _MenuInWindow()
            try:
                w.removeEventFilter(AppStyle._menu_filter)
                w.installEventFilter(AppStyle._menu_filter)
                if ROUNDED_POPUPS:   # clip the (translucent) menu to its rounded shape so no square shows behind it
                    if AppStyle._menu_mask is None or not shiboken6.isValid(AppStyle._menu_mask):
                        AppStyle._menu_mask = _RoundMask()
                    w.removeEventFilter(AppStyle._menu_mask)
                    w.installEventFilter(AppStyle._menu_mask)
            except RuntimeError:  # the menu itself is being destroyed
                pass
        if isinstance(w, QComboBox):
            hand = Qt.CursorShape.PointingHandCursor
            w.setCursor(hand)
            w.view().viewport().setCursor(hand)
            w.view().verticalScrollBar().setCursor(hand)
            w.view().setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        return res

