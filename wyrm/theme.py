#------------------------------------------------------------------------------
# Wyrm — wyrm/theme.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Carbon-style themes (IBM Carbon Design System tokens): Gray 100 (dark) and White (light).

Carbon traits applied here: IBM Plex type, square corners, flat layers instead of borders/shadows,
bottom-border fields, 2px focus outlines, line tabs, and a dark UI-shell header in both themes.
"""
from __future__ import annotations

from pathlib import Path
from string import Template

from PySide6.QtCore import QEvent, QObject, Qt
from PySide6.QtGui import QColor, QFont, QFontDatabase, QPalette
from PySide6.QtWidgets import QAbstractButton, QComboBox, QMenu, QMessageBox, QProxyStyle, QTabBar

FONT_DIR = Path(__file__).parent / "assets" / "fonts"
SANS = "IBM Plex Sans"
MONO = "IBM Plex Mono"

SHELL = dict(shell="#161616", shell_text="#f4f4f4", shell_muted="#c6c6c6", shell_hover="#2c2c2c",
             shell_active="#393939", shell_border="#393939")

PALETTES = {
    "dark": dict(SHELL, bg="#161616", layer="#262626", layer2="#393939", hover="#333333", selected="#393939",
                 field="#262626", text="#f4f4f4", muted="#c6c6c6", placeholder="#6f6f6f", border="#393939",
                 strong="#6f6f6f", interactive="#4589ff", button="#0f62fe", button_hover="#0353e9",
                 secondary="#6f6f6f", secondary_hover="#606060", link="#78a9ff", focus="#ffffff", icon="#f4f4f4",
                 error="#fa4d56", success="#42be65", warning="#f1c21b",
                 tag_ok_bg="#044317", tag_ok_fg="#6fdc8c", tag_bad_bg="#750e13", tag_bad_fg="#ffb3b8",
                 banner="#3d3100", banner_text="#f1c21b", banner_border="#8e6a00"),
    "light": dict(SHELL, bg="#ffffff", layer="#f4f4f4", layer2="#e0e0e0", hover="#e8e8e8", selected="#e0e0e0",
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
                   bg="#111418", layer="#181c21", layer2="#21262c", hover="#1f242a", selected="#2a2f36",
                   field="#14181c", text="#e6e8eb", muted="#9aa3ad", placeholder="#5f6873", border="#2a3037",
                   strong="#4b545e", interactive="#ff7a1a", button="#e8620c", button_hover="#ff7a1a",
                   secondary="#2f353c", secondary_hover="#3a4149", link="#ffa45c", focus="#ff7a1a", icon="#d5d9de",
                   error="#ff5c5c", success="#3fb950", warning="#f0b429",
                   tag_ok_bg="#0f2e1a", tag_ok_fg="#7ee2a0", tag_bad_bg="#4a1414", tag_bad_fg="#ffb0b0",
                   banner="#2b1d0e", banner_text="#ffc078", banner_border="#e8620c"),
    # Dragonglass: Wyrm's own glass look — smoked obsidian layers with soft highlights, rounded floating
    # surfaces, a faint dragon-scale texture and an accent glow that follows the team mode (frost-cyan for Blue,
    # ember-orange for Red; see MODE_ACCENT and GLASS_QSS). Palette values stay solid hex (QColor/HTML use them);
    # the translucency lives in GLASS_QSS.
    "dragonglass": dict(shell="#090c13", shell_text="#e8f1ff", shell_muted="#93a4bd", shell_hover="#151c29",
                        shell_active="#1c2535", shell_border="#1d2738",
                        bg="#0b0f17", layer="#121925", layer2="#1a2332", hover="#192232", selected="#1f2d45",
                        field="#0e131d", text="#e8f1ff", muted="#9fb0c8", placeholder="#5b6a80", border="#212e44",
                        strong="#3b4c66", interactive="#4cc9f0", button="#1b7fd4", button_hover="#2a93ec",
                        secondary="#233049", secondary_hover="#2d3c59", link="#7fd8ff", focus="#4cc9f0",
                        icon="#dbe7f7", error="#ff5f6d", success="#3ddc97", warning="#ffc65c",
                        tag_ok_bg="#0d3326", tag_ok_fg="#7cf0bd", tag_bad_bg="#45131c", tag_bad_fg="#ffb3bd",
                        banner="#152238", banner_text="#9fdcff", banner_border="#4cc9f0"),
    # Dragonglass Light: the same glass look in frosted white — bright translucent layers, a cool blue accent
    # glow and the dragon-scale texture, but dark text on light frosted panes. The glass highlights/edges adapt
    # for a light surface (see _glass_qss light branch). A dark UI-shell header is kept, like Carbon's.
    "dragonglass-light": dict(shell="#0b1020", shell_text="#eaf2ff", shell_muted="#9fb0c8", shell_hover="#19223a",
                              shell_active="#222d49", shell_border="#243049",
                              bg="#eef3fb", layer="#f7faff", layer2="#ffffff", hover="#e4edf9", selected="#d8e7fb",
                              field="#ffffff", text="#0b1320", muted="#425269", placeholder="#8a9bb3",
                              border="#cfdcee", strong="#9cb0cc", interactive="#1b7fd4", button="#1b7fd4",
                              button_hover="#0f6ec0", secondary="#e2ebf7", secondary_hover="#d4e2f4",
                              link="#0b6fc0", focus="#1b7fd4", icon="#17263a",
                              error="#da1e28", success="#24a148", warning="#b28600",
                              tag_ok_bg="#a7f0ba", tag_ok_fg="#0e6027", tag_bad_bg="#ffd7d9", tag_bad_fg="#a2191f",
                              banner="#dbe9fc", banner_text="#0b1320", banner_border="#1b7fd4"),
}

# Red/Blue team modes: Blue (default, defensive) keeps the blue accent; Red (offensive) swaps it to red.
MODE_ACCENT = {
    "blue": {"dark": {}, "light": {}},
    "red": {
        "dark": dict(interactive="#fa4d56", button="#da1e28", button_hover="#ba1b23", link="#ff8389", select="#da1e28"),
        "light": dict(interactive="#da1e28", button="#da1e28", button_hover="#ba1b23", link="#da1e28",
                      select="#da1e28", focus="#da1e28"),
        "hacker": dict(interactive="#ff4d4f", button="#d9363e", button_hover="#ff4d4f", link="#ff8a8c",
                       select="#ff4d4f", focus="#ff4d4f"),
        # Red Dragonglass: the whole glass warms to ember, not just the accent
        "dragonglass": dict(shell="#0f0909", shell_hover="#221414", shell_active="#2c1a18", shell_border="#2e1d1b",
                            shell_muted="#bda39c", bg="#110b0b", layer="#1a1212", layer2="#251a19", hover="#241817",
                            selected="#3a221d", field="#140e0e", muted="#c8aaa2", border="#3a2522", strong="#674640",
                            interactive="#ff7a45", button="#e0482a", button_hover="#ff6b3d", secondary="#3a2420",
                            secondary_hover="#4a2e29", link="#ffab85", focus="#ff7a45", icon="#f7e4de",
                            banner="#2e1a14", banner_text="#ffc2a3", banner_border="#ff7a45", select="#ff7a45"),
        # Red Dragonglass Light: warm the accent to ember on the frosted-white glass
        "dragonglass-light": dict(interactive="#d9363e", button="#e0482a", button_hover="#c43d22",
                                  link="#bb1720", focus="#d9363e", select="#d9363e"),
    },
}

# Square-cornered glass variants reuse the rounded glass palettes — only the corner radii differ (see _glass_qss).
for _sq, _base in (("dragonglass-square", "dragonglass"), ("dragonglass-square-light", "dragonglass-light")):
    PALETTES[_sq] = PALETTES[_base]
    MODE_ACCENT["red"][_sq] = MODE_ACCENT["red"][_base]


def resolve_palette(theme: str, mode: str = "blue") -> dict:
    p = dict(PALETTES[theme])
    p.update(MODE_ACCENT.get(mode, MODE_ACCENT["blue"]).get(theme, {}))
    return p


# Carbon status scale for findings / grades
SEVERITY = {"critical": "#da1e28", "high": "#ff832b", "medium": "#b28600", "low": "#4589ff", "info": "#8d8d8d"}
GRADE = {"A": "#24a148", "B": "#42be65", "C": "#f1c21b", "D": "#ff832b", "E": "#fa4d56", "F": "#da1e28"}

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
#TorTag { background: #8a3ffc; color: #ffffff; font-size: 12px; padding: 1px 8px; }
#PrivateTag { background: #525252; color: #ffffff; font-size: 12px; font-weight: 600; padding: 1px 8px; }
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
    border: none; border-radius: 0;
    min-width: 72px; max-width: 220px; font-size: 13px;   /* QA-U2: shrink (and elide) before scrolling */
}
QTabBar#MainTabs::tab:hover:!selected { background: $shell_hover; color: $shell_text; }
QTabBar#MainTabs::tab:selected { background: $layer; color: $text; border-top: 3px solid $interactive; }
/* QA-U2: the tab bar's own scroll arrows — give them a visible style (the generic #TabStrip rule made them
   blend into the dark strip) so hidden tabs can be reached with the mouse. More specific -> wins. */
QTabBar#MainTabs QToolButton { background: $shell_active; min-width: 22px; min-height: 36px; margin: 3px 0 0 0; }
QTabBar#MainTabs QToolButton:hover { background: $shell_hover; }
/* vertical tabs (left panel, Edge/Arc-style) */
#VTabs { background: $shell; border-right: 1px solid $shell_border; }
#VTabList { background: transparent; border: none; outline: none; }
#VTabList::item { color: $shell_muted; padding: 7px 8px; border-radius: 6px; margin: 1px 0; }
#VTabList::item:hover { color: $shell_text; background: $shell_hover; }
#VTabList::item:selected { color: $text; background: $layer; }
#VTabNew { background: transparent; color: $shell_muted; border: none; text-align: left; padding: 8px; border-radius: 6px; font-size: 13px; }
#VTabNew:hover { background: $shell_hover; color: $shell_text; }

/* ---------- navigation bar (soft, rounded, pill address bar) ---------- */
#NavBar { background: $layer; border-bottom: 1px solid $border; }
/* fixed 40x40 squares, no margin: the hover/checked background is always a square with the icon dead-centre */
#NavBar QToolButton { border: none; border-radius: 0; padding: 0; background: transparent; min-width: 40px; min-height: 40px; max-width: 40px; max-height: 40px; margin: 0; }
#NavBar QToolButton:hover { background: $hover; }
/* "Update" pill, shown only when a newer release exists (like Brave's) */
#NavBar QPushButton#UpdateButton { background: $button; color: #ffffff; font-weight: 600; font-size: 13px;
    border: none; border-radius: 15px; padding: 0 14px 0 10px; min-height: 30px; max-height: 30px; margin: 0 6px; }
#NavBar QPushButton#UpdateButton:hover { background: $button_hover; }
#NavBar QLabel#Badge { background: $interactive; color: #ffffff; font-size: 10px; font-weight: 600;
    border-radius: 8px; padding: 0 4px; min-width: 8px; }
#NavBar QToolButton:checked { background: $selected; }
#NavBar QToolButton:focus { border: 2px solid $focus; }
QLineEdit#UrlBar {
    background: $field; border: 1px solid transparent; border-radius: 0; padding: 0 18px;
    min-height: 38px; font-size: 14px; color: $text; selection-background-color: $interactive;
}
QLineEdit#UrlBar:hover { background: $hover; }
QLineEdit#UrlBar:focus { background: $bg; border: 2px solid $interactive; padding: 0 17px; }
QComboBox#Engine, QComboBox#Engagement {
    background: $field; border: 1px solid transparent; border-radius: 0; padding: 0 14px;
    min-height: 36px; color: $text; font-size: 13px;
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
#CmdPalette { background: $bg; border: 1px solid $border; border-radius: 10px; }
#CmdPalette QLineEdit#CmdInput { padding: 9px 11px; font-size: 15px; border: 1px solid $border;
    border-radius: 8px; background: $field; color: $text; }
#CmdPalette QListWidget#CmdList { background: transparent; border: none; outline: none; font-size: 13.5px; }
#CmdPalette QListWidget#CmdList::item { padding: 8px 10px; border-radius: 6px; color: $text; }
#CmdPalette QListWidget#CmdList::item:selected,
#CmdPalette QListWidget#CmdList::item:hover { background: $hover; color: $text; }
#TabSearchPopup { background: $bg; border: 1px solid $border; border-radius: 10px; }
#TabSearchPopup QLineEdit#TabSearchInput { padding: 8px 10px; font-size: 14px; border: 1px solid $border;
    border-radius: 8px; background: $field; color: $text; }
#TabSearchPopup QListWidget#TabSearchList { background: transparent; border: none; outline: none; font-size: 13.5px; }
#TabSearchPopup QListWidget#TabSearchList::item { padding: 8px 10px; border-radius: 6px; color: $text; }
#TabSearchPopup QListWidget#TabSearchList::item:selected,
#TabSearchPopup QListWidget#TabSearchList::item:hover { background: $hover; color: $text; }
#DownloadsPopup { background: $bg; border: 1px solid $border; }
#DownloadsPopup QFrame#DlRow { background: $layer; border: 1px solid $border; }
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
QPushButton#ToolChip { background: transparent; color: $muted; border: 1px solid $border; border-radius: 13px;
    padding: 4px 12px; min-height: 18px; font-size: 13px; }
QPushButton#ToolChip:hover { color: $text; background: $hover; }
QPushButton#ToolChip:checked { background: $button; color: #ffffff; border-color: $button; font-weight: 600; }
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
    background: $field; border: 1px solid $border; border-radius: 0; padding: 7px 12px;
    color: $text; selection-background-color: $interactive; selection-color: #ffffff;
}
QLineEdit:focus, QPlainTextEdit:focus, QSpinBox:focus, QComboBox:focus { border: 1px solid $focus; }
/* Spin boxes use PlusMinus button symbols (set in code) for clear, usable +/- steppers. The subcontrols are
   left to the native style on purpose — styling ::up-button here blanked the arrows (QA-U6 regression). */
/* combobox-popup: 0 = plain drop-down list BELOW the box on every OS (macOS otherwise pops the list over
   the box, centred on the current item, covering the input) */
QComboBox { combobox-popup: 0; }
QMessageBox, QDialog#ClearDataDialog, QDialog#ConfirmDialog { border: 1px solid $border; }  /* frameless message boxes keep a visible edge */
QLabel#DialogTitle { font-size: 18px; font-weight: 600; color: $text; }
QLabel#DialogBody { font-size: 14px; color: $text; }
#WnHead { background: $layer; border-bottom: 1px solid $border; }
#InsecureBanner { background: #b3261e; }
#InsecureBanner QLabel { color: #ffffff; }
QComboBox::drop-down { border: none; width: 24px; }
QComboBox::down-arrow { image: url("$chevron"); width: 12px; height: 12px; }
QComboBox QAbstractItemView { background: $layer; border: 1px solid $border; border-radius: 0;
    selection-background-color: $hover; selection-color: $text; outline: none; padding: 4px; }
QComboBox QAbstractItemView::item { padding: 6px 10px; min-height: 20px; }
QComboBox QAbstractItemView::item:hover, QComboBox QAbstractItemView::item:selected { background: $hover; color: $text; }
/* dropdown list scrollbar: always drawn with a visible track so users can see there is more to scroll */
QComboBox QAbstractItemView QScrollBar:vertical { background: $field; width: 12px; margin: 0; border-left: 1px solid $border; }
QComboBox QAbstractItemView QScrollBar::handle:vertical { background: $strong; min-height: 28px; margin: 2px; }
QComboBox QAbstractItemView QScrollBar::handle:vertical:hover { background: $text; }
QPushButton {
    background: $secondary; color: #ffffff; border: none; border-radius: 0; padding: 9px 18px; min-height: 15px;
    text-align: center; font-weight: 500;
}
QPushButton:hover { background: $secondary_hover; }
QPushButton:focus { border: 2px solid $focus; padding: 7px 16px; }
QPushButton:disabled { background: $layer2; color: $placeholder; }
QPushButton#Primary { background: $button; color: #ffffff; font-weight: 600; }
QPushButton#Primary:hover { background: $button_hover; }
QPushButton#Primary:disabled { background: $layer2; color: $placeholder; }
#FindBar { background: $layer; border: 1px solid $border; }
#FindBar QLineEdit { background: transparent; color: $text; }
#FindBar QToolButton { background: transparent; border: none; color: $text; min-width: 24px; min-height: 24px; }
#FindBar QToolButton:hover { background: $hover; }
QPushButton#Danger { background: #da1e28; color: #ffffff; font-weight: 600; }
QPushButton#Danger:hover { background: #b81922; }
QCheckBox { spacing: 8px; }
QCheckBox::indicator { width: 16px; height: 16px; border: 1.5px solid $strong; border-radius: 0; background: transparent; }
QCheckBox::indicator:checked { background: $interactive; border-color: $interactive; image: url("$check"); }
QCheckBox::indicator:focus { border: 2px solid $focus; }

/* ---------- data tables / lists (soft rounded surfaces) ---------- */
QTreeWidget, QTableView, QListWidget {
    background: $layer; alternate-background-color: $layer; border: 1px solid $border; border-radius: 0;
    selection-background-color: $selected; selection-color: $text; outline: none; padding: 4px;
}
QTreeWidget::item, QListWidget::item { padding: 6px 6px; border-radius: 0; }
QTableView::item { padding: 3px 4px; }
QTreeWidget::item:hover, QListWidget::item:hover, QTableView::item:hover { background: $hover; }
QTreeWidget::item:selected, QListWidget::item:selected, QTableView::item:selected { background: $selected; color: $text; }
QHeaderView { background: transparent; }
QHeaderView::section { background: transparent; color: $muted; border: none; padding: 8px; font-weight: 600; font-size: 12px; }

/* ---------- misc ---------- */
QLabel#LinkBubble { background: $layer; color: $text; border: 1px solid $border; border-radius: 0; padding: 5px 10px; font-size: 12px; }
QLabel#Muted { color: $muted; font-size: 12px; }
QLabel#PaneLabel { color: $muted; font-size: 11px; font-weight: 600; }
QPushButton#Segment { background: $layer2; color: $muted; border: none; border-radius: 0; padding: 3px 10px; font-size: 12px; }
QPushButton#Segment:hover { background: $hover; color: $text; }
QPushButton#Segment:checked { background: $interactive; color: #ffffff; }
QMenu { background: $layer; border: 1px solid $border; border-radius: 0; padding: 6px; }
QMenu::item { padding: 8px 18px; border-radius: 0; }
QMenu::item:selected { background: $hover; }
QMenu::separator { height: 1px; background: $border; margin: 6px 8px; }
QToolTip { background: $text; color: $bg; border: none; padding: 5px 9px; border-radius: 0; }
QScrollBar:vertical { background: transparent; width: 10px; margin: 2px; }
QScrollBar::handle:vertical { background: $strong; min-height: 32px; border-radius: 0; }
QScrollBar:horizontal { background: transparent; height: 10px; margin: 2px; }
QScrollBar::handle:horizontal { background: $strong; min-width: 32px; border-radius: 0; }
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
    qss = QSS.substitute(p, sans=SANS, check=check, chevron=chevron, close=close, dclose=dclose, dfloat=dfloat)
    if theme == "hacker":
        qss += HACKER_QSS.substitute(p, mono=MONO)
    elif theme.startswith("dragonglass"):
        qss += _glass_qss(p, cache_dir, light=theme.endswith("-light"), rounded="square" not in theme)
    return qss


def _rgba(hex_color: str, alpha: float) -> str:
    """'#rrggbb' + alpha (0..1) -> a QSS rgba() string."""
    h = hex_color.lstrip("#")
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    return f"rgba({r}, {g}, {b}, {int(round(alpha * 255))})"


def _blend(hex_a: str, hex_b: str, t: float) -> str:
    """Mix two '#rrggbb' colors (t=0 -> a, t=1 -> b) -> a solid '#rrggbb'. Used for the ambient glow tint:
    the page background softly washed with the mode accent at the top, like light through frosted glass."""
    a, b = hex_a.lstrip("#"), hex_b.lstrip("#")
    ch = []
    for i in (0, 2, 4):
        ca, cb = int(a[i:i + 2], 16), int(b[i:i + 2], 16)
        ch.append(int(round(ca + (cb - ca) * t)))
    return "#%02x%02x%02x" % tuple(ch)


def _scales_svg(cache_dir: Path, accent: str) -> str:
    """A faint dragon-scale (offset hexagon) tile for the glass chrome — Wyrm's signature texture. Barely visible:
    it reads as material, not pattern."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    name = f"scales-{accent.lstrip('#')}.svg"
    path = cache_dir / name
    hexa = "M14 1 L26 8 L26 22 L14 29 L2 22 L2 8 Z"
    svg = ("<svg xmlns='http://www.w3.org/2000/svg' width='28' height='48' viewBox='0 0 28 48'>"
           f"<g fill='none' stroke='{accent}' stroke-opacity='0.07' stroke-width='0.8'>"
           f"<path d='{hexa}'/><path d='{hexa}' transform='translate(-14 24)'/>"
           f"<path d='{hexa}' transform='translate(14 24)'/></g></svg>")
    try:
        if path.read_text(encoding="utf-8") == svg:
            return path.as_posix()
    except OSError:
        pass
    path.write_text(svg, encoding="utf-8")
    return path.as_posix()


def _glass_qss(p: dict, cache_dir: Path, light: bool = False, rounded: bool = False) -> str:
    a = p["interactive"]
    if light:
        # On frosted-white glass, white gloss highlights read as a bright sheen, and the pane edges/separators
        # must be a dark translucent line (a white edge would be invisible on a light surface).
        hi, hi2, sheen = "rgba(255, 255, 255, 230)", "rgba(255, 255, 255, 255)", "rgba(255, 255, 255, 150)"
        edge, edge_strong = "rgba(11, 19, 32, 26)", "rgba(11, 19, 32, 46)"
    else:
        hi, hi2, sheen = "rgba(255, 255, 255, 18)", "rgba(255, 255, 255, 28)", "rgba(255, 255, 255, 10)"
        edge, edge_strong = "rgba(255, 255, 255, 22)", "rgba(255, 255, 255, 38)"
    # Corner geometry: the Rounded variants use the reference's softly-rounded frosted cards; the Square (IBM
    # Carbon) variants keep every corner at 0 to match the Dark/Light themes. Same glass material either way.
    if rounded:
        r = dict(r_surf="14px", r_ctl="8px", r_item="6px", r_chip="8px", r_sm="4px", r_nav="8px", r_pill="18px")
    else:
        r = dict(r_surf="0", r_ctl="0", r_item="0", r_chip="0", r_sm="0", r_nav="0", r_pill="0")
    # Ambient glow: the page background washed with the mode accent at the top, like light through frosted glass.
    ambient = _blend(p["bg"], a, 0.14)
    ambient_edge = _blend(p["bg"], a, 0.05)
    return GLASS_QSS.substitute(
        p, mono=MONO, scales=_scales_svg(cache_dir, a),
        glow=_rgba(a, 0.45), glow_soft=_rgba(a, 0.16), glow_faint=_rgba(a, 0.08),
        hi=hi, hi2=hi2, sheen=sheen, edge=edge, edge_strong=edge_strong,
        ambient=ambient, ambient_edge=ambient_edge, **r)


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


# Dragonglass: glass layers drawn with gradients + translucent highlights (works on every OS, no compositor or
# native blur needed), rounded floating surfaces, a 1px light top edge on every pane (the "glass lip"), the
# dragon-scale texture in the chrome, and an accent glow that follows the Red/Blue mode.
#   Two geometries share this one material (see _glass_qss `rounded`): the ROUNDED variants (dragonglass /
#   dragonglass-light) use softly-rounded frosted cards like the reference design; the SQUARE variants
#   (dragonglass-square / -square-light, IBM Carbon) keep every corner at 0 to match the Dark/Light themes.
#   The glass is the same either way: an ambient accent glow washed across the page background, translucent
#   layer gradients, a bright 1px "glass lip" on the TOP and LEFT edge of every raised surface (the refraction
#   highlight that sells glass without blur), a soft sheen on fields, the dragon-scale texture in the chrome,
#   and the accent glow reserved for :focus / :checked / selected. Radii come in as $r_* tokens.
GLASS_QSS = Template("""
QMainWindow { background: $shell; }
#Root, #Content { background: qradialgradient(cx:0.5, cy:0.0, radius:1.15, fx:0.5, fy:0.0, stop:0 $ambient, stop:0.5 $ambient_edge, stop:1 $bg); }
QMainWindow::separator { background: $edge; }

/* chrome: tab strip with the scale texture and a hairline accent line */
#TabStrip { background-color: $shell; background-image: url("$scales"); border-bottom: 1px solid $glow_soft; }
QTabBar#MainTabs::tab { border-radius: $r_nav; margin: 4px 1px 0 1px; height: 34px; padding: 0 10px 0 14px; }
QTabBar#MainTabs::tab:hover:!selected { background: $hi2; color: $shell_text; }
QTabBar#MainTabs::tab:selected {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 $layer2, stop:1 $layer);
    color: $text; border: 1px solid $edge; border-top: 2px solid $interactive; }
QTabBar#MainTabs::close-button { border-radius: $r_sm; }
QTabBar#MainTabs QToolButton { border-radius: $r_sm; margin: 4px 0 0 0; }
#TabStrip QToolButton { border-radius: $r_sm; margin: 2px; }
#TabStrip QToolButton:hover { background: $hi2; }
#TabStrip QToolButton#CaptionButton, #TabStrip QToolButton#CloseButton { border-radius: 0; margin: 0; }
#VTabs { background-color: $shell; background-image: url("$scales"); border-right: 1px solid $glow_soft; }
#VTabList::item { border-radius: $r_item; }
#VTabList::item:selected { background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 $glow_soft, stop:1 $layer);
    color: $text; border-left: 2px solid $interactive; }

/* navigation bar: a frosted glass shelf with a lit top edge */
QToolBar#NavToolBar, QToolBar#BookmarksToolBar { background: $layer; }
#NavBar { background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 $layer2, stop:1 $layer);
    border-top: 1px solid $hi2; border-bottom: 1px solid $edge; }
#NavBar QToolButton { border-radius: $r_nav; min-width: 36px; min-height: 36px; max-width: 36px; max-height: 36px; margin: 2px 1px; }
#NavBar QToolButton:hover { background: $hi2; }
#NavBar QToolButton:checked { background: $glow_soft; }
#NavBar QToolButton:focus { border: 1px solid $glow; }
#NavBar QPushButton#UpdateButton {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 $button, stop:1 $interactive); border: 1px solid $glow; border-radius: $r_ctl; }
QLineEdit#UrlBar { background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 $hi, stop:0.5 $field, stop:1 $field);
    border: 1px solid $edge; border-top: 1px solid $hi2; border-radius: $r_ctl; min-height: 36px; padding: 0 16px; }
QLineEdit#UrlBar:hover { background: $hi; border: 1px solid $edge_strong; border-top: 1px solid $hi2; }
QLineEdit#UrlBar:focus { background: $glow_faint; border: 1px solid $glow; padding: 0 16px; }
QComboBox#Engine, QComboBox#Engagement { background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 $hi, stop:0.5 $field, stop:1 $field);
    border: 1px solid $edge; border-top: 1px solid $hi2; border-radius: $r_ctl; min-height: 34px; }
QComboBox#Engine:hover, QComboBox#Engagement:hover { background: $hi; }
QLabel#ZoomBadge { background: $field; border: 1px solid $edge; border-top: 1px solid $hi2; border-radius: $r_ctl; }
#BookmarksBar { background: $layer; border-bottom: 1px solid $edge; }
#BookmarksBar QToolButton#BmBtn { border-radius: $r_nav; }
#BookmarksBar QToolButton#BmBtn:hover { background: $hi2; }

/* floating surfaces: frosted glass cards lifted by a bright top+left lip and a soft rim */
#CmdPalette, #TabSearchPopup, #DownloadsPopup {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 $layer2, stop:1 $bg);
    border: 1px solid $glow_soft; border-top: 1px solid $hi2; border-left: 1px solid $hi; border-radius: $r_surf; }
#CmdPalette QLineEdit#CmdInput, #TabSearchPopup QLineEdit#TabSearchInput {
    background: $field; border: 1px solid $edge; border-top: 1px solid $hi2; border-radius: $r_ctl; }
#CmdPalette QListWidget#CmdList::item, #TabSearchPopup QListWidget#TabSearchList::item { border-radius: $r_item; }
#CmdPalette QListWidget#CmdList::item:selected, #CmdPalette QListWidget#CmdList::item:hover,
#TabSearchPopup QListWidget#TabSearchList::item:selected, #TabSearchPopup QListWidget#TabSearchList::item:hover {
    background: $glow_soft; }
#DownloadsPopup QFrame#DlRow { background: $field; border: 1px solid $edge; border-top: 1px solid $hi2; border-radius: $r_ctl; }
#DownloadsPopup QProgressBar { border: 1px solid $edge; border-radius: $r_ctl; background: $field; }
#DownloadsPopup QProgressBar::chunk { border-radius: $r_ctl;
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 $button, stop:1 $interactive); }
QListView#UrlPopup { background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 $layer2, stop:1 $layer);
    border: 1px solid $glow_soft; border-top: 1px solid $hi2; border-left: 1px solid $hi; border-radius: $r_surf; }
QListView#UrlPopup::item { border-radius: $r_item; }
QListView#UrlPopup::item:selected, QListView#UrlPopup::item:hover { background: $glow_soft; border-left: 2px solid $interactive; padding-left: 8px; }
QMenu { background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 $layer2, stop:1 $layer);
    border: 1px solid $edge_strong; border-top: 1px solid $hi2; border-left: 1px solid $hi; border-radius: $r_surf; padding: 6px; }
QMenu::item { border-radius: $r_item; padding: 7px 18px; }
QMenu::item:selected { background: $glow_soft; color: $text; }
QMenu::separator { background: $edge; }
QToolTip { background: $layer2; color: $text; border: 1px solid $glow; border-top: 1px solid $hi2; border-radius: $r_ctl; padding: 6px 10px; }
#InfoBanner, #OfflineBanner { border-radius: $r_ctl; }

/* panels */
QWidget#NavColumn, QScrollArea#PanelNav, QWidget#NavBody { background: $layer; }
QWidget#NavColumn { border-right: 1px solid $edge; }
QPushButton#NavItem { border-radius: $r_item; border-left: 2px solid transparent; margin: 1px 0; padding: 8px 12px; }
QPushButton#NavItem:hover { background: $hi; }
QPushButton#NavItem:checked { background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 $glow_soft, stop:1 $sheen);
    border-left: 2px solid $interactive; }
QPushButton#ToolChip { border: 1px solid $edge; border-top: 1px solid $hi2; background: $field; border-radius: $r_chip; }
QPushButton#ToolChip:hover { background: $hi2; }
QPushButton#ToolChip:checked { background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 $button, stop:1 $interactive);
    border: 1px solid $glow; }
#DockTitle { background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 $layer2, stop:1 $bg);
    border-bottom: 1px solid $edge; border-top: 1px solid $hi2; }
#DockTitle QToolButton { border-radius: $r_sm; }
QDockWidget[detached="true"] { border: 1px solid $glow; }
QTabWidget > QTabBar::tab { border-bottom: 2px solid transparent; border-radius: $r_nav; }
QTabWidget > QTabBar::tab:hover:!selected { background: $sheen; border-bottom: 2px solid $edge_strong; }
QTabWidget > QTabBar::tab:selected { background: $glow_faint; border-bottom: 2px solid $interactive; }

/* controls: frosted glass fields and buttons with a bright top lip */
QLineEdit, QPlainTextEdit, QTextBrowser, QSpinBox, QComboBox {
    background: $field; border: 1px solid $edge; border-top: 1px solid $hi2; border-radius: $r_ctl; }
QLineEdit:hover, QSpinBox:hover, QComboBox:hover { border: 1px solid $edge_strong; border-top: 1px solid $hi2; }
QLineEdit:focus, QPlainTextEdit:focus, QSpinBox:focus, QComboBox:focus { border: 1px solid $glow; }
QComboBox QAbstractItemView { background: $layer2; border: 1px solid $edge_strong; border-top: 1px solid $hi2; border-radius: $r_ctl; }
QComboBox QAbstractItemView::item { border-radius: $r_item; }
QComboBox QAbstractItemView::item:hover, QComboBox QAbstractItemView::item:selected { background: $glow_soft; }
QPushButton { background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 $secondary_hover, stop:1 $secondary);
    color: $text; border: 1px solid $edge; border-top: 1px solid $hi2; border-radius: $r_ctl; padding: 9px 18px; }
QPushButton:hover { background: $secondary_hover; border: 1px solid $edge_strong; border-top: 1px solid $hi2; }
QPushButton:focus { border: 1px solid $glow; padding: 9px 18px; }
QPushButton:disabled { background: $layer2; border: 1px solid $edge; }
QPushButton#Primary { background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 $interactive, stop:1 $button);
    color: #ffffff; border: 1px solid $glow; border-top: 1px solid $hi2; }
QPushButton#Primary:hover { background: $button_hover; }
QPushButton#Danger { border-radius: $r_ctl; border: 1px solid rgba(255, 120, 120, 90); }
QPushButton#Segment { border-radius: $r_ctl; }
QPushButton#Segment:checked { background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 $button, stop:1 $interactive); }
QCheckBox::indicator { border-radius: $r_sm; border: 1.5px solid $strong; }
QCheckBox::indicator:checked { background: $interactive; border-color: $interactive; }
#FindBar { border: 1px solid $glow_soft; border-top: 1px solid $hi2; border-radius: $r_ctl; }
#FindBar QToolButton { border-radius: $r_sm; }
QLabel#LinkBubble { background: $layer2; border: 1px solid $edge; border-top: 1px solid $hi2; border-radius: $r_ctl; }

/* data stays solid and high-contrast: glass is for the frame, not the evidence */
QTreeWidget, QTableView, QListWidget { background: $layer; border: 1px solid $edge; border-top: 1px solid $hi2; border-radius: $r_ctl; }
QListWidget::item { border-radius: $r_item; }
QTreeWidget::item, QTreeView::item, QTableView::item { border-radius: $r_item; }
QTreeWidget::item:hover, QListWidget::item:hover, QTableView::item:hover { background: $sheen; }
QTreeWidget::item:selected, QListWidget::item:selected, QTableView::item:selected { background: $glow_soft; color: $text; }
QHeaderView::section { color: $muted; letter-spacing: 0.3px; }
QScrollBar::handle:vertical, QScrollBar::handle:horizontal { background: $edge_strong; border-radius: $r_pill; }
QScrollBar::handle:vertical:hover, QScrollBar::handle:horizontal:hover { background: $glow; }
QStatusBar { background: $layer; border-top: 1px solid $edge; }

/* dialogs: frosted glass card lifted by a bright top+left lip; What's new header carries the scale texture */
QMessageBox, QDialog#ClearDataDialog, QDialog#ConfirmDialog { border: 1px solid $glow_soft; border-top: 1px solid $hi2; border-left: 1px solid $hi; }
#WnHead { background-color: $layer; background-image: url("$scales"); border-bottom: 1px solid $glow_soft; }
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


class AppStyle(QProxyStyle):
    """Fusion everywhere (same look on every OS); every clickable control (buttons, checkboxes, tabs, dropdowns)
    gets the pointing-hand cursor, and dropdown lists a visible scrollbar. Done in polish(), which Qt calls once per widget; an app-wide event filter is NOT safe here
    (it runs for every QObject event, including QtQuick internals, and recursed until the app crashed)."""

    def __init__(self):
        super().__init__("Fusion")

    _menu_filter = None

    def polish(self, *args):
        res = super().polish(*args)
        w = args[0] if args else None
        if isinstance(w, (QAbstractButton, QTabBar)):  # buttons, tool buttons, checkboxes, radios, tabs
            w.setCursor(Qt.CursorShape.PointingHandCursor)
        if isinstance(w, QMessageBox) and not w.property("wyrm_frameless"):
            # message boxes have their own Cancel / Close buttons: no OS title bar with a second close button
            w.setProperty("wyrm_frameless", True)
            w.setWindowFlags(Qt.WindowType.Dialog | Qt.WindowType.FramelessWindowHint)
        if isinstance(w, QMenu):
            import shiboken6
            # one shared instance, kept alive on the class; recreated if Qt already destroyed it (app shutdown)
            if AppStyle._menu_filter is None or not shiboken6.isValid(AppStyle._menu_filter):
                AppStyle._menu_filter = _MenuInWindow()
            try:
                w.removeEventFilter(AppStyle._menu_filter)
                w.installEventFilter(AppStyle._menu_filter)
            except RuntimeError:  # the menu itself is being destroyed
                pass
        if isinstance(w, QComboBox):
            hand = Qt.CursorShape.PointingHandCursor
            w.setCursor(hand)
            w.view().viewport().setCursor(hand)
            w.view().verticalScrollBar().setCursor(hand)
            w.view().setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        return res

