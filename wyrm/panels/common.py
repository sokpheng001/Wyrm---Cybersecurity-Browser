#------------------------------------------------------------------------------
# Wyrm — wyrm/panels/common.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""Shared helpers for the Security panel tabs (highlighting, badges, panes, sorting)."""
from __future__ import annotations

import functools
import re
from html import escape
from pathlib import Path

from PySide6.QtGui import QColor
from PySide6.QtWidgets import QHBoxLayout, QLabel, QTreeWidgetItem, QVBoxLayout, QWidget

from .. import theme
from ..security import severity as _severity


SEV_COLOR = theme.SEVERITY


def sev_title(s: str) -> str:
    """Display a severity in Title case ('medium' -> 'Medium') — one consistent form across panels (QA-M1)."""
    return _severity.title(s)


# pageinfo.js with the per-session hook token filled in (B2); empty if a build is missing the file
from ..browser.scripts import PAGEINFO_JS  # noqa: E402


def mono(widget):
    f = widget.font()
    f.setFamilies([theme.MONO, "Consolas", "monospace"])
    widget.setFont(f)
    return widget


class HeaderHighlighter:
    """Colors 'Header-Name:' vs value in an editable request-headers box (keeps it editable)."""

    def __new__(cls, editor):
        from PySide6.QtCore import QRegularExpression
        from PySide6.QtGui import QColor, QSyntaxHighlighter, QTextCharFormat

        class _HL(QSyntaxHighlighter):
            def __init__(self, doc):
                super().__init__(doc)
                self.name_fmt = QTextCharFormat()
                self.name_fmt.setForeground(QColor("#8d8d8d"))
                self.name_fmt.setFontWeight(600)
                self.re = QRegularExpression(r"^([A-Za-z0-9!#$%&'*+.^_`|~-]+)\s*:")

            def highlightBlock(self, text):
                m = self.re.match(text)
                if m.hasMatch():
                    self.setFormat(0, m.capturedEnd(1), self.name_fmt)
        return _HL(editor.document())


# syntax-highlight colors (readable on both light and dark response backgrounds)
_HL = {"key": "#0f62fe", "str": "#24a148", "num": "#ff832b", "kw": "#8a3ffc", "pun": "#8d8d8d",
       "tag": "#0f62fe", "com": "#8d8d8d", "hdr": "#8a3ffc"}
HDR_COLOR = _HL["hdr"]   # header-name tint, shared by every request/response view

# Per-method colours for the HTTP verb wherever a request is listed or shown — safe reads green, writes warmer,
# destructive red — so the method stands out at a glance and reads the same across every panel.
METHOD_COLOR = {
    "GET": "#24a148",       # green  — safe / read-only
    "POST": "#0f62fe",      # blue   — create / submit
    "PUT": "#ff832b",       # orange — replace
    "PATCH": "#8a3ffc",     # purple — modify
    "DELETE": "#da1e28",    # red    — destructive
    "HEAD": "#007d79",      # teal   — read, headers only
    "OPTIONS": "#6f6f6f",   # grey   — preflight / metadata
    "CONNECT": "#6f6f6f",
    "TRACE": "#6f6f6f",
}
_GREY = "#8d8d8d"


def method_color(method: str) -> str:
    """The colour for an HTTP method name (grey for anything unrecognised)."""
    return METHOD_COLOR.get((method or "").strip().upper(), _GREY)


def status_color(status) -> str:
    """The colour for an HTTP status code by its class (2xx green … 5xx red; grey for non-numeric/unknown)."""
    try:
        code = int(str(status).strip())
    except (TypeError, ValueError):
        return _GREY
    return STATUS_COLOR.get(code // 100, _GREY)


def color_item(item, col: int, hexcolor: str) -> None:
    """Tint one column of a QTreeWidgetItem (used to colour method/status cells in the traffic tables)."""
    from PySide6.QtGui import QBrush, QColor
    item.setForeground(col, QBrush(QColor(hexcolor)))


def keep_cell_colors(view) -> None:
    """Make a tree/table view keep each cell's own foreground colour even on the selected row. Qt paints a
    selected row's text in the palette's *HighlightedText* colour, so a per-item foreground (method / status /
    severity colour) is otherwise washed out to the selection colour the moment the row is selected."""
    from PySide6.QtCore import Qt as _Qt
    from PySide6.QtGui import QColor, QPalette
    from PySide6.QtWidgets import QStyledItemDelegate

    class _KeepColor(QStyledItemDelegate):
        def initStyleOption(self, option, index):
            super().initStyleOption(option, index)
            brush = index.data(_Qt.ItemDataRole.ForegroundRole)
            if brush is not None:
                col = brush.color() if hasattr(brush, "color") else QColor(brush)
                option.palette.setColor(QPalette.ColorRole.HighlightedText, col)

    view.setItemDelegate(_KeepColor(view))


from PySide6.QtCore import QPoint, QRect, QSize, Qt  # noqa: E402
from PySide6.QtWidgets import QLayout  # noqa: E402


class FlowLayout(QLayout):
    """Lay widgets out left-to-right and wrap to the next line when the row runs out of width — so a cluster of
    many buttons stays fully usable at any panel width instead of overflowing, being clipped, or forcing the
    whole panel wider. Used wherever an action row has enough buttons to crowd a narrow panel."""

    def __init__(self, parent=None, *, margin: int = 0, hspacing: int = 8, vspacing: int = 8):
        super().__init__(parent)
        self._items: list = []
        self._hspace = hspacing
        self._vspace = vspacing
        self.setContentsMargins(margin, margin, margin, margin)

    def addItem(self, item):       # Qt calls this via addWidget/addLayout
        self._items.append(item)

    def count(self):
        return len(self._items)

    def itemAt(self, i):
        return self._items[i] if 0 <= i < len(self._items) else None

    def takeAt(self, i):
        return self._items.pop(i) if 0 <= i < len(self._items) else None

    def expandingDirections(self):
        return Qt.Orientation(0)

    def hasHeightForWidth(self):
        return True

    def heightForWidth(self, width):
        return self._do_layout(QRect(0, 0, width, 0), test_only=True)

    def setGeometry(self, rect):
        super().setGeometry(rect)
        self._do_layout(rect, test_only=False)

    def sizeHint(self):
        return self.minimumSize()

    def minimumSize(self):
        size = QSize()
        for item in self._items:
            size = size.expandedTo(item.minimumSize())
        m = self.contentsMargins()
        return size + QSize(m.left() + m.right(), m.top() + m.bottom())

    def _do_layout(self, rect, test_only: bool):
        m = self.contentsMargins()
        x = rect.x() + m.left()
        y = rect.y() + m.top()
        right = rect.right() - m.right()
        line_height = 0
        for item in self._items:
            hint = item.sizeHint()
            next_x = x + hint.width()
            if next_x > right and line_height > 0:          # wrap to the next line
                x = rect.x() + m.left()
                y += line_height + self._vspace
                next_x = x + hint.width()
                line_height = 0
            if not test_only:
                item.setGeometry(QRect(QPoint(x, y), hint))
            x = next_x + self._hspace
            line_height = max(line_height, hint.height())
        return y + line_height - rect.y() + m.bottom()


def set_empty_hint(view, title: str, hint: str = ""):
    """Show a centred 'nothing here yet + what to do next' placeholder over an item view (tree/table) while it
    has no rows, and hide it the moment rows appear. A transparent overlay label, so it never intercepts clicks
    and repaints itself as the view resizes or the model fills/empties. One consistent empty-state across panels."""
    from PySide6.QtCore import QEvent, QObject, Qt
    from PySide6.QtWidgets import QLabel

    vp = view.viewport()
    lbl = QLabel(vp)
    lbl.setObjectName("EmptyHint")
    lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
    lbl.setWordWrap(True)
    lbl.setMargin(28)
    lbl.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
    body = f"<div style='font-size:13px;font-weight:600'>{escape(title)}</div>"
    if hint:
        body += f"<div style='font-size:12px;color:{_GREY};margin-top:6px'>{escape(hint)}</div>"
    lbl.setText(body)

    def sync(*_):
        try:
            m = view.model()
            empty = m is None or m.rowCount() == 0
            lbl.setGeometry(0, 0, vp.width(), vp.height())
            lbl.setVisible(empty)
            if empty:
                lbl.raise_()
        except RuntimeError:   # the view/label is being torn down: a queued model signal fired too late
            pass

    class _F(QObject):
        def eventFilter(self, _o, ev):
            if ev.type() in (QEvent.Type.Resize, QEvent.Type.Show):
                sync()
            return False

    f = _F(vp)
    vp.installEventFilter(f)
    view._empty_hint = (lbl, f)   # keep both alive for the view's lifetime
    m = view.model()
    if m is not None:
        for sig in (m.rowsInserted, m.rowsRemoved, m.modelReset, m.layoutChanged):
            sig.connect(sync)
    sync()
    return lbl


def highlight_body(body: str, ctype: str = "") -> str:
    """Public wrapper: syntax-highlight a response/request body as HTML (JSON / markup / generic)."""
    return _highlight_body(body, ctype)
# Intruder payload positions wrapped in §…§ — shown with an amber highlight (Burp-style) wherever a raw request
# is edited, so marked positions stand out.
_MARK_BG, _MARK_FG = "#ffd79a", "#6f3800"
_MARK_RE = re.compile(r"§[^§]*§")


def _mark_fmt(QTextCharFormat, QColor):
    """A QTextCharFormat for an Intruder §…§ payload position: amber highlight, dark text, bold."""
    f = QTextCharFormat()
    f.setBackground(QColor(_MARK_BG))
    f.setForeground(QColor(_MARK_FG))
    f.setFontWeight(700)
    return f

# ---------------------------------------------------------------- raw HTTP request parse / compose (shared)
# A Burp/Caido-style raw request editor keeps the whole request in one box: the FIRST line is "METHOD url"
# (the method is optional — a bare URL defaults to GET), and every following line is a header. These two pure
# functions convert between that text and a (method, url, headers) triple, and are unit-tested.
_HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT"}


def split_request(text: str) -> tuple[str, str, str]:
    """Parse a raw request editor into (method, url, headers_text). Line 1 is 'METHOD url' (method optional —
    a bare URL defaults to GET); every following line is a header."""
    nl = text.find("\n")
    first = (text if nl < 0 else text[:nl]).strip()
    rest = "" if nl < 0 else text[nl + 1:]
    parts = first.split(None, 1)
    if parts and parts[0].upper() in _HTTP_METHODS:
        method = parts[0].upper()
        url = parts[1].strip() if len(parts) > 1 else ""
    else:
        method, url = "GET", first   # no method token: treat the whole first line as the URL
    return method, url, rest.strip("\n")


def compose_request(method: str, url: str, headers: str) -> str:
    """Inverse of split_request: build the request-editor text from a (method, url, headers) triple."""
    line = f"{method or 'GET'} {url}".rstrip()
    return line + ("\n" + headers if headers else "")


class BodyHighlighter:
    """Live syntax colouring for an editable request-body box: JSON (object keys, strings, numbers, true/false/
    null, punctuation), XML/HTML tags, and x-www-form-urlencoded keys — so a payload is readable while you edit
    it. Line-based and parser-free, so it never fights the editor or chokes on an incomplete body."""

    _TOK = re.compile(r'"(?:\\.|[^"\\])*"|\b(?:true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|[{}\[\],:]')
    _TAG = re.compile(r'</?[A-Za-z][^>]*>')
    _FORM = re.compile(r'(?:^|&)([^=&\s]+)=')   # key in key=value&key2=value2

    def __new__(cls, editor, marks=False):
        from PySide6.QtGui import QColor, QSyntaxHighlighter, QTextCharFormat

        def fmt(color, bold=False):
            f = QTextCharFormat()
            f.setForeground(QColor(color))
            if bold:
                f.setFontWeight(600)
            return f

        KEY, STR, NUM = fmt(_HL["key"], True), fmt(_HL["str"]), fmt(_HL["num"])
        KW, PUN, TAG = fmt(_HL["kw"]), fmt(_HL["pun"]), fmt(_HL["tag"], True)
        MARK = _mark_fmt(QTextCharFormat, QColor)
        tok, tag, form, mark_re = cls._TOK, cls._TAG, cls._FORM, (_MARK_RE if marks else None)

        class _Impl(QSyntaxHighlighter):
            def highlightBlock(self, text):
                head = self.document().firstBlock().text().lstrip()[:1]
                if head in ("{", "["):                      # JSON body
                    for m in tok.finditer(text):
                        t, s, e = m.group(0), m.start(), m.end()
                        if t[0] == '"':
                            self.setFormat(s, e - s, KEY if text[e:].lstrip().startswith(":") else STR)
                        elif t[0] in "tfn":
                            self.setFormat(s, e - s, KW)
                        elif t[0] == "-" or t[0].isdigit():
                            self.setFormat(s, e - s, NUM)
                        else:
                            self.setFormat(s, e - s, PUN)
                elif head == "<":                           # XML / SOAP / HTML body
                    for m in tag.finditer(text):
                        self.setFormat(m.start(), m.end() - m.start(), TAG)
                else:                                       # form-urlencoded (key=value&…): colour the keys
                    for m in form.finditer(text):
                        self.setFormat(m.start(1), m.end(1) - m.start(1), KEY)
                if mark_re:                                 # overlay Intruder §…§ payload positions
                    for m in mark_re.finditer(text):
                        self.setFormat(m.start(), m.end() - m.start(), MARK)
        return _Impl(editor.document())


class RawRequestHighlighter:
    """Colours a Burp-style raw request editor: the first line is 'METHOD url' (method bold, url tinted), every
    later line is a 'Header-Name: value' (name tinted). Kept fully editable."""

    _HDR = re.compile(r"^([A-Za-z0-9!#$%&'*+.^_`|~-]+)\s*:")
    _LINE1 = re.compile(r"^(\S+)(\s+)(\S.*)?$")

    def __new__(cls, editor, marks=False):
        from PySide6.QtGui import QColor, QSyntaxHighlighter, QTextCharFormat

        def fmt(color, bold=False):
            f = QTextCharFormat()
            f.setForeground(QColor(color))
            if bold:
                f.setFontWeight(600)
            return f

        URLF, NAME = fmt(_HL["key"]), fmt(_HL["pun"], True)
        # one bold format per known method, in its own colour, so the verb reads the same here as in the tables
        method_fmts = {mth: fmt(col, True) for mth, col in METHOD_COLOR.items()}
        method_default = fmt(_HL["kw"], True)
        MARK = _mark_fmt(QTextCharFormat, QColor)
        hdr, line1, mark_re = cls._HDR, cls._LINE1, (_MARK_RE if marks else None)

        class _Impl(QSyntaxHighlighter):
            def highlightBlock(self, text):
                if self.currentBlock().blockNumber() == 0:   # the request line: METHOD url
                    m = line1.match(text)
                    if m:
                        self.setFormat(0, len(m.group(1)),
                                       method_fmts.get(m.group(1).upper(), method_default))
                        if m.group(3):
                            self.setFormat(m.start(3), len(m.group(3)), URLF)
                else:                                        # Header-Name: value
                    m = hdr.match(text)
                    if m:
                        self.setFormat(0, m.end(1), NAME)
                if mark_re:                                  # overlay Intruder §…§ payload positions
                    for m in mark_re.finditer(text):
                        self.setFormat(m.start(), m.end() - m.start(), MARK)
        return _Impl(editor.document())


class ResponseHighlighter:
    """Colours a raw HTTP response in an editable pane with full structure: the status line (tinted by its status
    class), each 'Header-Name: value' (name tinted), and — after the blank line that separates headers from body —
    the body itself (JSON keys/strings/numbers, XML/HTML tags, or form-urlencoded keys). Block-state driven so it
    stays fast and fully editable; used by the Proxy response box and the Intruder result response pane."""

    _HDR = re.compile(r"^([A-Za-z0-9!#$%&'*+.^_`|~-]+)\s*:")
    _STATUS = re.compile(r"\b([1-5]\d{2})\b")
    _TOK = re.compile(r'"(?:\\.|[^"\\])*"|\b(?:true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|[{}\[\],:]')
    _TAG = re.compile(r'</?[A-Za-z][^>]*>')
    _FORM = re.compile(r'(?:^|&)([^=&\s]+)=')
    # block states carried from one line to the next: in the header section, past the blank separator, or inside a
    # body of a known shape (so every body line is coloured the same way without re-sniffing the type each time).
    _HEADERS, _PENDING, _JSON, _XML, _FORMB, _GEN = 0, 10, 1, 2, 3, 4

    def __new__(cls, editor):
        from PySide6.QtGui import QColor, QSyntaxHighlighter, QTextCharFormat

        def fmt(color, bold=False):
            f = QTextCharFormat()
            f.setForeground(QColor(color))
            if bold:
                f.setFontWeight(600)
            return f

        NAME = fmt(_HL["pun"], True)
        KEY, STR, NUM = fmt(_HL["key"], True), fmt(_HL["str"]), fmt(_HL["num"])
        KW, PUN, TAG = fmt(_HL["kw"]), fmt(_HL["pun"]), fmt(_HL["tag"], True)
        hdr, stat, tok, tag, form = cls._HDR, cls._STATUS, cls._TOK, cls._TAG, cls._FORM
        HEADERS, PENDING, JSON, XML, FORMB, GEN = cls._HEADERS, cls._PENDING, cls._JSON, cls._XML, cls._FORMB, cls._GEN

        class _Impl(QSyntaxHighlighter):
            def highlightBlock(self, text):
                prev = self.previousBlockState()
                if self.currentBlock().blockNumber() == 0:   # the status line: HTTP/1.1 200 OK (or "HTTP 200")
                    m = stat.search(text)
                    f = QTextCharFormat()
                    f.setForeground(QColor(status_color(m.group(1)) if m else _GREY))
                    f.setFontWeight(700)
                    self.setFormat(0, len(text), f)
                    self.setCurrentBlockState(HEADERS)
                    return
                if prev in (-1, HEADERS):                     # still in the header section
                    if text.strip() == "":
                        self.setCurrentBlockState(PENDING)    # blank line → body begins on the next non-blank line
                    else:
                        m = hdr.match(text)
                        if m:
                            self.setFormat(0, m.end(1), NAME)
                        self.setCurrentBlockState(HEADERS)
                    return
                # body region: decide the body's shape once (on its first line), then carry it on every line
                if prev == PENDING:
                    if text.strip() == "":
                        self.setCurrentBlockState(PENDING)
                        return
                    head = text.lstrip()[:1]
                    btype = JSON if head in "{[" else XML if head == "<" else (FORMB if "=" in text else GEN)
                else:
                    btype = prev
                self.setCurrentBlockState(btype)
                if btype == JSON:
                    for m in tok.finditer(text):
                        t, s, e = m.group(0), m.start(), m.end()
                        if t[0] == '"':
                            self.setFormat(s, e - s, KEY if text[e:].lstrip().startswith(":") else STR)
                        elif t[0] in "tfn":
                            self.setFormat(s, e - s, KW)
                        elif t[0] == "-" or t[0].isdigit():
                            self.setFormat(s, e - s, NUM)
                        else:
                            self.setFormat(s, e - s, PUN)
                elif btype == XML:
                    for m in tag.finditer(text):
                        self.setFormat(m.start(), m.end() - m.start(), TAG)
                elif btype == FORMB:
                    for m in form.finditer(text):
                        self.setFormat(m.start(1), m.end(1) - m.start(1), KEY)
                # GEN: plain text body — left uncoloured
        return _Impl(editor.document())


_JSON_TOK = re.compile(r'"(?:\\.|[^"\\])*"|\b(?:true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|[{}\[\],:]|\s+|[^"{}\[\],:\s]+')


_MARKUP_TOK = re.compile(r'<!--.*?-->|</?[^>]+>', re.S)


_GEN_TOK = re.compile(
    r'("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')|(\b\d+(?:\.\d+)?\b)'
    r'|(\b(?:function|return|var|let|const|if|else|for|while|true|false|null|undefined|new|class|import|export|async|await)\b)')


def _span(color: str, text: str) -> str:
    return f"<span style='color:{color}'>{escape(text)}</span>"


def _hl_json(text: str) -> str:
    out = []
    for m in _JSON_TOK.finditer(text):
        t = m.group(0)
        if t.isspace():
            out.append(escape(t))
        elif t[0] == '"':
            out.append(_span(_HL["key"] if text[m.end():].lstrip().startswith(":") else _HL["str"], t))
        elif t in ("true", "false", "null"):
            out.append(_span(_HL["kw"], t))
        elif t[0] == "-" or t[0].isdigit():
            out.append(_span(_HL["num"], t))
        elif t in "{}[],:":
            out.append(_span(_HL["pun"], t))
        else:
            out.append(escape(t))
    return "".join(out)


def _hl_markup(text: str) -> str:
    out, pos = [], 0
    for m in _MARKUP_TOK.finditer(text):
        out.append(escape(text[pos:m.start()]))
        seg = m.group(0)
        out.append(_span(_HL["com"] if seg.startswith("<!--") else _HL["tag"], seg))
        pos = m.end()
    out.append(escape(text[pos:]))
    return "".join(out)


def _hl_generic(text: str) -> str:
    out, pos = [], 0
    for m in _GEN_TOK.finditer(text):
        out.append(escape(text[pos:m.start()]))
        c = _HL["str"] if m.group(1) else _HL["num"] if m.group(2) else _HL["kw"]
        out.append(_span(c, m.group(0)))
        pos = m.end()
    out.append(escape(text[pos:]))
    return "".join(out)


def _highlight_body(body: str, ctype: str) -> str:
    if len(body) > 400_000:          # keep very large bodies responsive — skip highlighting
        return escape(body)
    b = body.lstrip()
    if "json" in ctype or not b or b.startswith(("{", "[")):
        return _hl_json(body)
    if "html" in ctype or "xml" in ctype or b.startswith("<"):
        return _hl_markup(body)
    return _hl_generic(body)


def _format_response(r: dict) -> str:
    """Render an HTTP response as clean, syntax-highlighted HTML: status line, headers, body."""
    head = r.get("head", "")
    lines = head.split("\n")
    status_line = lines[0] if lines else ""
    status = r.get("status") or 0
    color = {2: "#24a148", 3: "#4589ff", 4: "#ff832b", 5: "#da1e28"}.get(status // 100, "#8d8d8d")
    out = [f"<div style='font-weight:600;color:{color};margin-bottom:6px'>{escape(status_line)}</div>"]
    hdr, ctype = [], ""
    for ln in lines[1:]:
        if ": " in ln:
            name, val = ln.split(": ", 1)
            if name.lower() == "content-type":
                ctype = val.lower()
            hdr.append(f"<span style='color:{_HL['hdr']};font-weight:600'>{escape(name)}:</span> {escape(val)}")
        elif ln.strip():
            hdr.append(escape(ln))
    if hdr:
        out.append("<div style='line-height:1.5'>" + "<br>".join(hdr) + "</div>")
    body = r.get("body", "")
    if body:
        out.append("<hr style='border:none;border-top:1px solid #8884;margin:8px 0'>")
        out.append(f"<pre style='white-space:pre-wrap;margin:0'>{_highlight_body(body, ctype)}</pre>")
    return "".join(out)


def sev_badge(sev: str) -> str:
    fg = "#161616" if sev == "medium" else "#ffffff"  # Carbon yellow needs dark text
    return (f"<span style='background:{SEV_COLOR.get(sev, '#8d8d8d')};color:{fg};"
            f"font-weight:600'>&nbsp;{sev.title()}&nbsp;</span>")


@functools.total_ordering
class _SortItem(QTreeWidgetItem):
    """Tree item that sorts numeric columns numerically (for the Intruder results table)."""

    def __lt__(self, other):
        col = self.treeWidget().sortColumn() if self.treeWidget() else 0
        a, b = self.text(col), other.text(col)
        try:
            return float(a) < float(b)
        except ValueError:
            return a < b


def _pane(title, widget, extra=None):
    """Labelled editor section used in stacked splitters (Repeater, Intruder, …). Consistent rhythm:
    12px above every section label, 6px between the label and its editor."""
    box = QWidget()
    bl = QVBoxLayout(box)
    bl.setContentsMargins(0, 12, 0, 0)
    bl.setSpacing(6)
    head = QHBoxLayout()
    lab = QLabel(title)
    lab.setObjectName("PaneLabel")
    head.addWidget(lab)
    head.addStretch(1)
    if extra:
        extra(head)
    bl.addLayout(head)
    bl.addWidget(widget, 1)
    return box


STATUS_COLOR = {2: "#1e8e3e", 3: "#4589ff", 4: "#fa7b17", 5: "#da1e28"}
