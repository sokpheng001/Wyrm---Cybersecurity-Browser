#------------------------------------------------------------------------------
# Wyrm — wyrm/ui/pdfexport.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Render a self-contained HTML document to a PDF file, off-screen, via QtWebEngine.

Used by the Findings panel to export a client-ready PDF report in one click (no "open the HTML and
Ctrl+P" step). The render is asynchronous: the page must finish loading before it can be printed, and
printing itself is async, so the caller passes a callback that receives (ok, path_or_error)."""
from __future__ import annotations

from PySide6.QtCore import QMarginsF, QUrl
from PySide6.QtGui import QPageLayout, QPageSize
from PySide6.QtWebEngineCore import QWebEnginePage

# QWebEnginePage does its work asynchronously; without a strong reference the page is garbage-collected
# before loadFinished / pdfPrintingFinished fire and nothing is written. Hold each page until it is done.
_PENDING: set[QWebEnginePage] = set()

# A4 portrait with a comfortable margin (mm). The report CSS already caps its own width for print.
_LAYOUT = QPageLayout(QPageSize(QPageSize.PageSizeId.A4), QPageLayout.Orientation.Portrait,
                      QMarginsF(12, 12, 12, 12), QPageLayout.Unit.Millimeter)


def html_to_pdf(html: str, path: str, on_done) -> None:
    """Render ``html`` to a PDF at ``path``. Calls ``on_done(ok: bool, info: str)`` when finished —
    ``info`` is the output path on success or an error message on failure."""
    page = QWebEnginePage()
    _PENDING.add(page)

    def _cleanup():
        _PENDING.discard(page)
        page.deleteLater()

    def _printed(file_path: str, ok: bool):
        _cleanup()
        on_done(bool(ok), file_path or path if ok else "the PDF could not be written")

    def _loaded(ok: bool):
        try:
            page.loadFinished.disconnect(_loaded)
        except (RuntimeError, TypeError):
            pass
        if not ok:
            _cleanup()
            on_done(False, "the report page failed to render")
            return
        page.pdfPrintingFinished.connect(_printed)
        page.printToPdf(path, _LAYOUT)

    page.loadFinished.connect(_loaded)
    page.setHtml(html, QUrl("about:blank"))
