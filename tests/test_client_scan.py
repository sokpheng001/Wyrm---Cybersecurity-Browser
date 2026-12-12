"""Overview's client-side (DOM) scan wiring — domtaint engine covered by test_domtaint."""
import json
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import pytest
from PySide6.QtWidgets import QApplication

from wyrm.panels.overview import OverviewTab


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


def _win():
    class Eng:
        scope = ["t"]
        def in_scope(self, h): return True
    class S:
        def value(self, *a, **k): return a[1] if len(a) > 1 else None
        def setValue(self, *a): pass
    class Runner:
        @staticmethod
        def run(fn, done): done(True, fn())
    class Win:
        engagement = Eng(); settings = S(); runner = Runner()
        def current_view(self): return None
        def proxies(self): return None
        def verify_tls(self): return True
        def open_url(self, *a, **k): pass
    return Win()


def test_client_done_populates_dom_group(app):
    w = OverviewTab(_win())
    w.url = "https://t/app#x"
    w._page_info = {"endpoints": ["/api/file?path=x", "/static/app.js"]}
    report = {"url": "https://t/app", "sources": ["location.hash"],
              "sinks": [{"type": "innerHTML", "snippet": "el.innerHTML=location.hash"}],
              "flows": [{"source": "location.hash", "sink": "innerHTML", "script_index": 0}],
              "postmessage": {"handlers": 1, "missing_origin_check": True, "snippets": ["onmessage=f"]},
              "notes": []}
    w._client_done("https://t/app#x", json.dumps(report))
    g = w.tree.topLevelItem(0)
    assert g.text(0).startswith("Client-side (DOM)")
    titles = [g.child(i).text(0) for i in range(g.childCount())]
    assert any("DOM XSS" in t for t in titles)
    assert any("postMessage" in t for t in titles)
    assert any("path-traversal" in t for t in titles)     # CSPT candidate kept
    assert any("Prototype-pollution" in t for t in titles)
    # the DOM-XSS item carries a real issue dict (so Add-to-findings works)
    xss = next(g.child(i) for i in range(g.childCount()) if "DOM XSS" in g.child(i).text(0))
    from PySide6.QtCore import Qt
    issue = xss.data(0, Qt.ItemDataRole.UserRole)
    assert issue["severity"] == "high" and issue["url"] == "https://t/app#x"


def test_client_done_handles_empty_report(app):
    w = OverviewTab(_win())
    w.url = "https://t/app"
    w._client_done("https://t/app", "not json")
    # still creates the group with the always-present proto-pollution helper item
    g = w.tree.topLevelItem(0)
    assert g.text(0).startswith("Client-side (DOM)")
