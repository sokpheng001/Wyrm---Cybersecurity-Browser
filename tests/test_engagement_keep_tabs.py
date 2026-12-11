"""Creating, switching or leaving an engagement keeps the open tabs (no reload, nothing closed)."""
from types import SimpleNamespace

from wyrm.mainwindow.engagement import EngagementMixin


class _Win(EngagementMixin):
    def __init__(self):
        self.engagement = None
        self.settings = SimpleNamespace(setValue=lambda *a: None)
        self.removed, self.opened, self.toasts = 0, [], []
        self.tabbar = SimpleNamespace(count=lambda: 2 - self.removed, blockSignals=lambda b: None)
        self.security = SimpleNamespace(traffic=SimpleNamespace(model=SimpleNamespace(clear=lambda: None)))
        self.profile = "personal"

    def _load_rules(self): pass
    def _profile_for(self, eng): return f"profile-{eng.id}"
    def _refresh_engagement_ui(self): pass
    def toast(self, msg, *a): self.toasts.append(msg)
    def _remove_tab(self, i): self.removed += 1
    def new_tab(self, url): self.opened.append(url)


def test_new_engagement_keeps_tabs_without_reload():
    w = _Win()
    w.set_engagement(SimpleNamespace(id=7, name="ACME"))
    assert w.removed == 0
    assert w.opened == []          # nothing closed, nothing reopened
    assert w.profile == "profile-7"                   # new tabs use the engagement's isolated profile
    assert "kept" in w.toasts[-1]


def test_switching_and_leaving_keep_tabs():
    w = _Win()
    w.set_engagement(SimpleNamespace(id=7, name="ACME"))
    w.set_engagement(SimpleNamespace(id=9, name="Client X"))
    assert w.profile == "profile-9"
    w._profile_for = lambda eng: "personal" if eng is None else f"profile-{eng.id}"
    w.set_engagement(None)
    assert w.removed == 0
    assert w.opened == []
    assert w.profile == "personal"
