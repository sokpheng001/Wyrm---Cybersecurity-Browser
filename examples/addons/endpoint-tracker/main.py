#------------------------------------------------------------------------------
# Wyrm sample add-on: Endpoint Tracker.
# Watches responses passively and remembers each (host, path) it sees. The first
# time a new path appears for a host it toasts you — handy for spotting new API
# endpoints while you browse an app. A tab lists everything discovered so far.
#
# Copy this folder into your profile's addons/ folder (Security -> Add-ons ->
# "Open add-ons folder"), enable it, then restart Wyrm. See ADDONS.md for the API.
#------------------------------------------------------------------------------
from urllib.parse import urlsplit

from PySide6.QtWidgets import QLabel, QPushButton, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget


def register(ctx):
    # storage shape: {host: [path, ...]} — persisted across sessions via ctx.save()
    seen = ctx.storage.setdefault("endpoints", {})

    tree = QTreeWidget()
    tree.setHeaderLabels(["Host / path", "Count"])

    def refresh():
        tree.clear()
        for host in sorted(seen):
            paths = seen[host]
            top = QTreeWidgetItem([host, str(len(paths))])
            for p in sorted(paths):
                top.addChild(QTreeWidgetItem([p, ""]))
            tree.addTopLevelItem(top)
            top.setExpanded(len(paths) <= 30)

    def observe(flow):
        url = flow.get("url") or ""
        if not url.startswith(("http://", "https://")):
            return
        parts = urlsplit(url)
        host, path = parts.hostname or "", parts.path or "/"
        if not host:
            return
        paths = seen.setdefault(host, [])
        if path not in paths:
            paths.append(path)
            ctx.save()
            ctx.toast(f"New endpoint: {host}{path}", 3500)
            refresh()

    ctx.on_response_observed(observe)

    w = QWidget()
    v = QVBoxLayout(w)
    v.addWidget(QLabel("<b>Endpoint Tracker</b><br>New paths you browse are announced and collected here."))
    clear = QPushButton("Clear discovered endpoints")

    def do_clear():
        seen.clear()
        ctx.save()
        refresh()
    clear.clicked.connect(do_clear)
    v.addWidget(clear)
    v.addWidget(tree, 1)
    refresh()
    ctx.add_tab("Endpoints", w)
    ctx.log("endpoint tracker loaded")
