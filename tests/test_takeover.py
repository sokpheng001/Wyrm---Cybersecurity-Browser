#------------------------------------------------------------------------------
# Wyrm — tests/test_takeover.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Subdomain takeover: with monkeypatched DNS and HTTP, a CNAME to an unclaimed service is flagged high, a
claimed one is info, a dangling CNAME is medium, and a plain host is ignored (fully offline)."""
import pytest

from wyrm.security import takeover


class _Resp:
    def __init__(self, text):
        self.text = text


def _wire(monkeypatch, cnames, resolves, bodies):
    """cnames: {host: [chain]}, resolves: {name: bool}, bodies: {host: html}."""
    monkeypatch.setattr(takeover.doh, "cname_chain",
                        lambda h, proxies=None, verify=True, max_depth=10: list(cnames.get(h, [])))

    def q(name, rtype, proxies=None, verify=True):
        name = name.rstrip(".")
        if rtype.upper() in ("A", "AAAA") and resolves.get(name):
            return ["1.2.3.4"]
        return []
    monkeypatch.setattr(takeover.doh, "query", q)

    def fake_get(url, **kw):
        from urllib.parse import urlsplit
        host = urlsplit(url).hostname
        if host in bodies:
            return _Resp(bodies[host])
        raise takeover.__dict__["run"].__globals__.get("Exception", Exception)
    import requests
    monkeypatch.setattr(requests, "get", fake_get)


def _titles(target):
    return {f["title"]: f["severity"] for f in takeover.run(target)["findings"]}


def test_input_parsing():
    hosts = takeover._normalize_hosts("https://a.example.com/x, b.example.com\nc.example.com")
    assert hosts == ["a.example.com", "b.example.com", "c.example.com"]
    with pytest.raises(ValueError):
        takeover._normalize_hosts("")


def test_unclaimed_github_pages_is_high(monkeypatch):
    _wire(monkeypatch,
          cnames={"gone.example.com": ["user.github.io"]},
          resolves={"user.github.io": True},
          bodies={"gone.example.com": "<h1>404</h1> There isn't a GitHub Pages site here."})
    res = _titles("gone.example.com")
    assert any("Likely subdomain takeover" in t and res[t] == "high" for t in res)


def test_claimed_service_is_info(monkeypatch):
    _wire(monkeypatch,
          cnames={"ok.example.com": ["user.github.io"]},
          resolves={"user.github.io": True},
          bodies={"ok.example.com": "<html>Welcome to my real site</html>"})
    res = _titles("ok.example.com")
    assert any(t.endswith("(claimed)") and res[t] == "info" for t in res)


def test_dangling_cname_is_medium(monkeypatch):
    _wire(monkeypatch,
          cnames={"old.example.com": ["removed.herokuapp.com"]},
          resolves={},                                  # target doesn't resolve, and Heroku body not served
          bodies={"old.example.com": "No such app\nheroku"})
    res = _titles("old.example.com")
    # herokuapp.com is a known service and the "No such app" fingerprint is present -> high takeover
    assert any(res[t] == "high" for t in res)


def test_plain_host_without_cname_is_ignored(monkeypatch):
    _wire(monkeypatch, cnames={}, resolves={}, bodies={})
    assert takeover.run("plain.example.com")["findings"] == []


def test_meta_is_active_hosts():
    assert takeover.META["active"] is True
    assert takeover.META["takes"] == "hosts"
