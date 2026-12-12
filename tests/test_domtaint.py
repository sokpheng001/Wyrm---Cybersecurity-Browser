"""Client-side attack-surface engine — pure Python classification, offline."""
from wyrm.security import domtaint


def _report():
    return {
        "url": "https://app.example.com/#q=hi",
        "sources": ["location.hash", "postMessage", "document.cookie"],
        "sinks": [
            {"type": "innerHTML", "snippet": "el.innerHTML = location.hash"},
            {"type": "eval", "snippet": "eval(data)"},
        ],
        "flows": [
            {"source": "location.hash", "sink": "innerHTML", "script_index": 0},
        ],
        "postmessage": {"handlers": 1, "missing_origin_check": True,
                        "snippets": ["addEventListener('message', function(e){ el.innerHTML = e.data; })"]},
        "notes": [],
    }


def test_hash_to_innerhtml_is_high_dom_xss():
    out = domtaint.classify(_report())
    xss = [f for f in out if f["type"] == "dom-xss"]
    assert xss and xss[0]["severity"] == "high"
    assert "location.hash" in xss[0]["title"] and "innerHTML" in xss[0]["title"]


def test_missing_origin_postmessage_is_high():
    out = domtaint.classify(_report())
    pm = [f for f in out if f["type"] == "postmessage-origin"]
    assert pm and pm[0]["severity"] == "high"


def test_sink_without_flow_is_low():
    out = domtaint.classify(_report())
    # eval has no flow => reported as a low dangerous-sink surface note
    low = [f for f in out if f["type"] == "dangerous-sink" and f["sink"] == "eval"]
    assert low and low[0]["severity"] == "low"


def test_findings_ranked_high_first():
    out = domtaint.classify(_report())
    ranks = [{"high": 0, "medium": 1, "low": 2, "info": 3}[f["severity"]] for f in out]
    assert ranks == sorted(ranks)


def test_summarize_non_empty_and_empty():
    assert domtaint.summarize(domtaint.classify(_report()))
    assert domtaint.summarize([]) == ""


def test_postmessage_with_origin_check_is_info():
    r = _report()
    r["postmessage"] = {"handlers": 2, "missing_origin_check": False, "snippets": []}
    r["flows"] = []
    out = domtaint.classify(r)
    pm = [f for f in out if f["type"] == "postmessage"]
    assert pm and pm[0]["severity"] == "info"


def test_reflection_note_becomes_medium_finding():
    r = _report()
    r["flows"] = []
    r["notes"] = ["URL value reflected into the DOM at load (abcd) — check for DOM XSS."]
    out = domtaint.classify(r)
    refl = [f for f in out if f["type"] == "reflection"]
    assert refl and refl[0]["severity"] == "medium"


def test_proto_pollution_urls_query_and_fragment():
    urls = domtaint.proto_pollution_urls("https://x.test/app?a=1")
    assert any("__proto__[test]=polluted" in u and "?a=1&" in u for u in urls)      # query variant
    assert any(u.endswith("#__proto__[test]=polluted") for u in urls)               # fragment variant
    assert any("constructor[prototype][test]=polluted" in u for u in urls)
    assert len(urls) == len(set(urls))                                              # de-duped


def test_cspt_candidates_filter():
    eps = [
        "/api/users",                     # static — out
        "/download?file=report.pdf",      # path-ish param — in
        "'/api/' + userId",               # concatenated path — in
        "/static/app.js",                 # static — out
        "/view?path=/etc/passwd",         # path param — in
    ]
    got = domtaint.cspt_candidates(eps)
    assert "/download?file=report.pdf" in got
    assert "'/api/' + userId" in got
    assert "/view?path=/etc/passwd" in got
    assert "/api/users" not in got and "/static/app.js" not in got


def test_assets_loaded():
    assert domtaint.TAINT_JS.strip()
    assert "polluted" in domtaint.PROTO_CHECK_JS
    assert "innerHTML" in domtaint.TAINT_JS  # sink pattern present in the injected collector
