#------------------------------------------------------------------------------
# Wyrm — wyrm/security/report.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Export an engagement's findings as Markdown or a self-contained HTML report."""
from __future__ import annotations

import base64
import re
from datetime import datetime
from html import escape

from .store import SEVERITIES, Engagement

COLORS = {"critical": "#7b1fa2", "high": "#d93025", "medium": "#e8710a", "low": "#f9ab00", "info": "#5f6368"}

_HTTP_METHOD = re.compile(r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT) \S+ HTTP/\d", re.M)
_HTTP_STATUS = re.compile(r"^HTTP/\d(?:\.\d)? \d{3}", re.M)


def _priority_findings(findings: list[dict]) -> list[dict]:
    """Critical and high findings, in report order — the items a reader should act on first."""
    return [f for f in findings if f.get("severity") in ("critical", "high")]


def _poc_segments(evidence: str) -> list[tuple[str, str]]:
    """Split captured evidence into labelled parts for proof-of-concept formatting. Recognises an HTTP request
    and/or response and labels them; otherwise returns one unlabelled block. Empty evidence yields no segments."""
    text = (evidence or "").strip()
    if not text:
        return []
    req = _HTTP_METHOD.search(text)
    resp = _HTTP_STATUS.search(text)
    if req and resp and resp.start() > req.start():
        return [("Request", text[:resp.start()].rstrip()), ("Response", text[resp.start():].strip())]
    if resp and not req:
        return [("Response", text)]
    if req:
        return [("Request", text)]
    return [("", text)]


def _is_poc(evidence: str) -> bool:
    """True when the evidence looks like a reproducible HTTP exchange (so it's a proof of concept, not just a note)."""
    return bool(_HTTP_METHOD.search(evidence or "") or _HTTP_STATUS.search(evidence or ""))

# Plain-language rating key — every client report should define what each severity means.
SEVERITY_DEFS = {
    "critical": "Allows full compromise of the system or data with little effort; fix immediately.",
    "high": "A serious weakness an attacker can exploit for significant impact; fix promptly.",
    "medium": "A meaningful weakness, usually needing another factor or some effort to exploit; plan a fix.",
    "low": "Limited impact or hard to exploit; address as part of routine hardening.",
    "info": "No direct risk — an observation or hardening opportunity for defence in depth.",
}

METHODOLOGY = (
    "Testing combined automated checks with manual review against the agreed scope. Findings were validated to "
    "reduce false positives and rated by exploitability and impact. Severity ratings follow the key below. This "
    "report reflects the state of the targets during the assessment window; later changes are not covered.")

DISCLAIMER = (
    "CONFIDENTIAL. This report is prepared for the authorised recipient and describes security weaknesses that "
    "could aid an attacker; handle and distribute it accordingly. Testing was performed only against the scope "
    "listed above, with authorisation. A security assessment is point-in-time and cannot prove the absence of all "
    "vulnerabilities.")


def _window(findings: list[dict]) -> str:
    """Human assessment window from the findings' dates: 'from–to', a single date, or '' when none are dated."""
    dates = sorted(f.get("created", "") for f in findings if f.get("created"))
    if not dates:
        return ""
    return dates[0] if dates[0] == dates[-1] else f"{dates[0]} – {dates[-1]}"


def _risk_line(counts: dict[str, int]) -> str:
    """One-sentence executive risk statement derived from the severity counts."""
    total = sum(counts.values())
    if not total:
        return "No findings were recorded for this engagement."
    sev = [f"{counts[s]} {s}" for s in SEVERITIES if counts.get(s)]
    phrase = ", ".join(sev[:-1]) + (" and " + sev[-1] if len(sev) > 1 else sev[0])
    if counts.get("critical") or counts.get("high"):
        tail = "Critical and high-risk items should be remediated promptly."
    elif counts.get("medium") or counts.get("low"):
        tail = "No critical or high-risk issues were identified; address the items below as part of hardening."
    else:
        tail = "No material security issues were identified."
    noun = "finding" if total == 1 else "findings"
    return f"This assessment recorded {total} {noun} ({phrase}). {tail}"


def to_markdown(e: Engagement, findings: list[dict]) -> str:
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    window = _window(findings)
    lines = ["# Security Assessment Report", "",
             "**CONFIDENTIAL**", "",
             f"| | |", "|---|---|",
             f"| Engagement | {e.name} |",
             f"| Assessment window | {window or 'Not recorded'} |",
             f"| Report date | {datetime.now():%Y-%m-%d %H:%M} |",
             "| Prepared by | Wyrm · ByKh R&D Group · HackPi — Ethical Hackers Group |",
             "| Classification | Confidential |", "",
             "## Executive summary", "", _risk_line(counts), ""]
    priorities = _priority_findings(findings)
    if priorities:
        lines += ["**Priority findings** — remediate these first:", ""]
        lines += [f"- **{f['severity'].title()}** — {f['title']}" for f in priorities] + [""]
    lines += ["| Severity | Count |", "|---|---|"] + [f"| {s.title()} | {counts[s]} |" for s in SEVERITIES]
    lines += ["", "## Scope", ""] + [f"- `{s}`" for s in e.scope] + [""] if e.scope else ["", "## Scope", "", "- Not specified", ""]
    if e.notes:
        lines += ["## Notes", "", e.notes, ""]
    lines += ["## Methodology", "", METHODOLOGY, "",
              "## Severity ratings", "", "| Rating | Meaning |", "|---|---|"]
    lines += [f"| {s.title()} | {SEVERITY_DEFS[s]} |" for s in SEVERITIES]
    lines += ["", "## Findings", ""]
    for i, f in enumerate(findings, 1):
        lines += [f"### {i}. {f['title']}", "", f"**Severity:** {f['severity'].title()}  ",
                  f"**URL:** {f['url'] or '-'}  ", f"**Found:** {f['created']}", ""]
        if f.get("description"):
            lines += [f["description"], ""]
        if f.get("evidence"):
            lines += ["**Proof of concept**" if _is_poc(f["evidence"]) else "**Evidence**", ""]
            for label, part in _poc_segments(f["evidence"]):
                if label:
                    lines += [f"*{label}*", ""]
                lines += ["```", part, "```", ""]
        tip, refs = _remediation(f)
        if tip:
            lines += ["**Remediation**", "", tip, ""]
            if refs:
                lines += ["**References**", ""] + [f"- {r}" for r in refs] + [""]
        if f.get("screenshot"):
            lines += ["*(screenshot included in the HTML report)*", ""]
    if not findings:
        lines += ["_No findings recorded._", ""]
    if findings:
        lines += ["## Retest checklist", "",
                  "Track remediation and sign-off for each finding at retest. Tick an item once it is fixed and "
                  "verified; record the retest date and outcome alongside it.", "",
                  "| ✓ | Severity | Finding | Retest outcome |", "|---|---|---|---|"]
        lines += [f"| ☐ | {f['severity'].title()} | {i}. {f['title']} | _Open_ |"
                  for i, f in enumerate(findings, 1)]
        lines += [""]
    lines += ["---", "", f"_{DISCLAIMER}_", "",
              "_Generated with Wyrm — the privacy & security browser by ByKh R&D Group._"]
    return "\n".join(lines)


def _remediation(f: dict) -> tuple[str, list]:
    """(remediation text, [references]) for a finding, from the shared advice module by its check key. Empty for a
    manual finding or a check with no advice."""
    from .audit.advice import advice
    return advice(f.get("check", ""))


_EXPORT_FIELDS = ("title", "severity", "url", "created", "description", "evidence")


def to_json(e: Engagement, findings: list[dict]) -> str:
    """Machine-readable export (for importing into other tools). Screenshots are omitted (use the HTML report)."""
    import json
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    data = {
        "tool": "Wyrm", "generated": datetime.now().isoformat(timespec="seconds"),
        "engagement": {"name": e.name, "scope": list(e.scope), "notes": e.notes or ""},
        "summary": counts,
        "findings": [_json_finding(f) for f in findings],
    }
    return json.dumps(data, indent=2, ensure_ascii=False)


def _json_finding(f: dict) -> dict:
    d = {k: f.get(k, "") for k in _EXPORT_FIELDS}
    tip, refs = _remediation(f)
    if tip:
        d["remediation"] = tip
        d["references"] = list(refs)
    return d


def to_csv(e: Engagement, findings: list[dict]) -> str:
    """Flat CSV (one row per finding) for spreadsheets. Screenshots are omitted."""
    import csv
    import io
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([f.title() for f in _EXPORT_FIELDS])
    for f in findings:
        w.writerow([str(f.get(k, "") or "").replace("\r\n", "\n") for k in _EXPORT_FIELDS])
    return buf.getvalue()


# SARIF severity maps onto 4 levels; collapse Wyrm's 5 onto them (critical/high -> error, medium -> warning, rest -> note).
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def _rule_id(title: str) -> str:
    """A stable ruleId slug from a finding title (findings don't carry a check key, so derive one)."""
    slug = "".join(c if c.isalnum() else "-" for c in (title or "finding").lower())
    return "-".join(p for p in slug.split("-") if p) or "finding"


def to_sarif(e: Engagement, findings: list[dict]) -> str:
    """SARIF 2.1.0 — the standard static-analysis results format consumed by GitHub code scanning, DefectDojo,
    and other security tools. One run, one result per finding, a rule per distinct finding title."""
    import json
    try:
        from .. import __version__ as ver
    except Exception:  # noqa: BLE001 - version is cosmetic in the report
        ver = "0.5.0"
    rules, rule_index = [], {}
    for f in findings:
        rid = _rule_id(f.get("title", ""))
        if rid not in rule_index:
            rule_index[rid] = len(rules)
            rules.append({"id": rid, "name": f.get("title", "Finding") or "Finding",
                          "shortDescription": {"text": f.get("title", "Finding") or "Finding"}})
    results = []
    for f in findings:
        rid = _rule_id(f.get("title", ""))
        text = f.get("title", "Finding") or "Finding"
        if f.get("description"):
            text += "\n\n" + f["description"]
        if f.get("evidence"):
            text += "\n\nEvidence:\n" + f["evidence"]
        res = {
            "ruleId": rid, "ruleIndex": rule_index[rid],
            "level": _SARIF_LEVEL.get(f.get("severity", "info"), "note"),
            "message": {"text": text},
            "properties": {"severity": f.get("severity", "info"), "found": f.get("created", "")},
        }
        if f.get("url"):
            res["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": f["url"]}}}]
        results.append(res)
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Wyrm", "informationUri": "https://bykh.org",
                                "version": str(ver), "rules": rules}},
            "properties": {"engagement": e.name, "scope": list(e.scope)},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)


def to_html(e: Engagement, findings: list[dict]) -> str:
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    chips = "".join(f"<span class='chip' style='background:{COLORS[s]}'>{counts[s]} {s.title()}</span>"
                    for s in SEVERITIES)
    rows = "".join(
        f"<tr><td>{i}</td><td><a href='#f{i}'>{escape(f['title'])}</a></td>"
        f"<td><span class='sev' style='background:{COLORS.get(f['severity'], '#555')}'>{f['severity'].title()}</span></td></tr>"
        for i, f in enumerate(findings, 1))
    body = []
    for i, f in enumerate(findings, 1):
        img = ""
        if f.get("screenshot"):
            img = f"<img alt='screenshot' src='data:image/png;base64,{base64.b64encode(f['screenshot']).decode()}'>"
        ev = ""
        if f.get("evidence"):
            segs = "".join(
                (f"<p class='poclabel'>{label}</p>" if label else "")
                + f"<pre>{escape(part)}</pre>" for label, part in _poc_segments(f["evidence"]))
            ev = f"<h4>{'Proof of concept' if _is_poc(f['evidence']) else 'Evidence'}</h4>{segs}"
        desc = f"<p>{escape(f['description']).replace(chr(10), '<br>')}</p>" if f.get("description") else ""
        tip, refs = _remediation(f)
        rem = ""
        if tip:
            rem = f"<h4>Remediation</h4><p>{escape(tip)}</p>"
            if refs:
                rem += "<h4>References</h4><ul>" + "".join(
                    f"<li><a href='{escape(r)}' rel='noopener'>{escape(r)}</a></li>" for r in refs) + "</ul>"
        body.append(
            f"<section id='f{i}'><h3>{i}. {escape(f['title'])} "
            f"<span class='sev' style='background:{COLORS.get(f['severity'], '#555')}'>{f['severity'].title()}</span></h3>"
            f"<p class='meta'>{escape(f['url'] or '')} · {escape(f['created'] or '')}</p>{desc}{ev}{rem}{img}</section>")
    priorities = _priority_findings(findings)
    priority_html = ""
    if priorities:
        items = "".join(
            f"<li><span class='sev' style='background:{COLORS.get(f['severity'], '#555')}'>{f['severity'].title()}</span> "
            f"{escape(f['title'])}</li>" for f in priorities)
        priority_html = f"<p><b>Priority findings</b> — remediate these first:</p><ul class='prio'>{items}</ul>"
    retest_html = ""
    if findings:
        rows_rt = "".join(
            f"<tr><td class='chk'>&#9744;</td>"
            f"<td><span class='sev' style='background:{COLORS.get(f['severity'], '#555')}'>{f['severity'].title()}</span></td>"
            f"<td>{i}. {escape(f['title'])}</td><td class='rt'>Open</td></tr>"
            for i, f in enumerate(findings, 1))
        retest_html = (
            "<h2>Retest checklist</h2>"
            "<p>Track remediation and sign-off for each finding at retest. Mark an item once it is fixed and "
            "verified, and record the retest date and outcome.</p>"
            "<table class='retest'><tr><th>&#10003;</th><th>Severity</th><th>Finding</th><th>Retest outcome</th></tr>"
            f"{rows_rt}</table>")
    scope = "".join(f"<li><code>{escape(s)}</code></li>" for s in e.scope) or "<li>Not specified</li>"
    notes = f"<h2>Notes</h2><p>{escape(e.notes).replace(chr(10), '<br>')}</p>" if e.notes else ""
    window = _window(findings)
    key_rows = "".join(
        f"<tr><td><span class='sev' style='background:{COLORS[s]}'>{s.title()}</span></td>"
        f"<td>{escape(SEVERITY_DEFS[s])}</td></tr>" for s in SEVERITIES)
    meta_rows = (
        f"<tr><th>Engagement</th><td>{escape(e.name)}</td></tr>"
        f"<tr><th>Assessment window</th><td>{escape(window) or 'Not recorded'}</td></tr>"
        f"<tr><th>Report date</th><td>{datetime.now():%Y-%m-%d %H:%M}</td></tr>"
        "<tr><th>Prepared by</th><td>Wyrm · ByKh R&amp;D Group · HackPi — Ethical Hackers Group</td></tr>"
        "<tr><th>Classification</th><td>Confidential</td></tr>")
    return f"""<!doctype html><html><head><meta charset='utf-8'><title>{escape(e.name)}: security report</title>
<style>
body{{font:15px/1.55 system-ui,'Segoe UI',sans-serif;color:#202124;max-width:900px;margin:40px auto;padding:0 20px}}
h1{{margin:0 0 4px}} h2{{margin-top:34px;border-bottom:2px solid #eef0f3;padding-bottom:4px}}
.meta{{color:#5f6368;font-size:13px}} code,pre{{font-family:Consolas,ui-monospace,monospace}}
pre{{background:#f6f8fa;border:1px solid #e1e4e8;border-radius:8px;padding:12px;overflow:auto;font-size:13px;white-space:pre-wrap}}
.chip,.sev{{display:inline-block;color:#fff;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:600;margin-right:6px}}
table{{border-collapse:collapse;width:100%}} td,th{{border-bottom:1px solid #eee;padding:8px;text-align:left;vertical-align:top}}
.kv th{{width:170px;color:#5f6368;font-weight:600}}
section{{border-top:1px solid #eee;margin-top:28px;padding-top:8px;page-break-inside:avoid}} img{{max-width:100%;border:1px solid #ddd;border-radius:8px}}
.tag{{display:inline-block;background:#d93025;color:#fff;border-radius:4px;padding:2px 8px;font-size:11px;font-weight:700;letter-spacing:.04em}}
.lead{{font-size:16px;line-height:1.6}} .foot{{margin-top:40px;border-top:1px solid #eee;padding-top:12px;color:#5f6368;font-size:12px}}
.poclabel{{margin:10px 0 4px;font-size:12px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;color:#5f6368}}
ul.prio{{margin:6px 0 0;padding-left:18px}} ul.prio li{{margin:4px 0}}
table.retest td.chk,table.retest th:first-child{{width:28px;text-align:center;font-size:17px}}
table.retest td.rt{{color:#5f6368}}
@media print{{body{{margin:0;max-width:none}} a{{color:inherit;text-decoration:none}}}}
</style></head><body>
<p><span class='tag'>CONFIDENTIAL</span></p>
<h1>Security Assessment Report</h1>
<p class='meta'>{escape(e.name)}</p>
<table class='kv'>{meta_rows}</table>
<h2>Executive summary</h2>
<p class='lead'>{escape(_risk_line(counts))}</p>
<p>{chips}</p>
{priority_html}
<h2>Scope</h2><ul>{scope}</ul>{notes}
<h2>Methodology</h2><p>{escape(METHODOLOGY)}</p>
<h2>Severity ratings</h2><table class='kv'><tr><th>Rating</th><th>Meaning</th></tr>{key_rows}</table>
<h2>Findings overview</h2><table><tr><th>#</th><th>Finding</th><th>Severity</th></tr>{rows or "<tr><td colspan='3'>No findings recorded.</td></tr>"}</table>
<h2>Findings detail</h2>{''.join(body) or '<p>No findings recorded.</p>'}
{retest_html}
<p class='foot'>{escape(DISCLAIMER)}<br>Generated with Wyrm — the privacy &amp; security browser by ByKh R&amp;D Group.</p>
</body></html>"""
