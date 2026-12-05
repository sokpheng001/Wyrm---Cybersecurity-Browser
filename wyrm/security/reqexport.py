#------------------------------------------------------------------------------
# Wyrm — wyrm/security/reqexport.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Turn one HTTP request into something else, offline (nothing here sends a request):

    parse_raw(text)      a raw HTTP request ("POST /a HTTP/1.1\\nHost: …") -> request dict
    to_code(req, lang)   the same request as cURL / Python requests / JavaScript fetch / Node.js axios /
                         Go net/http / PowerShell / raw HTTP

A request dict is {"method", "url", "headers" (dict), "body" (str)}. This lets someone reproduce a request they
captured in the browser from a script or a terminal, the way Repeater/DevTools "Copy as …" does."""
from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from .tools import to_curl

LANGS = ["cURL", "Python (requests)", "JavaScript (fetch)", "Node.js (axios)", "Go (net/http)",
         "Rust (reqwest)", "PHP (cURL)", "HTTPie", "PowerShell", "HTTP (raw)"]

# headers a client computes for itself; exporting them only breaks the copy (wrong length, stale host after edits)
_SKIP = {"content-length", "host", "connection", "accept-encoding"}

# methods that don't carry a request body — a body is emitted only for the others
_BODYLESS = ("GET", "HEAD")


def parse_raw(text: str, scheme: str = "https") -> dict:
    """Parse a raw HTTP/1.x request. An absolute URL on the request line wins over the Host header.
    Raises ValueError when there is no usable request line."""
    text = (text or "").replace("\r\n", "\n").lstrip("\n")
    head, _sep, body = text.partition("\n\n")
    lines = head.split("\n")
    parts = lines[0].split()
    if len(parts) < 2:
        raise ValueError("first line must look like: GET /path HTTP/1.1")
    method, target = parts[0].upper(), parts[1]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
    if target.startswith(("http://", "https://")):
        url = target
    else:
        host = next((v for k, v in headers.items() if k.lower() == "host"), "")
        if not host:
            raise ValueError("no Host header and the request line has no full URL")
        url = f"{scheme}://{host}{target if target.startswith('/') else '/' + target}"
    return {"method": method, "url": url, "headers": headers, "body": body}


def parse_curl(text: str) -> dict:
    """Parse a 'curl' command (e.g. a browser's DevTools 'Copy as cURL', bash form) into a request dict
    {method, url, headers, body}. Handles -X/--request, -H/--header, -d/--data*, -b/--cookie, -u/--user (Basic),
    -A/--user-agent, -e/--referer, and shell line-continuations. Raises ValueError when there's no URL."""
    import shlex
    s = re.sub(r"\\\s*\n", " ", (text or "").strip())   # join shell line-continuations
    try:
        tokens = shlex.split(s, posix=True)
    except ValueError:
        tokens = s.split()
    if tokens and tokens[0] == "curl":
        tokens = tokens[1:]
    method, url, headers, data = "", "", {}, []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        low = tok.lower()
        val = tokens[i + 1] if i + 1 < len(tokens) else ""
        if low in ("-x", "--request"):
            method = val.upper(); i += 2; continue
        if low in ("-h", "--header"):
            if ":" in val:
                k, v = val.split(":", 1); headers[k.strip()] = v.strip()
            i += 2; continue
        if low in ("-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode"):
            data.append(val); i += 2; continue
        if low in ("-b", "--cookie"):
            headers["Cookie"] = val; i += 2; continue
        if low in ("-a", "--user-agent"):
            headers["User-Agent"] = val; i += 2; continue
        if low in ("-e", "--referer"):
            headers["Referer"] = val; i += 2; continue
        if low in ("-u", "--user"):
            import base64
            headers["Authorization"] = "Basic " + base64.b64encode(val.encode()).decode(); i += 2; continue
        if low == "--url":
            url = val; i += 2; continue
        if tok.startswith("-"):     # any other flag (e.g. --compressed, -i, -s, -k, -L): no value we need
            i += 1; continue
        if not url:
            url = tok
        i += 1
    if not url:
        raise ValueError("no URL found in the curl command")
    body = "&".join(data)
    if not method:
        method = "POST" if body else "GET"
    if body and not any(k.lower() == "content-type" for k in headers):
        headers["Content-Type"] = "application/x-www-form-urlencoded"   # curl's default for -d
    return {"method": method, "url": url, "headers": headers, "body": body}


def _export_headers(req) -> dict:
    return {k: v for k, v in (req.get("headers") or {}).items() if k.lower() not in _SKIP}


def _s(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)   # a valid Python (and JS) double-quoted string literal


def _ps(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"   # PowerShell single-quoted: only ' needs doubling


def _php(s: str) -> str:
    # PHP single-quoted string: only \ and ' are special, and $ is NOT interpolated (unlike double-quoted)
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _shq(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"   # POSIX shell single-quote


def _raw_http(req: dict) -> str:
    """Serialize the request as a raw HTTP/1.1 message — the inverse of parse_raw. Unlike the scripting exports,
    this keeps the Host header (required by HTTP/1.1) and recomputes Content-Length so it matches the body,
    so the result can be pasted straight into Repeater/Intruder or another raw-request tool."""
    method = (req.get("method") or "GET").upper()
    url, body = req.get("url", ""), req.get("body") or ""
    u = urlsplit(url)
    target = (u.path or "/") + (f"?{u.query}" if u.query else "")
    headers = dict(req.get("headers") or {})
    lines = [f"{method} {target} HTTP/1.1"]
    if not any(k.lower() == "host" for k in headers) and u.hostname:
        lines.append("Host: " + u.hostname + (f":{u.port}" if u.port else ""))
    for k, v in headers.items():
        if k.lower() == "content-length":   # recomputed below so it always matches the body
            continue
        lines.append(f"{k}: {v}")
    if body:
        lines.append(f"Content-Length: {len(body.encode('utf-8'))}")
    return "\r\n".join(lines) + "\r\n\r\n" + body


def to_code(req: dict, lang: str) -> str:
    method = (req.get("method") or "GET").upper()
    url, body = req.get("url", ""), req.get("body") or ""
    hdrs = _export_headers(req)
    if lang == "HTTP (raw)":
        return _raw_http(req)
    if lang == "cURL":
        return to_curl(method, url, hdrs, body or None)
    if lang == "Python (requests)":
        out = ["import requests", "", f"url = {_s(url)}", "headers = {"]
        out += [f"    {_s(k)}: {_s(v)}," for k, v in hdrs.items()]
        out.append("}")
        call = f"r = requests.request({_s(method)}, url, headers=headers"
        if body:
            out.append(f"data = {_s(body)}")
            call += ", data=data.encode()"
        out += [call + ")", "print(r.status_code)", "print(r.text)"]
        return "\n".join(out)
    if lang == "JavaScript (fetch)":
        opts = [f"  method: {_s(method)},", "  headers: {"]
        opts += [f"    {_s(k)}: {_s(v)}," for k, v in hdrs.items()]
        opts.append("  },")
        if body and method not in _BODYLESS:
            opts.append(f"  body: {_s(body)},")
        return (f"fetch({_s(url)}, {{\n" + "\n".join(opts) + "\n})\n"
                "  .then(r => r.text()).then(t => console.log(t));")
    if lang == "Node.js (axios)":
        opts = [f"  method: {_s(method)},", f"  url: {_s(url)},", "  headers: {"]
        opts += [f"    {_s(k)}: {_s(v)}," for k, v in hdrs.items()]
        opts.append("  },")
        if body and method not in _BODYLESS:
            opts.append(f"  data: {_s(body)},")
        return ("const axios = require('axios');\n\n"
                "axios({\n" + "\n".join(opts) + "\n})\n"
                "  .then(r => console.log(r.status, r.data))\n"
                "  .catch(e => console.error(e.response ? e.response.status : e.message));")
    if lang == "Go (net/http)":
        imports = ['"fmt"', '"io"', '"net/http"']
        pre, body_arg = [], "nil"
        if body:
            imports.append('"strings"')
            pre.append(f"\tbody := strings.NewReader({_s(body)})")
            body_arg = "body"
        out = ["package main", "", "import (", *(f"\t{i}" for i in sorted(imports)), ")", "",
               "func main() {", *pre,
               f"\treq, _ := http.NewRequest({_s(method)}, {_s(url)}, {body_arg})"]
        out += [f"\treq.Header.Set({_s(k)}, {_s(v)})" for k, v in hdrs.items()]
        out += ["\tresp, err := http.DefaultClient.Do(req)",
                "\tif err != nil {", "\t\tpanic(err)", "\t}",
                "\tdefer resp.Body.Close()",
                "\tout, _ := io.ReadAll(resp.Body)",
                "\tfmt.Println(resp.StatusCode)",
                "\tfmt.Println(string(out))", "}"]
        return "\n".join(out)
    if lang == "Rust (reqwest)":
        out = ['// Cargo.toml: reqwest = { version = "0.12", features = ["blocking"] }',
               "fn main() -> Result<(), Box<dyn std::error::Error>> {",
               "    let client = reqwest::blocking::Client::new();",
               f"    let resp = client.request({_s(method)}.parse()?, {_s(url)})"]
        out += [f"        .header({_s(k)}, {_s(v)})" for k, v in hdrs.items()]
        if body and method not in _BODYLESS:
            out.append(f"        .body({_s(body)})")
        out += ["        .send()?;",
                '    println!("{}", resp.status());',
                '    println!("{}", resp.text()?);',
                "    Ok(())", "}"]
        return "\n".join(out)
    if lang == "PowerShell":
        out = ["$headers = @{"]
        out += [f"    {_ps(k)} = {_ps(v)}" for k, v in hdrs.items() if k.lower() != "content-type"]
        out.append("}")
        call = f"Invoke-WebRequest -Uri {_ps(url)} -Method {method} -Headers $headers"
        ct = next((v for k, v in hdrs.items() if k.lower() == "content-type"), "")
        if ct:   # PowerShell takes Content-Type as its own parameter, not via the headers hashtable
            call += f" -ContentType {_ps(ct)}"
        if body:
            out.append(f"$body = {_ps(body)}")
            call += " -Body $body"
        out.append(call + " -UseBasicParsing")
        return "\n".join(out)
    if lang == "PHP (cURL)":
        out = ["<?php", f"$ch = curl_init({_php(url)});",
               "curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);",
               f"curl_setopt($ch, CURLOPT_CUSTOMREQUEST, {_php(method)});"]
        if hdrs:
            out.append("curl_setopt($ch, CURLOPT_HTTPHEADER, [")
            out += [f"    {_php(f'{k}: {v}')}," for k, v in hdrs.items()]
            out.append("]);")
        if body and method not in _BODYLESS:
            out.append(f"curl_setopt($ch, CURLOPT_POSTFIELDS, {_php(body)});")
        out += ["$response = curl_exec($ch);",
                'echo curl_getinfo($ch, CURLINFO_HTTP_CODE) . "\\n";',
                "echo $response;",
                "curl_close($ch);"]
        return "\n".join(out)
    if lang == "HTTPie":
        parts = ["http", method, _shq(url)]
        parts += [_shq(f"{k}:{v}") for k, v in hdrs.items()]   # HTTPie header syntax is Name:Value
        if body and method not in _BODYLESS:
            parts += ["--raw", _shq(body)]
        return " ".join(parts)
    raise ValueError(f"unknown language: {lang}")
