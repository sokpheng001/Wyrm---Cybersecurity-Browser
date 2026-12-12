/* Wyrm — wyrm/security/taint.js
 * Browser-native client-side attack-surface recon, injected into the open page via
 * QtWebEngine runJavaScript. The IIFE RETURNS a JSON-serializable object (no console reliance).
 *
 * This is STATIC / HEURISTIC in-page analysis: it reads what sources are present and scans inline
 * script *text* for dangerous sinks and for sources appearing alongside them. A reported source->sink
 * "flow" is a lead to investigate, NOT proof of exploitability. Everything is wrapped so it never throws.
 * Authorized testing only. */
(function () {
  "use strict";
  var out = {
    url: "",
    sources: [],
    sinks: [],
    flows: [],
    postmessage: { handlers: 0, missing_origin_check: false, snippets: [] },
    notes: []
  };
  function clip(s, n) {
    try { s = String(s); } catch (e) { return ""; }
    n = n || 160;
    s = s.replace(/\s+/g, " ").trim();
    return s.length > n ? s.slice(0, n) + "…" : s;
  }
  try {
    try { out.url = String(location.href); } catch (e) {}

    // ---- SOURCES present / carrying data --------------------------------------------------
    var SRC = [
      ["location.hash", function () { return location.hash && location.hash.length > 1; }],
      ["location.search", function () { return location.search && location.search.length > 1; }],
      ["location.href", function () { return !!location.href; }],
      ["document.referrer", function () { return !!document.referrer; }],
      ["window.name", function () { return !!window.name; }],
      ["document.cookie", function () { return !!document.cookie; }],
      ["postMessage", function () { return typeof window.postMessage === "function"; }]
    ];
    for (var i = 0; i < SRC.length; i++) {
      try { if (SRC[i][1]()) out.sources.push(SRC[i][0]); } catch (e) {}
    }

    // ---- SINK patterns in inline script text ----------------------------------------------
    var SINKS = [
      ["innerHTML", /\.(inner|outer)HTML\s*(\+?=)/],
      ["document.write", /document\s*\.\s*write(ln)?\s*\(/],
      ["eval", /\beval\s*\(/],
      ["setTimeout(string)", /set(Timeout|Interval)\s*\(\s*['"`]/],
      ["Function()", /\bnew\s+Function\s*\(|\bFunction\s*\(\s*['"`]/],
      ["insertAdjacentHTML", /\.insertAdjacentHTML\s*\(/],
      ["location assignment", /(location\s*\.\s*(href|replace|assign)\s*\(?)\s*=?/],
      ["jQuery.html()", /\$\([^)]*\)\s*\.\s*html\s*\(/],
      ["jQuery sink", /\.\s*(append|before|after|prepend|wrap)\s*\(/],
      ["range.createContextualFragment", /createContextualFragment\s*\(/]
    ];
    // Source tokens to look for *inside* a script that also has a sink (heuristic flow).
    var SRC_TOKENS = [
      ["location.hash", /location\s*\.\s*hash|URLSearchParams|#/],
      ["location.search", /location\s*\.\s*search|location\s*\.\s*query|URLSearchParams/],
      ["location.href", /location\s*\.\s*href|document\s*\.\s*URL|document\s*\.\s*documentURI/],
      ["document.referrer", /document\s*\.\s*referrer/],
      ["window.name", /window\s*\.\s*name/],
      ["document.cookie", /document\s*\.\s*cookie/],
      ["postMessage", /\.\s*data\b/]
    ];

    var scripts = [];
    try { scripts = Array.prototype.slice.call(document.scripts || []); } catch (e) {}
    var seenSink = {};
    for (var s = 0; s < scripts.length; s++) {
      var txt = "";
      try { txt = scripts[s].textContent || ""; } catch (e) { txt = ""; }
      if (!txt || scripts[s].src) continue; // external scripts: text not available here
      for (var k = 0; k < SINKS.length; k++) {
        var m = null;
        try { m = txt.match(SINKS[k][1]); } catch (e) { m = null; }
        if (!m) continue;
        if (!seenSink[SINKS[k][0]]) {
          seenSink[SINKS[k][0]] = true;
          var at = txt.indexOf(m[0]);
          out.sinks.push({ type: SINKS[k][0], snippet: clip(txt.slice(Math.max(0, at - 40), at + 80)) });
        }
        // any source token present in the same script => potential flow
        for (var t = 0; t < SRC_TOKENS.length; t++) {
          try {
            if (SRC_TOKENS[t][1].test(txt)) {
              out.flows.push({ source: SRC_TOKENS[t][0], sink: SINKS[k][0], script_index: s });
            }
          } catch (e) {}
        }
      }
    }
    // de-dup flows
    try {
      var seenF = {}, uf = [];
      for (var f = 0; f < out.flows.length; f++) {
        var key = out.flows[f].source + ">" + out.flows[f].sink;
        if (!seenF[key]) { seenF[key] = true; uf.push(out.flows[f]); }
      }
      out.flows = uf;
    } catch (e) {}

    // ---- postMessage handlers (text heuristic) --------------------------------------------
    try {
      var handlers = 0, missing = false;
      for (var p = 0; p < scripts.length; p++) {
        var pt = "";
        try { pt = scripts[p].textContent || ""; } catch (e) { pt = ""; }
        if (!pt) continue;
        var re = /addEventListener\s*\(\s*['"`]message['"`]|onmessage\s*=/g, mm;
        while ((mm = re.exec(pt)) !== null) {
          handlers++;
          // look at a window of text after the handler registration for an origin check
          var win = pt.slice(mm.index, mm.index + 600);
          var hasOrigin = /\.origin\b|event\s*\.\s*origin|e\s*\.\s*origin|\borigin\s*===|\borigin\s*==/.test(win);
          out.postmessage.snippets.push(clip(win.slice(0, 160)));
          if (!hasOrigin) missing = true;
        }
      }
      out.postmessage.handlers = handlers;
      out.postmessage.missing_origin_check = missing;
    } catch (e) {}

    // ---- reflection-at-load marker --------------------------------------------------------
    try {
      var h = (location.hash || "").slice(1), q = (location.search || "").slice(1);
      var marker = "";
      if (h) marker = decodeURIComponent(h).slice(0, 40);
      else if (q) { var mm2 = q.split("&")[0].split("="); marker = decodeURIComponent(mm2[1] || mm2[0] || ""); }
      if (marker && marker.length >= 3) {
        var body = "";
        try { body = document.body ? document.body.innerHTML : ""; } catch (e) { body = ""; }
        if (body && body.indexOf(marker) !== -1) {
          out.notes.push("URL value reflected into the DOM at load (" + clip(marker, 40) + ") — check for DOM XSS.");
        }
      }
    } catch (e) {}
  } catch (e) {
    try { out.notes.push("taint.js error: " + clip(e && e.message)); } catch (e2) {}
  }
  return out;
})();
