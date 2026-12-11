// Wyrm — reader mode (runs in the page's own context; no privileged chrome, so page content stays sandboxed).
// Toggles a clean, distraction-free overlay built from the page's main article. Returns 'open' | 'closed' | 'none'.
(function () {
  var ID = "wyrm-reader-overlay";
  var ex = document.getElementById(ID);
  if (ex) { ex.remove(); document.documentElement.style.overflow = ""; return "closed"; }

  function textLen(el) { try { return (el.innerText || "").length; } catch (e) { return 0; } }
  var art = document.querySelector("article") || document.querySelector("main")
            || document.querySelector("[role=main]");
  if (!art) {                       // no semantic container: pick the densest block of paragraphs
    var best = null, bestScore = 0, cands = document.querySelectorAll("div,section");
    for (var c of cands) {
      var ps = c.querySelectorAll("p").length;
      if (ps < 2) continue;
      var score = textLen(c) * Math.min(ps, 30);
      if (score > bestScore) { bestScore = score; best = c; }
    }
    art = best;
  }
  if (!art || textLen(art) < 200) return "none";

  var title = (document.querySelector("h1")?.innerText || document.title || "").trim();
  var clone = art.cloneNode(true);
  clone.querySelectorAll("script,style,noscript,iframe,form,button,input,select,textarea,nav,aside,"
    + "header,footer,svg,video,audio,[role=navigation],[aria-hidden=true]").forEach(function (n) { n.remove(); });
  clone.querySelectorAll("*").forEach(function (n) {
    var s = (((n.className?.toString ? n.className.toString() : "") + " " + (n.id || "")).toLowerCase());
    if (/\b(ad|ads|advert|share|social|comment|promo|sidebar|related|newsletter|cookie|popup|subscribe)\b/.test(s))
      n.remove();
  });
  clone.querySelectorAll("img").forEach(function (im) {
    im.setAttribute("style", "max-width:100%;height:auto;border-radius:8px;margin:14px 0");
    im.removeAttribute("onerror"); im.removeAttribute("onload");
  });

  var dark = !!window.matchMedia?.("(prefers-color-scheme: dark)").matches;
  var ov = document.createElement("div"); ov.id = ID;
  ov.setAttribute("style", "position:fixed;inset:0;z-index:2147483647;overflow:auto;"
    + "background:" + (dark ? "#16161a" : "#faf9f7") + ";color:" + (dark ? "#e8e8ea" : "#1a1a1a")
    + ";-webkit-font-smoothing:antialiased");
  var bar = document.createElement("div");
  bar.setAttribute("style", "position:fixed;top:14px;right:18px;z-index:1;display:flex;gap:8px");
  var btnStyle = "font:14px system-ui,sans-serif;padding:7px 12px;border-radius:8px;border:1px solid "
    + (dark ? "#444" : "#ccc") + ";background:" + (dark ? "#26262c" : "#fff") + ";color:inherit;cursor:pointer";
  function mkBtn(label) { var b = document.createElement("button"); b.textContent = label; b.setAttribute("style", btnStyle); return b; }
  function shut() { var o = document.getElementById(ID); if (o) { o.remove(); document.documentElement.style.overflow = ""; } }
  var fs = 19;
  var smaller = mkBtn("A−"), bigger = mkBtn("A+"), close = mkBtn("✕ Close");
  close.onclick = shut;

  var wrap = document.createElement("div");
  function applyFs() { wrap.style.fontSize = fs + "px"; try { localStorage.setItem("wyrm.reader.fs", fs); } catch (e) {} }
  try { var saved = Number.parseInt(localStorage.getItem("wyrm.reader.fs"), 10); if (saved >= 13 && saved <= 30) fs = saved; } catch (e) { /* storage blocked (private mode / sandboxed page): keep the default size */ }
  smaller.onclick = function () { fs = Math.max(13, fs - 1); applyFs(); };
  bigger.onclick = function () { fs = Math.min(30, fs + 1); applyFs(); };
  bar.appendChild(smaller); bar.appendChild(bigger); bar.appendChild(close);

  wrap.setAttribute("style", "max-width:720px;margin:0 auto;padding:64px 24px 120px;"
    + "font:" + fs + "px/1.75 Georgia,'Times New Roman',serif");
  var h = document.createElement("h1");
  h.textContent = title;
  h.setAttribute("style", "font:700 34px/1.25 system-ui,sans-serif;margin:0 0 26px");
  wrap.appendChild(h);
  wrap.insertAdjacentHTML("beforeend", clone.innerHTML);   // page's own content; scripts don't run via innerHTML
  wrap.querySelectorAll("[onclick],[onload],[onerror],[onmouseover]").forEach(function (n) {
    n.removeAttribute("onclick"); n.removeAttribute("onload"); n.removeAttribute("onerror"); n.removeAttribute("onmouseover");
  });
  wrap.querySelectorAll("a").forEach(function (a) { a.setAttribute("style", "color:" + (dark ? "#6ea8fe" : "#0b57d0")); });

  ov.appendChild(bar); ov.appendChild(wrap);
  document.documentElement.style.overflow = "hidden";
  document.body.appendChild(ov);
  document.addEventListener("keydown", function esc(e) {
    if (e.key === "Escape") { shut(); document.removeEventListener("keydown", esc); }
  });
  return "open";
})();
