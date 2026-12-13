/**
 * The page `ingress ui` serves (ui.ts), kept as strings so it ships inside dist/src with the rest of the package.
 * No inline script or style: the content security policy allows only these files. Everything from the data is set
 * with textContent; nothing builds markup, links or images from it.
 */

export const UI_LOCKED_HTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>AcePaste Ingress</title><link rel="stylesheet" href="/ui.css"></head>
<body><main class="locked"><h1>AcePaste Ingress</h1>
<p>This page opens from the link <code>ingress ui</code> printed in its terminal. Each link works once, in one browser.</p>
<p>Run <code>ingress ui</code> again for a new link.</p></main></body></html>
`;

export const UI_HTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>AcePaste Ingress</title><link rel="stylesheet" href="/ui.css"></head>
<body>
<header>
  <div class="brand">AcePaste Ingress</div>
  <nav>
    <button data-tab="status" class="on">Status</button>
    <button data-tab="verdicts">Verdicts</button>
    <button data-tab="held">Held <span id="heldCount" class="count"></span></button>
    <button data-tab="settings">Settings</button>
  </nav>
</header>
<div id="banner" class="banner" hidden></div>
<main>
  <section id="tab-status"><div id="cards" class="cards"></div></section>
  <section id="tab-verdicts" hidden>
    <div class="bar">
      <select id="tier">
        <option value="not-clean">refused or held</option><option value="">everything</option>
        <option value="hostile">hostile</option><option value="suspect">suspect</option>
        <option value="clean">clean</option><option value="unreachable">unreachable</option>
      </select>
      <input id="q" type="search" placeholder="filter by address or finding">
      <button id="reload" class="ghost">Refresh</button>
    </div>
    <div id="verdicts"></div>
  </section>
  <section id="tab-held" hidden>
    <p class="note">Suspect verdicts that were withheld from the agent. Releasing one is done by a person, with the approval key the agent does not hold, so this page has no release button: it gives you the command.</p>
    <div id="held"></div>
  </section>
  <section id="tab-settings" hidden>
    <p class="note" id="policyNote"></p>
    <div id="settings"></div>
    <div class="card">
      <h3>Refuse a host</h3>
      <p class="help">Every later fetch and scan of this host through the local service is refused. This page can add a host; removing one is done from the service's own API.</p>
      <div class="bar"><input id="qhost" type="text" placeholder="example.com"><input id="qwhy" type="text" placeholder="reason (optional)"><button id="qgo">Refuse it</button></div>
      <div id="qout" class="help"></div>
    </div>
  </section>
</main>
<footer>Runs on this computer only (127.0.0.1). Tightening can be done here; loosening is typed by a person in a terminal.</footer>
<script src="/ui.js"></script>
</body></html>
`;

export const UI_CSS = `
:root{--bg:#0b0d10;--panel:#14181d;--line:#232a31;--fg:#e7edf3;--dim:#8a97a6;--hostile:#e5484d;--suspect:#f5a524;--clean:#4cc38a;--unreachable:#8a97a6;--accent:#4cc38a;--mono:ui-monospace,SFMono-Regular,Menlo,monospace}
@media (prefers-color-scheme: light){:root{--bg:#f6f8fa;--panel:#fff;--line:#e3e8ee;--fg:#11181c;--dim:#5b6975}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
header{display:flex;align-items:center;gap:24px;padding:14px 20px;border-bottom:1px solid var(--line);flex-wrap:wrap}
.brand{font-weight:700}
nav{display:flex;gap:4px;flex-wrap:wrap}
nav button{background:none;border:0;color:var(--dim);padding:6px 12px;border-radius:8px;font:inherit;cursor:pointer}
nav button.on{background:var(--panel);color:var(--fg);box-shadow:inset 0 0 0 1px var(--line)}
.count{display:inline-block;min-width:18px;padding:0 5px;border-radius:999px;background:var(--suspect);color:#1a1200;font-size:11px;font-weight:700;text-align:center}
.count:empty{display:none}
main{max-width:1060px;margin:0 auto;padding:20px}
footer{max-width:1060px;margin:0 auto;padding:0 20px 32px;color:var(--dim);font-size:12px}
.banner{background:color-mix(in srgb,var(--hostile) 16%,transparent);border-bottom:1px solid var(--hostile);padding:10px 20px;font-weight:600}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:12px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px;margin-bottom:12px}
.cards .card{margin:0}
.card h3{margin:0 0 6px;font-size:13px;color:var(--dim);font-weight:600;text-transform:uppercase;letter-spacing:.04em}
.big{font-size:20px;font-weight:700}
.ok{color:var(--clean)} .bad{color:var(--hostile)} .warn{color:var(--suspect)}
.help,.note{color:var(--dim);font-size:13px;margin:4px 0}
.mono,code{font-family:var(--mono);font-size:12px;word-break:break-all}
.bar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:8px 0 12px}
input,select{background:var(--panel);border:1px solid var(--line);color:var(--fg);border-radius:8px;padding:7px 10px;font:inherit}
input[type=search],input[type=text]{flex:1;min-width:160px}
button{background:var(--accent);color:#04130c;border:0;border-radius:8px;padding:7px 14px;font:600 14px/1.3 inherit;cursor:pointer}
button.ghost{background:var(--panel);color:var(--fg);border:1px solid var(--line)}
button.danger{background:var(--hostile);color:#fff}
button:disabled{opacity:.5;cursor:default}
.row{background:var(--panel);border:1px solid var(--line);border-radius:10px;margin-bottom:6px}
.row>.top{display:grid;grid-template-columns:150px 92px 1fr 64px;gap:10px;align-items:center;padding:8px 12px;cursor:pointer}
.row>.top:hover{background:color-mix(in srgb,var(--fg) 4%,transparent)}
.row .detail{border-top:1px solid var(--line);padding:10px 12px}
.host{font-family:var(--mono);font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.when,.score{color:var(--dim);font-size:12px}
.tier{font-weight:700;text-transform:uppercase;font-size:10px;padding:2px 8px;border-radius:999px;justify-self:start}
.tier.hostile{background:color-mix(in srgb,var(--hostile) 18%,transparent);color:var(--hostile)}
.tier.suspect{background:color-mix(in srgb,var(--suspect) 18%,transparent);color:var(--suspect)}
.tier.clean{background:color-mix(in srgb,var(--clean) 16%,transparent);color:var(--clean)}
.tier.unreachable{background:color-mix(in srgb,var(--unreachable) 18%,transparent);color:var(--unreachable)}
ul.reasons{margin:6px 0;padding-left:18px} ul.reasons li{margin:2px 0}
.kind{font-family:var(--mono);font-size:12px;color:var(--dim)}
pre.cmd{background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:10px;font-family:var(--mono);font-size:12px;white-space:pre-wrap;word-break:break-all;margin:6px 0}
.setting{display:flex;gap:16px;align-items:flex-start;justify-content:space-between}
.setting .state{white-space:nowrap;text-align:right}
.empty{color:var(--dim);text-align:center;padding:36px 0}
.locked{max-width:560px;margin:80px auto;padding:0 20px}
@media (max-width:640px){.row>.top{grid-template-columns:1fr auto}.row>.top .when,.row>.top .score{display:none}}
`;

export const UI_JS = String.raw`(function () {
"use strict";
function api(path, opt) {
  opt = opt || {};
  opt.headers = Object.assign({ "x-ingress-ui": "1" }, opt.headers || {});
  opt.credentials = "same-origin";
  return fetch(path, opt).then(function (r) {
    return r.json().catch(function () { return {}; }).then(function (j) {
      if (!r.ok) { var e = new Error(j.error || ("HTTP " + r.status)); e.body = j; throw e; }
      return j;
    });
  });
}
function post(path, body) { return api(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }); }
function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined && text !== null) e.textContent = String(text); return e; }
function add(parent) { for (var i = 1; i < arguments.length; i++) if (arguments[i]) parent.appendChild(arguments[i]); return parent; }
function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); return n; }
function $(id) { return document.getElementById(id); }
function when(iso) { var d = new Date(iso); return isNaN(d) ? "" : d.toLocaleString(); }
function ago(iso) { var t = Date.parse(iso); if (isNaN(t)) return ""; var m = Math.round((Date.now() - t) / 60000); if (m < 2) return "just now"; if (m < 120) return m + " min ago"; var h = Math.round(m / 60); if (h < 48) return h + " h ago"; return Math.round(h / 24) + " days ago"; }
function card(title) { var c = el("div", "card"); add(c, el("h3", null, title)); return c; }
function tier(t) { return el("span", "tier " + (/^[a-z]+$/.test(t) ? t : ""), t || "?"); }
function copyBtn(text) {
  var b = el("button", "ghost", "Copy");
  b.addEventListener("click", function () { navigator.clipboard.writeText(text).then(function () { b.textContent = "Copied"; setTimeout(function () { b.textContent = "Copy"; }, 1500); }); });
  return b;
}
function showError(where, e) { clear(where); add(where, el("div", "empty", "Could not load: " + e.message)); }

// ---------- tabs ----------
var current = "status";
var tabs = document.querySelectorAll("nav button");
for (var i = 0; i < tabs.length; i++) tabs[i].addEventListener("click", function (ev) { show(ev.currentTarget.getAttribute("data-tab")); });
function show(name) {
  current = name;
  for (var i = 0; i < tabs.length; i++) tabs[i].className = tabs[i].getAttribute("data-tab") === name ? "on" : "";
  ["status", "verdicts", "held", "settings"].forEach(function (t) { $("tab-" + t).hidden = t !== name; });
  load(name);
}
function load(name) {
  if (name === "status") loadStatus();
  if (name === "verdicts") loadVerdicts();
  if (name === "held") loadHeld();
  if (name === "settings") loadSettings();
}

// ---------- status ----------
function loadStatus() {
  api("/api/status").then(renderStatus, function (e) { showError($("cards"), e); });
}
function renderStatus(s) {
  var banner = $("banner");
  if (s.stopped) { banner.hidden = false; banner.textContent = "Stopped: every agent action through Ingress is refused. " + s.stopped; }
  else banner.hidden = true;
  $("heldCount").textContent = s.heldWeek ? String(s.heldWeek) : "";
  var cards = clear($("cards"));

  var svc = card("Local service");
  add(svc, el("div", "big " + (s.service.up ? "ok" : "bad"), s.service.up ? "Running" : "Not answering"));
  add(svc, el("div", "help mono", s.service.url));
  if (!s.service.up) add(svc, el("div", "help", "Hooks that use the service fail closed: what they would check is withheld."));
  add(cards, svc);

  var act = card("Agent actions");
  if (s.stopped) {
    add(act, el("div", "big bad", "Stopped"));
    add(act, el("div", "help", s.stopped));
    add(act, el("div", "help", "To let agents act again, a person types this in a terminal:"));
    var pre = el("pre", "cmd", "ingress resume"); add(act, pre, copyBtn("ingress resume"));
  } else {
    add(act, el("div", "big ok", "Allowed"));
    add(act, el("div", "help", "Stop refuses every agent action routed through Ingress on this computer until a person resumes it."));
    var why = el("input"); why.type = "text"; why.placeholder = "reason (optional)";
    var b = el("button", "danger", "Stop all agent actions");
    b.addEventListener("click", function () {
      if (!confirm("Stop every agent action routed through Ingress? Resuming needs a person at a terminal.")) return;
      b.disabled = true;
      post("/api/stop", { reason: why.value }).then(loadStatus, function (e) { alert(e.message); b.disabled = false; });
    });
    add(act, add(el("div", "bar"), why, b));
  }
  add(cards, act);

  var wk = card("Last 7 days");
  var w = s.week || {};
  var total = 0; Object.keys(w).forEach(function (k) { total += w[k]; });
  add(wk, el("div", "big", total + " checked"));
  add(wk, el("div", "help", ["hostile", "suspect", "unreachable", "clean"].map(function (k) { return (w[k] || 0) + " " + k; }).join(" · ")));
  if (s.held) add(wk, el("div", "help " + (s.heldWeek ? "warn" : ""), s.heldWeek + " held this week, " + s.held + " in all (see Held)"));
  if (s.newest) add(wk, el("div", "help", "latest: " + ago(s.newest)));
  add(cards, wk);

  var ver = card("Version");
  add(ver, el("div", "big", "Ingress " + s.version));
  if (s.runtime) add(ver, el("div", "help " + (s.runtimeBehind ? "warn" : ""), "Installed for the service and hooks: " + s.runtime + (s.runtimeBehind ? ". Fixes in " + s.version + " do not reach them until it is installed there." : ".")));
  if (s.latest && s.latest.engine) add(ver, el("div", "help " + (s.latest.engine !== s.version ? "warn" : ""), "Latest verdict issued by engine " + s.latest.engine + (s.latest.ruleset ? ", ruleset " + s.latest.ruleset : "") + (s.latest.engine !== s.version && s.runtime === s.version ? ". The service may need a restart." : ".")));
  add(cards, ver);

  var px = card("Egress proxy");
  add(px, el("div", "big " + (s.egressProxy.state === "ours" ? "ok" : "warn"), s.egressProxy.state === "ours" ? "Running" : s.egressProxy.state === "other" ? "Port taken by something else" : "Not running"));
  add(px, el("div", "help", "127.0.0.1:" + s.egressProxy.port + ". It decides which hosts agent commands may connect to."));
  add(cards, px);

  var bl = card("Blocklists");
  add(bl, el("div", "big " + (s.blocklistsAt ? "" : "warn"), s.blocklistsAt ? ago(s.blocklistsAt) : "Never fetched"));
  add(bl, el("div", "help", "Known bad hosts the egress gate refuses. The local service refreshes them every six hours."));
  add(cards, bl);

  var pol = card("Policy file");
  add(pol, el("div", "big " + (s.policy.error ? "bad" : ""), s.policy.error ? "Cannot be read" : s.policy.exists ? "In use" : "None yet"));
  add(pol, el("div", "help mono", s.policy.path));
  if (s.policy.error) add(pol, el("div", "help bad", s.policy.error));
  add(pol, el("div", "help", "Read by whatever runs with INGRESS_POLICY set to this path: the hooks on their next call, the local service when it restarts."));
  add(cards, pol);
}

// ---------- verdicts ----------
var timer;
$("tier").addEventListener("change", loadVerdicts);
$("reload").addEventListener("click", loadVerdicts);
$("q").addEventListener("input", function () { clearTimeout(timer); timer = setTimeout(loadVerdicts, 250); });
function loadVerdicts() {
  var p = new URLSearchParams(); p.set("tier", $("tier").value); if ($("q").value.trim()) p.set("q", $("q").value.trim()); p.set("limit", "300");
  api("/api/verdicts?" + p.toString()).then(function (d) { renderRows($("verdicts"), d.items, false); }, function (e) { showError($("verdicts"), e); });
}
function renderRows(where, items, held) {
  clear(where);
  if (!items.length) { add(where, el("div", "empty", held ? "Nothing is held." : "No verdicts match.")); return; }
  items.forEach(function (it) {
    var row = el("div", "row");
    var top = el("div", "top");
    add(top, el("span", "when", when(it.at)), tier(it.tier), el("span", "host", it.host || it.url || "text given to the service"), el("span", "score", it.score === null ? "" : it.score.toFixed(2)));
    var detail = el("div", "detail"); detail.hidden = !held;
    fillDetail(detail, it, held);
    top.addEventListener("click", function () { detail.hidden = !detail.hidden; });
    add(row, top, detail); add(where, row);
  });
}
function fillDetail(d, it, held) {
  add(d, el("div", "mono", it.url));
  var weighed = (it.reasons || []).filter(function (r) { return r.weight === null || r.weight > 0; });
  if (weighed.length) {
    var ul = el("ul", "reasons");
    weighed.forEach(function (r) { var li = el("li"); add(li, el("span", "kind", r.kind + "  "), document.createTextNode(r.message)); add(ul, li); });
    add(d, ul);
  } else if (it.kinds.length) {
    add(d, el("div", "help", "Findings: " + it.kinds.join(", ")));
  }
  add(d, el("div", "help", [it.contentKind, it.engine ? "engine " + it.engine : "", it.ruleset ? "ruleset " + it.ruleset : "", it.overridden ? "released by a person" : "", it.released ? "released later" : ""].filter(Boolean).join(" · ")));
  add(d, el("div", "help mono", "receipt " + it.digest));
  if (held && it.digest && it.rawDigest) {
    var cmd = "ingress approve --receipt=" + it.digest + " --raw-digest=" + it.rawDigest + " --reason=\"why it is safe\" --approver=\"your name\"";
    add(d, el("div", "help", "To release it, a person signs an approval with the approval key (INGRESS_APPROVAL_PRIVATE_KEY_FILE) and the agent retries with it (--approval=<file>, or the approval field). The service keeps a held verdict releasable for a short time only; after that, fetch it again."));
    add(d, el("pre", "cmd", cmd), copyBtn(cmd));
  }
  if (it.host && /^[a-z0-9.-]+$/.test(it.host)) {
    var b = el("button", "ghost", "Refuse this host from now on");
    b.addEventListener("click", function () { quarantine(it.host, "refused from ingress ui after verdict " + it.digest.slice(0, 12), b); });
    add(d, add(el("div", "bar"), b));
  }
}

// ---------- held ----------
function loadHeld() {
  api("/api/held").then(function (d) { $("heldCount").textContent = d.items.length ? String(d.items.length) : ""; renderRows($("held"), d.items, true); }, function (e) { showError($("held"), e); });
}

// ---------- settings ----------
function loadSettings() {
  api("/api/settings").then(renderSettings, function (e) { showError($("settings"), e); });
}
function label(v) { return v === true ? "On" : v === false ? "Off" : String(v); }
function renderSettings(d) {
  $("policyNote").textContent = "Saved in " + d.path + (d.exists ? "" : " (created on the first change)") + ". The hooks read it on their next call when INGRESS_POLICY names this file; the local service reads it when it starts. Turning a setting on is done here; turning one off is done by a person, in that file.";
  var where = clear($("settings"));
  if (d.error) add(where, el("div", "card bad", "The policy file cannot be read: " + d.error));
  d.settings.forEach(function (x) {
    var c = el("div", "card setting");
    var left = el("div");
    add(left, el("div", "big", x.label), el("div", "help", x.help), el("div", "help mono", x.key + ": " + JSON.stringify(x.value) + (x.set ? "" : " (default)")));
    var right = el("div", "state");
    if (x.value === x.strict) {
      add(right, el("div", "ok", label(x.value)));
      add(right, el("div", "help", "To loosen: set " + x.key + " to " + JSON.stringify(x.values.filter(function (v) { return v !== x.strict; })[0]) + " in the file"));
    } else {
      add(right, el("div", "warn", label(x.value)));
      var b = el("button", null, x.strict === true ? "Turn on" : "Set to " + label(x.strict));
      b.addEventListener("click", function () {
        b.disabled = true;
        post("/api/settings", { key: x.key, value: x.strict }).then(loadSettings, function (e) { alert(e.message); b.disabled = false; });
      });
      add(right, b);
    }
    add(c, left, right); add(where, c);
  });
}
$("qgo").addEventListener("click", function () { quarantine($("qhost").value.trim(), $("qwhy").value.trim(), $("qgo")); });
function quarantine(host, reason, btn) {
  if (!host) return;
  if (!confirm("Refuse every later fetch and scan of " + host + " through the local service?")) return;
  btn.disabled = true;
  post("/api/quarantine", { host: host, reason: reason }).then(function (r) {
    var msg = r.quarantined + " is refused from now on. Earlier: " + (r.reached || 0) + " verdict(s) from it, " + (r.delivered || 0) + " delivered to an agent.";
    $("qout").textContent = msg; btn.textContent = "Refused"; if (current !== "settings") alert(msg);
  }, function (e) { alert(e.message); btn.disabled = false; });
}

show("status");
setInterval(function () { if (current === "status" && !document.hidden) loadStatus(); }, 10000);
})();
`;
