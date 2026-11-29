#!/usr/bin/env node
// HTTP service under concurrent clients: POST /v1/scan of the 96 real-page snapshots (page URL as source, isHtml),
// default sandbox (escalate), C clients; then a stall test (a small request sent while a 3 MB page is being scanned).
//   node tools/perf/http-bench.mjs --server <dir with dist/server.js> --name <label> [--snapshots <dir>] --out <file.json>
import { spawn } from "node:child_process";
import { readFileSync, writeFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
const args = process.argv.slice(2);
const opt = (k, d) => { const i = args.indexOf(`--${k}`); return i >= 0 ? args[i + 1] : d; };
const dir = opt("server"), name = opt("name"), out = opt("out");
const PORT = 18000 + Math.floor(Math.random() * 1000);
const SNAPS = opt("snapshots", new URL("../pages/snapshots", import.meta.url).pathname);
const rows = readFileSync(join(SNAPS, "manifest.jsonl"), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)).filter((r) => r.ok);
const pages = rows.map((r) => ({ url: r.url, html: readFileSync(join(SNAPS, r.file), "utf8") }));
const srv = spawn(process.execPath, [join(dir, "dist/server.js")], { env: { ...process.env, PORT: String(PORT), HOST: "127.0.0.1", INGRESS_LOG: "/dev/null" }, stdio: ["ignore", "ignore", "ignore"] });
const base = `http://127.0.0.1:${PORT}`;
for (let i = 0; i < 100; i++) { try { const r = await fetch(`${base}/healthz`); if (r.ok) break; } catch {} await new Promise((r) => setTimeout(r, 100)); }
const PAGE_KB = 4;
function treeRss(root) {
  const kids = new Map(); const rss = new Map();
  for (const n of readdirSync("/proc")) { if (!/^\d+$/.test(n)) continue; try { const st = readFileSync(`/proc/${n}/stat`, "utf8"); const f = st.slice(st.lastIndexOf(")") + 2).split(" "); rss.set(Number(n), Number(f[21]) * PAGE_KB); const pp = Number(f[1]); if (!kids.has(pp)) kids.set(pp, []); kids.get(pp).push(Number(n)); } catch {} }
  let tot = 0; const st = [root]; while (st.length) { const p = st.pop(); tot += rss.get(p) ?? 0; for (const c of kids.get(p) ?? []) st.push(c); } return tot / 1024;
}
let peak = 0; const timer = setInterval(() => { peak = Math.max(peak, treeRss(srv.pid)); }, 100);
const scan = async (p) => { const s = performance.now(); const r = await fetch(`${base}/v1/scan`, { method: "POST", headers: { "content-type": "application/json", host: `127.0.0.1:${PORT}` }, body: JSON.stringify({ content: p.html, source: p.url, isHtml: true }) }); const j = await r.json(); return { ms: performance.now() - s, tier: j.tier ?? `http${r.status}` }; };
const q = (a, p) => { const s = [...a].sort((x, y) => x - y); return Math.round(s[Math.min(s.length - 1, Math.ceil(p * s.length) - 1)]); };
const result = { name, runs: [] };
await scan(pages[0]); // warm
for (const c of [1, 4]) {
  const ms = []; const tiers = {}; let i = 0; const t0 = performance.now();
  await Promise.all(Array.from({ length: c }, async () => { while (i < pages.length) { const p = pages[i++]; const r = await scan(p); ms.push(r.ms); tiers[r.tier] = (tiers[r.tier] ?? 0) + 1; } }));
  const wall = (performance.now() - t0) / 1000;
  result.runs.push({ clients: c, median: q(ms, 0.5), p95: q(ms, 0.95), p99: q(ms, 0.99), wall_s: +wall.toFixed(1), req_per_min: +(pages.length / wall * 60).toFixed(1), tiers });
  console.log(JSON.stringify(result.runs.at(-1)));
}
// stall test: small page sent 200 ms after a 3 MB page started
const big = pages.reduce((a, b) => (b.html.length > a.html.length ? b : a));
const small = pages.find((p) => p.url.includes("iana.org")) ?? pages.reduce((a, b) => (b.html.length < a.html.length ? b : a));
const alone = []; for (let k = 0; k < 3; k++) alone.push((await scan(small)).ms);
const stalled = [];
for (let k = 0; k < 3; k++) { const bp = scan(big); await new Promise((r) => setTimeout(r, 200)); stalled.push((await scan(small)).ms); await bp; }
result.stall = { big: big.url, big_kb: Math.round(big.html.length / 1024), small: small.url, small_alone_ms: alone.map(Math.round), small_during_big_ms: stalled.map(Math.round) };
console.log(JSON.stringify(result.stall));
clearInterval(timer);
result.peak_rss_tree_mb = Math.round(peak);
srv.kill("SIGTERM");
if (out) writeFileSync(out, JSON.stringify(result));
console.log(JSON.stringify({ peak_rss_tree_mb: result.peak_rss_tree_mb }));
setTimeout(() => process.exit(0), 500);
