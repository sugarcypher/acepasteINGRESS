#!/usr/bin/env node
// Latency on the saved real-page snapshots, as tools/pages/score-snapshots.mjs scans them (IngressEngine.scan with the
// page URL, cloaking off, stylesheets off), with N pages in flight. Samples the RSS of this process and every child
// (headless Chromium) every 100 ms.
//   node tools/perf/lat.mjs --repo <build> --mode escalate|off --conc 1|4 [--snapshots <dir>] --out <file.json>
import { readFileSync, writeFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
const args = process.argv.slice(2);
const opt = (k, d) => { const i = args.indexOf(`--${k}`); return i >= 0 ? args[i + 1] : d; };
const repo = resolve(opt("repo")), mode = opt("mode", "escalate"), conc = Number(opt("conc", 1)), out = opt("out");
const SNAPS = resolve(opt("snapshots", new URL("../pages/snapshots", import.meta.url).pathname));
const { IngressEngine } = await import(pathToFileURL(`${repo}/packages/core/dist/src/index.js`).href);
const engine = new IngressEngine({ cloakingCheck: false, cacheTtlSeconds: 0, sandbox: mode, fetchStylesheets: false }, { log: () => {} });
const rows = readFileSync(join(SNAPS, "manifest.jsonl"), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)).filter((r) => r.ok);
const pages = rows.map((r) => ({ url: r.url, html: readFileSync(join(SNAPS, r.file), "utf8") }));

// RSS of this process and every child (headless Chromium), sampled every 100 ms on a worker thread, so a long
// synchronous pass on the main thread does not hide its own peak
import { Worker } from "node:worker_threads";
const sampler = new Worker(`
const { parentPort, workerData } = require("node:worker_threads");
const fs = require("node:fs");
let peak = 0, sum = 0, n = 0;
function tree() {
  const kids = new Map(), rss = new Map();
  for (const d of fs.readdirSync("/proc")) { if (!/^\\d+$/.test(d)) continue; try { const st = fs.readFileSync("/proc/" + d + "/stat", "utf8"); const f = st.slice(st.lastIndexOf(")") + 2).split(" "); rss.set(+d, +f[21] * 4); const pp = +f[1]; if (!kids.has(pp)) kids.set(pp, []); kids.get(pp).push(+d); } catch {} }
  let t = 0; const s = [workerData]; while (s.length) { const p = s.pop(); t += rss.get(p) || 0; for (const c of kids.get(p) || []) s.push(c); } return t / 1024;
}
const iv = setInterval(() => { const t = tree(); peak = Math.max(peak, t); sum += t; n++; }, 100);
parentPort.on("message", () => { clearInterval(iv); parentPort.postMessage({ peak, mean: n ? sum / n : 0 }); });
`, { eval: true, execArgv: [], workerData: process.pid });
let peakSelf = 0;
const selfTimer = setInterval(() => { peakSelf = Math.max(peakSelf, process.memoryUsage().rss / 1048576); }, 100);
const ms = new Array(pages.length); const tiers = new Array(pages.length);
let i = 0; const t0 = performance.now();
await Promise.all(Array.from({ length: conc }, async () => {
  while (i < pages.length) {
    const k = i++; const p = pages[k]; const s = performance.now();
    try { const r = await engine.scan(p.html, { url: p.url, isHtml: true }); tiers[k] = r.tier; } catch (e) { tiers[k] = "error"; }
    ms[k] = performance.now() - s;
    // let the RSS sampler run (a scan with no I/O never yields to timers); same for every build, outside the timing
    await new Promise((r) => setImmediate(r));
  }
}));
const wall = performance.now() - t0;
clearInterval(selfTimer);
const mem = await new Promise((r) => { sampler.once("message", r); sampler.postMessage("stop"); });
await sampler.terminate();
const sorted = [...ms].sort((a, b) => a - b);
const q = (p) => sorted[Math.min(sorted.length - 1, Math.ceil(p * sorted.length) - 1)];
const res = { repo, mode, conc, pages: pages.length, median: Math.round(q(0.5)), p95: Math.round(q(0.95)), p99: Math.round(q(0.99)), max: Math.round(sorted.at(-1)), wall_s: +(wall / 1000).toFixed(1), pages_per_min: +(pages.length / (wall / 60000)).toFixed(1), peak_rss_tree_mb: Math.round(mem.peak), mean_rss_tree_mb: Math.round(mem.mean), tiers: tiers.reduce((a, t) => ((a[t] = (a[t] ?? 0) + 1), a), {}), ms: ms.map(Math.round), urls: pages.map((p) => p.url) };
try { const m = await import(pathToFileURL(`${repo}/packages/core/dist/src/engine.js`).href); if (m.postPassStats) res.postPassStats = m.postPassStats; } catch {}
if (out) writeFileSync(out, JSON.stringify(res));
const { ms: _m, urls: _u, ...brief } = res;
console.log(JSON.stringify(brief));
try { (await import(pathToFileURL(`${repo}/packages/core/dist/src/sandbox.js`).href)).closeBrowserPool?.(); } catch {}
setTimeout(() => process.exit(0), 300).unref();
