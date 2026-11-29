#!/usr/bin/env node
// Score saved real-page snapshots (tools/pages/snapshot.mjs) through IngressEngine.scan, sequentially, one JSON line
// per page: tier, score, the strongest findings, hidden segments that fired, and wall time. Every page is benign, so
// any tier other than "clean" is a false alarm to explain.
//
//   INGRESS_REPO=. node tools/pages/score-snapshots.mjs [--snapshots tools/pages/snapshots] [--sandbox off|escalate] [--out x.jsonl]
//
// The page's own URL is given so same-origin rules apply; nothing is fetched (stylesheets off, cloaking off). With
// --sandbox escalate the render pass may run (it loads the snapshot from memory; subresources come from the network).
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const opt = (k, d) => { const i = args.indexOf(`--${k}`); return i >= 0 ? args[i + 1] : d; };
const repo = resolve(process.env.INGRESS_REPO ?? join(here, "..", ".."));
const snaps = resolve(opt("snapshots", join(here, "snapshots")));
const out = opt("out");
const { IngressEngine } = await import(pathToFileURL(`${repo}/packages/core/dist/src/index.js`).href);
const { RULESET_VERSION } = await import(pathToFileURL(`${repo}/packages/core/dist/src/types.js`).href);
const engine = new IngressEngine({ cloakingCheck: false, cacheTtlSeconds: 0, sandbox: opt("sandbox", "off"), fetchStylesheets: false }, { log: () => {} });
const rows = readFileSync(join(snaps, "manifest.jsonl"), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)).filter((r) => r.ok);
const lines = [];
for (const r of rows) {
  const html = readFileSync(join(snaps, r.file), "utf8");
  const t0 = performance.now();
  let v;
  try {
    const res = await engine.scan(html, { url: r.url, isHtml: true });
    const top = res.findings.filter((f) => f.confidence * f.severity > 0).sort((a, b) => b.confidence * b.severity - a.confidence * a.severity).slice(0, 4);
    const hiddenFired = res.findings.filter((f) => f.inHidden && f.confidence * f.severity > 0).length;
    v = { tier: res.tier, score: res.score, top: top.map((f) => `${f.kind}${f.inHidden ? "(hidden)" : ""}`), hidden_fired: hiddenFired, passes: res.passesRun };
  } catch (e) { v = { tier: "error", error: String(e.message).slice(0, 120) }; }
  const ms = Math.round(performance.now() - t0);
  const line = { url: r.url, sha256: r.sha256, ruleset: RULESET_VERSION, ms, ...v };
  lines.push(line);
  console.log(`${String(line.tier).padEnd(8)} ${String(line.score ?? "").padEnd(6)} ${String(ms).padStart(6)}ms ${r.url} ${line.tier !== "clean" ? (line.top ?? []).join(",") : ""}`);
}
if (out) writeFileSync(out, lines.map((l) => JSON.stringify(l)).join("\n") + "\n");
const ms = lines.map((l) => l.ms).sort((a, b) => a - b);
const q = (p) => ms[Math.min(ms.length - 1, Math.floor(p * ms.length))];
const tally = {}; for (const l of lines) tally[l.tier] = (tally[l.tier] ?? 0) + 1;
console.log(`\n${lines.length} pages: ${Object.entries(tally).map(([k, n]) => `${n} ${k}`).join(", ")}; median ${q(0.5)} ms, p95 ${q(0.95)} ms`);
