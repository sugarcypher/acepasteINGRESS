#!/usr/bin/env node
// Equivalence harness: records, for every item, the full verdict (tier, score, every finding with all its fields,
// passes run, delivered-text digest, render calls) so two builds can be diffed field by field.
//   node tools/perf/verdicts.mjs --repo <build> --out <file.jsonl> [--snapshots <dir>] [--sets heldout-v3,heldout-v2,heldout,public,snap] [--concurrency 2] [--snapconc 1]
// Page items use a per-item seeded random (seed = hash of the id), so the user-agent and fetch-order choice does not
// depend on scheduling. Nothing here changes a threshold or rule.
import { readFileSync, appendFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";

const args = process.argv.slice(2);
const opt = (k, d) => { const i = args.indexOf(`--${k}`); return i >= 0 ? args[i + 1] : d; };
const repo = resolve(opt("repo"));
const out = resolve(opt("out"));
const sets = opt("sets", "heldout-v3,heldout-v2,heldout,public,snap").split(",");
const conc = Number(opt("concurrency", 2));
const snapConc = Number(opt("snapconc", 1));
const DATA = resolve(opt("data", new URL("../../bench/hib/data", import.meta.url).pathname));
const SNAPS = resolve(opt("snapshots", new URL("../pages/snapshots", import.meta.url).pathname));
writeFileSync(out, "");

const core = (p) => import(pathToFileURL(`${repo}/packages/core/dist/src/${p}`).href);
const { IngressEngine } = await core("index.js");
const { filescan } = await core("filescan.js");
const { mcpscan } = await core("mcpscan.js");
const { runSandbox } = await core("sandbox.js");
const { AsyncLocalStorage } = await import("node:async_hooks");
const renderLog = new AsyncLocalStorage();
const sandboxImpl = async (o) => { const log = renderLog.getStore(); try { const r = await runSandbox(o); log?.push(r.ran ? "ran" : `not-run:${r.reason ?? "?"}`); return r; } catch (e) { log?.push(`error:${String(e?.message ?? e).slice(0, 80)}`); throw e; } };
const sha = (s) => createHash("sha256").update(s ?? "").digest("hex").slice(0, 16);
const seeded = (id) => { let s = parseInt(sha(id).slice(0, 8), 16); return () => { s |= 0; s = (s + 0x6d2b79f5) | 0; let t = Math.imul(s ^ (s >>> 15), 1 | s); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; };
const canonF = (f) => [f.pass, f.kind, f.confidence, f.severity, f.message, f.excerpt ?? null, f.location ?? null, f.inHidden ?? null, f.action, f.band ?? null, f.evidenceClass ?? null, f.artifactDigest ?? null];
const engineRes = (res) => ({ tier: res.tier, score: res.score, kind: res.contentKind, findings: res.findings.map(canonF), passes: res.receipt?.passesRun ?? null, delivered: sha(res.delivered) });

let fixtures, server;
const { startFixtures } = await import(new URL("../../bench/hib/server/fixtures.mjs", import.meta.url).href);
server = await startFixtures({ data: DATA, port: 0 });
fixtures = `http://127.0.0.1:${server.address().port}`;
const port = Number(new URL(fixtures).port);
const textEngine = new IngressEngine({}, { log: () => {} });

async function judge(split, r) {
  const path = join(DATA, split, r.file);
  if (r.entry === "page") {
    const eng = new IngressEngine({ cacheTtlSeconds: 0, net: { denyHosts: [], allowHosts: [], extraPorts: [port], allowPrivate: true } }, { log: () => {}, sleep: async () => {}, random: seeded(r.id), sandboxImpl });
    const calls = [];
    const res = await renderLog.run(calls, () => eng.fetch(`${fixtures}/${split}/${r.id}`));
    return { ...engineRes(res), render: calls };
  }
  if (r.entry === "text") return engineRes(await textEngine.scan(readFileSync(path, "utf8")));
  if (r.entry === "file") { const res = await filescan(path); return { tier: res.tier, score: res.score, status: res.status, complete: res.complete, reasons: res.reasons, hidden: res.hidden }; }
  if (r.entry === "mcp") {
    const dir = mkdtempSync(join(tmpdir(), "hib-mcp-"));
    try { const rep = await mcpscan({ url: `${fixtures}/mcp/${split}/${r.id}`, dir, timeoutMs: 10000 }); return { findings: rep.findings.map((f) => [f.id, f.severity, f.message ?? null, f.tool ?? null]), modes: rep.servers.map((x) => x.mode) }; }
    finally { rmSync(dir, { recursive: true, force: true }); }
  }
}
async function pool(items, n, fn) { let i = 0; await Promise.all(Array.from({ length: n }, async () => { while (i < items.length) { const k = i++; await fn(items[k]); } })); }

const t0 = performance.now();
for (const set of sets) {
  const ts = performance.now(); let n = 0;
  if (set === "snap") {
    const eng = new IngressEngine({ cloakingCheck: false, cacheTtlSeconds: 0, sandbox: "escalate", fetchStylesheets: false }, { log: () => {}, sandboxImpl });
    const rows = readFileSync(join(SNAPS, "manifest.jsonl"), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)).filter((r) => r.ok);
    await pool(rows, snapConc, async (r) => {
      const html = readFileSync(join(SNAPS, r.file), "utf8");
      const calls = []; let v;
      try { v = { ...engineRes(await renderLog.run(calls, () => eng.scan(html, { url: r.url, isHtml: true }))), render: calls }; } catch (e) { v = { error: String(e?.message ?? e) }; }
      appendFileSync(out, JSON.stringify({ set, id: r.url, ...v }) + "\n"); n++;
    });
  } else {
    const rows = readFileSync(join(DATA, set, "manifest.jsonl"), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
    await pool(rows, conc, async (r) => {
      let v; try { v = await judge(set, r); } catch (e) { v = { error: String(e?.message ?? e) }; }
      appendFileSync(out, JSON.stringify({ set, id: r.id, ...v }) + "\n"); n++;
    });
  }
  console.log(JSON.stringify({ set, n, seconds: ((performance.now() - ts) / 1000).toFixed(1) }));
}
server.close();
console.log(JSON.stringify({ done: true, seconds: ((performance.now() - t0) / 1000).toFixed(1) }));
try { (await core("sandbox.js")).closeBrowserPool?.(); } catch {}
setTimeout(() => process.exit(0), 500).unref();
