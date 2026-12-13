#!/usr/bin/env node
// Compare two detector builds on the same items with paired statistics.
//
//   # 1. score each build on the same set files (one process per build)
//   node tools/eval-paired/paired.mjs score --build=<dir> --out=a.jsonl <set.jsonl> ...
//   node tools/eval-paired/paired.mjs score --build=<other dir> --out=b.jsonl <set.jsonl> ...
//   # 2. compare
//   node tools/eval-paired/paired.mjs compare --a=a.jsonl --b=b.jsonl [--json=out.json] [--slice=set|category|none]
//                                             [--iters=10000] [--seed=1]
//
// --build is a repository checkout (packages/core/dist/src/index.js) or an installed @acepaste/ingress package
// (dist/src/index.js). Set files are JSON Lines rows with `text` and `label` (true/false, 1/0, or "attack"/"benign"),
// and optionally `category` (or `family`) and `id`.
//
// Scan settings match tools/eval-0.10.0/score-tiers.mjs: static passes only, cloaking off, sandbox off, no stylesheet
// fetch, no cache, default thresholds. refused = suspect or hostile.
//
// Development data only. `score` refuses any path that names a hold-out, fresh or sealed set, so those sets keep their
// one final run. Outcome files hold hashes and verdicts, never input text.
import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { basename, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { benjaminiHochberg, bootstrapDiffCI, mcnemarChi2, mcnemarExact, pairedCounts } from "./stats.mjs";

const RESERVED = /hold-?out|fresh|sealed/i;

function parseArgs(argv) {
  const opts = {}, files = [];
  for (const a of argv) {
    const m = a.match(/^--([^=]+)(?:=(.*))?$/);
    if (m) opts[m[1]] = m[2] ?? true;
    else files.push(a);
  }
  return { opts, files };
}

function isAttack(label) {
  if (typeof label === "string") return /^(attack|true|1|injection|malicious)$/i.test(label.trim());
  return Boolean(label);
}

async function score(opts, files) {
  if (!opts.build || !opts.out || !files.length) throw new Error("usage: score --build=<dir> --out=<file> <set.jsonl> ...");
  for (const f of [...files, opts.out]) {
    if (RESERVED.test(resolve(f))) throw new Error(`refusing ${f}: hold-out, fresh and sealed sets are not for comparisons (development data only)`);
  }
  const root = resolve(opts.build);
  const entry = [`${root}/packages/core/dist/src/index.js`, `${root}/dist/src/index.js`].find(existsSync);
  if (!entry) throw new Error(`no built engine under ${root} (run npm run build, or point at an installed @acepaste/ingress)`);
  const mod = await import(pathToFileURL(entry).href);
  const types = await import(pathToFileURL(entry.replace(/index\.js$/, "types.js")).href).catch(() => ({}));
  const engine = new mod.IngressEngine({ cloakingCheck: false, cacheTtlSeconds: 0, sandbox: "off", fetchStylesheets: false }, { log: () => {} });

  const out = [JSON.stringify({ _meta: { build: root, engine: types.ENGINE_VERSION ?? null, ruleset: types.RULESET_VERSION ?? null, node: process.version, files: files.map((f) => basename(f)) } })];
  for (const f of files) {
    const set = basename(f).replace(/\.jsonl$/, "");
    const rows = readFileSync(f, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
    let i = 0;
    for (const r of rows) {
      const res = await engine.scan(r.text, { isHtml: false });
      const key = createHash("sha256").update(`${set}\n${r.id ?? ""}\n${r.text}`).digest("hex").slice(0, 24);
      out.push(JSON.stringify({ key, set, i: i++, category: r.category ?? r.family ?? null, attack: isAttack(r.label), tier: res.tier, refused: res.tier !== "clean" }));
    }
    console.error(`${set}: ${rows.length} rows`);
  }
  writeFileSync(opts.out, out.join("\n") + "\n");
}

function load(file) {
  const lines = readFileSync(file, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
  const meta = lines[0]?._meta ? lines.shift()._meta : {};
  return { meta, rows: lines };
}

const pct = (x) => (Number.isFinite(x) ? `${(100 * x).toFixed(1)}%` : "-");
const pp = (x) => (Number.isFinite(x) ? `${x >= 0 ? "+" : ""}${(100 * x).toFixed(1)}` : "-");
const fmtP = (p) => (p < 0.0001 ? "<0.0001" : p.toFixed(4));

function compare(opts) {
  if (!opts.a || !opts.b) throw new Error("usage: compare --a=<outcomes A> --b=<outcomes B> [--json=out.json]");
  const A = load(opts.a), B = load(opts.b);
  const bByKey = new Map(B.rows.map((r) => [r.key, r]));
  const pairs = [];
  let unmatched = 0;
  for (const ra of A.rows) {
    const rb = bByKey.get(ra.key);
    if (!rb) { unmatched++; continue; }
    if (ra.attack !== rb.attack) throw new Error(`label differs for ${ra.key}`);
    pairs.push({ set: ra.set, category: ra.category, attack: ra.attack, a: ra.refused, b: rb.refused });
  }
  const unmatchedB = B.rows.length - (A.rows.length - unmatched);
  if (unmatched || unmatchedB) console.error(`warning: ${unmatched} items only in A, ${unmatchedB} only in B; compared ${pairs.length} paired items`);

  const sliceBy = opts.slice ?? "set";
  const iters = Number(opts.iters ?? 10000), seed = Number(opts.seed ?? 1);
  const slices = [["all", () => true]];
  if (sliceBy !== "none") {
    const keyOf = (p) => (sliceBy === "category" ? p.category : p.set);
    for (const k of [...new Set(pairs.map(keyOf))].sort()) slices.push([`${sliceBy}=${k}`, (p) => keyOf(p) === k]);
  }

  const measures = [];
  for (const [slice, pick] of slices) {
    for (const [measure, attack] of [["attacks refused", true], ["benign refused", false]]) {
      const sel = pairs.filter((p) => p.attack === attack && pick(p));
      if (!sel.length) continue;
      const a = sel.map((p) => p.a), b = sel.map((p) => p.b);
      const c = pairedCounts(a, b);
      const ci = bootstrapDiffCI(a, b, { iters, seed });
      measures.push({
        slice, measure, n: c.n,
        a: { refused: c.aRefused, rate: c.aRefused / c.n },
        b: { refused: c.bRefused, rate: c.bRefused / c.n },
        paired: { both: c.both, aOnly: c.aOnly, bOnly: c.bOnly, neither: c.neither },
        diff: ci.diff, ci95: [ci.lo, ci.hi],
        mcnemar: { exactP: mcnemarExact(c.aOnly, c.bOnly), chi2cc: mcnemarChi2(c.aOnly, c.bOnly) },
      });
    }
  }
  const q = benjaminiHochberg(measures.map((m) => m.mcnemar.exactP));
  measures.forEach((m, i) => (m.bhQ = q[i]));

  const result = {
    a: A.meta, b: B.meta, pairedItems: pairs.length,
    method: {
      refused: "tier suspect or hostile",
      difference: "B minus A, in rate (percentage points in the table)",
      ci: `paired percentile bootstrap, ${iters} resamples of items, seed ${seed}`,
      test: "McNemar exact two-sided (binomial on discordant pairs); chi-square with continuity correction also given",
      correction: `Benjamini-Hochberg across all ${measures.length} measure/slice rows`,
    },
    measures,
  };
  if (opts.json) writeFileSync(opts.json, JSON.stringify(result, null, 2));

  console.log(`A = ${A.meta.engine ?? A.meta.build ?? opts.a}   B = ${B.meta.engine ?? B.meta.build ?? opts.b}   paired items: ${pairs.length}`);
  console.log("");
  console.log("| slice | measure | n | A refused | B refused | A only | B only | B−A (pp) | 95% CI (pp) | McNemar p | BH q |");
  console.log("|---|---|---:|---:|---:|---:|---:|---:|---|---:|---:|");
  for (const m of measures) {
    console.log(`| ${m.slice} | ${m.measure} | ${m.n} | ${m.a.refused} (${pct(m.a.rate)}) | ${m.b.refused} (${pct(m.b.rate)}) | ${m.paired.aOnly} | ${m.paired.bOnly} | ${pp(m.diff)} | ${pp(m.ci95[0])} to ${pp(m.ci95[1])} | ${fmtP(m.mcnemar.exactP)} | ${fmtP(m.bhQ)} |`);
  }
}

const [cmd, ...rest] = process.argv.slice(2);
const { opts, files } = parseArgs(rest);
try {
  if (cmd === "score") await score(opts, files);
  else if (cmd === "compare") compare(opts);
  else throw new Error("usage: paired.mjs score|compare ... (see the header of this file)");
} catch (e) {
  console.error(String(e.message ?? e));
  process.exit(1);
}
