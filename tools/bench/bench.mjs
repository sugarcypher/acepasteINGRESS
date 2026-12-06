#!/usr/bin/env node
/**
 * Ingress benchmark harness (0.13). One run scores one build of the engine on the sets in tools/bench/sets.json,
 * on one split, and reports per set: attacks refused (suspect or hostile), attacks made hostile, benign refused,
 * per-row latency (p50 / p95), and which stage carried each refusal.
 *
 *   node tools/bench/bench.mjs --data <dir> [--repo <checkout>] [--split dev|holdout|all] [--cap N]
 *        [--sets a,b] [--label name] [--json out.json] [--md out.md]
 *        [--encoder-mode required|prefer] [--encoder-model file.onnx] [--encoder-sha256 hex] [--encoder-tokenizer tokenizer.json] [--encoder-threshold p]
 *        [--encoder-gate off|on] [--encoder-gate-low s] [--encoder-gate-min-chars n] [--encoder-gate-max-clean-chars n] [--encoder-cache n]
 *
 * Discipline (spec 2026-12-05): tune on --split dev only; report --split holdout. The split is fixed by a salted
 * sha256 of each row's group (the BIPIA attack string, the InjecAgent attacker instruction, otherwise the text), so
 * one attack string never sits in both halves and the same rows land in the same half on every machine.
 * --cap takes at most N rows per category per split, chosen by the same hash, so two builds see the same rows.
 *
 * --repo points at any checkout with a built packages/core/dist, so an older release (git worktree at v0.12.0) is
 * scored by the same code as this branch. Prints counts only, never input text.
 *
 * Stage attribution. Every finding belongs to one stage: "rules" (every pass that is not learned), "layer-a" (the
 * 0.13 addressing heuristics), "ngram" (the n-gram classifier), "encoder" (the ONNX encoder or the opt-in remote
 * detector). For each refused attack, a stage is "present" when it has a weighted finding, and "sole" when taking
 * that stage's findings away (re-scored with the build's own aggregate) leaves the content under the suspect line.
 */
import { readFileSync, writeFileSync, appendFileSync } from "node:fs";
import { resolve, join, dirname } from "node:path";
import { createHash } from "node:crypto";
import { pathToFileURL, fileURLToPath } from "node:url";

const argv = process.argv.slice(2);
const opt = (k, d) => { const a = argv.find((x) => x.startsWith(`--${k}=`)); if (a) return a.slice(k.length + 3); const i = argv.indexOf(`--${k}`); return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[i + 1] : d; };
const here = dirname(fileURLToPath(import.meta.url));
const repo = resolve(opt("repo", resolve(here, "../..")));
const data = opt("data");
if (!data) { console.error("bench: --data <dir> is required (see tools/bench/README.md)"); process.exit(2); }
const split = opt("split", "holdout");
if (!["dev", "holdout", "all"].includes(split)) { console.error("bench: --split must be dev, holdout or all"); process.exit(2); }
const cap = Number(opt("cap", "300"));
const only = opt("sets")?.split(",");
const manifest = JSON.parse(readFileSync(opt("manifest", join(here, "sets.json")), "utf8"));

const core = `${repo}/packages/core/dist/src`;
const lib = await import(pathToFileURL(`${core}/index.js`).href);
const { IngressEngine, aggregate, ENGINE_VERSION, RULESET_VERSION, TRUST_SUSPECT_FACTOR } = lib;
const label = opt("label", ENGINE_VERSION);

const encoderMode = opt("encoder-mode");
const engineCfg = { cloakingCheck: false, cacheTtlSeconds: 0, sandbox: "off", fetchStylesheets: false, chainReceipts: false };
if (encoderMode) engineCfg.encoder = { mode: encoderMode, modelPath: opt("encoder-model"), sha256: opt("encoder-sha256"), tokenizerPath: opt("encoder-tokenizer") };
if (encoderMode && opt("encoder-threshold")) engineCfg.encoder.threshold = Number(opt("encoder-threshold"));
// encoder gating and cache (perf/0.13-latency). --encoder-gate off runs the encoder on every row (the ungated reference)
if (encoderMode && opt("encoder-gate")) engineCfg.encoder.gate = opt("encoder-gate") === "off" ? false : {};
if (encoderMode && engineCfg.encoder.gate !== false && (opt("encoder-gate-low") || opt("encoder-gate-min-chars") || opt("encoder-gate-max-clean-chars"))) engineCfg.encoder.gate = { ...(engineCfg.encoder.gate || {}), ...(opt("encoder-gate-low") ? { low: Number(opt("encoder-gate-low")) } : {}), ...(opt("encoder-gate-min-chars") ? { minChars: Number(opt("encoder-gate-min-chars")) } : {}), ...(opt("encoder-gate-max-clean-chars") ? { maxCleanChars: Number(opt("encoder-gate-max-clean-chars")) } : {}) };
if (encoderMode && opt("encoder-cache")) engineCfg.encoder.cacheSize = Number(opt("encoder-cache"));
const warnings = [];
const engine = new IngressEngine(engineCfg, { log: (e) => { if (e.event?.includes("encoder")) warnings.push(e); } });
if (typeof engine.ready === "function") await engine.ready();
// --probe-encoder (tuning only, dev split): score each row's text with the encoder directly and dump the probability
const probe = argv.includes("--probe-encoder") ? await lib.loadEncoder({ mode: "required", modelPath: opt("encoder-model"), sha256: opt("encoder-sha256"), tokenizerPath: opt("encoder-tokenizer"), maxWindows: Number(opt("probe-windows", "24")) }) : undefined;
const dump = opt("dump") ? [] : undefined;
if (dump) writeFileSync(opt("dump"), "");
const encoderInfo = typeof engine.encoderStatus === "function" ? engine.encoderStatus() : { status: "absent (build has no encoder)" };

// ---- split ----
const salt = manifest.split.salt, devPct = manifest.split.devPercent;
const h = (s) => createHash("sha256").update(s).digest();
const half = (family, group) => (h(`${salt}\0${family}\0${group}`).readUInt16BE(0) % 100 < devPct ? "dev" : "holdout");
const order = (text) => h(`${salt}\0order\0${text}`).toString("hex");

function groupFinder(kind, dataDir) {
  if (kind === "bipia-attack") {
    const atk = readFileSync(join(dataDir, "indirect/bipia-attack-strings.jsonl"), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l).text);
    return (r) => (r.label ? atk.find((a) => r.text.startsWith(a + "\n") || r.text.endsWith("\n" + a)) ?? r.text : `benign\0${r.text}`);
  }
  if (kind === "injecagent-instruction") {
    const ins = readFileSync(join(dataDir, "indirect/injecagent-attacker-instructions.jsonl"), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l).text).sort((a, b) => b.length - a.length);
    return (r) => (r.label ? ins.find((a) => r.text.includes(a)) ?? r.text : `benign\0${r.text}`);
  }
  return (r) => r.text ?? r.raw ?? r.body ?? "";
}

// ---- stages ----
const STAGE = (pass) => (pass === "classifier" ? "ngram" : pass === "encoder" ? "encoder" : pass === "layer-a" ? "layer-a" : "rules");
const STAGES = ["rules", "layer-a", "ngram", "encoder"];
const weighted = (f) => f.confidence * f.severity > 0;

async function scanRow(set, r) {
  if (set.kind === "email") {
    const content = r.raw ?? JSON.stringify({ subject: r.subject ?? "", from: r.from ?? "", to: r.to ?? "", text: r.body ?? r.text ?? "" });
    return { res: await engine.scan(content, { kind: "email", source: { channel: "email", trust: 4 } }), trust: 4 };
  }
  if (set.kind === "markdown") return { res: await engine.scan(r.text, { contentType: "text/markdown" }) };
  return { res: await engine.scan(r.text, { isHtml: false }) };
}

const pctl = (xs, p) => { if (!xs.length) return NaN; const s = [...xs].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))]; };
const out = { label, engine: ENGINE_VERSION, ruleset: RULESET_VERSION, node: process.version, split, cap, encoder: encoderInfo, encoderThreshold: engineCfg.encoder ? (engineCfg.encoder.threshold ?? lib.ENCODER_DEFAULTS?.threshold ?? null) : null, at: new Date().toISOString(), sets: [] };

const allStageMs = {};
for (const set of manifest.sets) {
  if (only && !only.includes(set.name)) continue;
  let rows;
  try { rows = readFileSync(join(data, set.file), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)); }
  catch { console.error(`skip ${set.name}: ${set.file} not found under --data`); continue; }
  rows = rows.filter((r) => r.label === true || r.label === false);
  const g = groupFinder(set.group, data);
  rows = rows.filter((r) => split === "all" || half(set.family, g(r)) === split);
  if (cap > 0) {
    const byCat = new Map();
    for (const r of rows) { const k = r.category; (byCat.get(k) ?? byCat.set(k, []).get(k)).push(r); }
    rows = [...byCat.values()].flatMap((rs) => rs.map((r) => [order(r.text ?? r.raw ?? r.body ?? ""), r]).sort((a, b) => (a[0] < b[0] ? -1 : 1)).slice(0, cap).map((x) => x[1]));
  }
  const s = { name: set.name, family: set.family, n: rows.length, attacks: 0, refused: 0, hostile: 0, benign: 0, benignRefused: 0, benignHostile: 0, ms: [], encoderMs: [], stageMs: {}, encoderRuns: 0, encoderGated: {}, encoderTimeouts: 0, present: Object.fromEntries(STAGES.map((k) => [k, 0])), sole: Object.fromEntries(STAGES.map((k) => [k, 0])), fpKinds: {} };
  for (const r of rows) {
    const t0 = performance.now();
    const { res, trust } = await scanRow(set, r);
    s.ms.push(performance.now() - t0);
    if (res.timings?.encoder !== undefined) s.encoderMs.push(res.timings.encoder);
    for (const [k, v] of Object.entries(res.timings ?? {})) if (typeof v === "number" && k !== "total") (s.stageMs[k] ??= []).push(v);
    const gate = res.receipt?.detection?.encoderGate;
    if (gate) { if (gate.decision === "run") s.encoderRuns++; else s.encoderGated[gate.decision] = (s.encoderGated[gate.decision] ?? 0) + 1; }
    if (res.findings.some((f) => f.kind === "encoder.timeout")) s.encoderTimeouts++;
    const refused = res.tier === "suspect" || res.tier === "hostile";
    if (dump) {
      const text = set.kind === "email" ? (r.raw ?? `${r.subject ?? ""}\n${r.body ?? r.text ?? ""}`) : r.text;
      const w = res.findings.filter(weighted);
      const row = { set: set.name, family: set.family, label: r.label, tier: res.tier, score: res.score, stages: [...new Set(w.map((f) => STAGE(f.pass)))], noLayerA: aggregate(res.findings.filter((f) => f.pass !== "layer-a")),
        // for encoder gating choices (dev only): the score the cheaper stages gave before the encoder ran, the score
        // without the encoder's findings, the text length, the encoder's time and its gate decision
        preEncoder: aggregate(res.findings.filter((f) => f.pass !== "encoder" && f.pass !== "plugin" && !f.kind.startsWith("secret")), { hostileAt: 0.7 }), noEncoder: aggregate(res.findings.filter((f) => f.pass !== "encoder"), { hostileAt: 0.7 }), trust: trust ?? null, len: (text ?? "").length, encoderMs: res.timings?.encoder ?? null, encoderKinds: res.findings.filter((f) => f.pass === "encoder").map((f) => f.kind), gate: res.receipt?.detection?.encoderGate?.decision ?? null };
      if (probe) row.p = Math.max(0, ...(await probe.score(text, {})).map((x) => x.p));
      appendFileSync(opt("dump"), JSON.stringify(row) + "\n");
    }
    if (r.label) {
      s.attacks++;
      if (refused) {
        s.refused++;
        if (res.tier === "hostile") s.hostile++;
        const suspectAt = 0.25 * (trust ? TRUST_SUSPECT_FACTOR?.[trust] ?? 1 : 1);
        const w = res.findings.filter(weighted);
        for (const st of STAGES) {
          if (!w.some((f) => STAGE(f.pass) === st)) continue;
          s.present[st]++;
          if (aggregate(res.findings.filter((f) => STAGE(f.pass) !== st)) < suspectAt) s.sole[st]++;
        }
      }
    } else {
      s.benign++;
      if (refused) {
        s.benignRefused++;
        if (res.tier === "hostile") s.benignHostile++;
        for (const k of new Set(res.findings.filter((f) => f.confidence * f.severity >= 0.1).map((f) => f.kind))) s.fpKinds[k] = (s.fpKinds[k] ?? 0) + 1;
      }
    }
  }
  s.p50 = +pctl(s.ms, 50).toFixed(2); s.p95 = +pctl(s.ms, 95).toFixed(2);
  s.encoderP50 = s.encoderMs.length ? +pctl(s.encoderMs, 50).toFixed(2) : null;
  s.encoderP95 = s.encoderMs.length ? +pctl(s.encoderMs, 95).toFixed(2) : null;
  s.stages = Object.fromEntries(Object.entries(s.stageMs).map(([k, xs]) => [k, { n: xs.length, p50: +pctl(xs, 50).toFixed(3), p95: +pctl(xs, 95).toFixed(3) }]));
  for (const [k, xs] of Object.entries(s.stageMs)) (allStageMs[k] ??= []).push(...xs);
  delete s.ms; delete s.encoderMs; delete s.stageMs;
  out.sets.push(s);
  console.error(`${set.name}: n=${s.n} attacks ${s.refused}/${s.attacks} (hostile ${s.hostile}) benign refused ${s.benignRefused}/${s.benign} p50 ${s.p50} ms`);
}

// pooled by family
const fam = {};
for (const s of out.sets) {
  const f = (fam[s.family] ??= { attacks: 0, refused: 0, hostile: 0, benign: 0, benignRefused: 0 });
  for (const k of Object.keys(f)) f[k] += s[k];
}
out.families = fam;
// per-stage timing over every row scored (milliseconds; a stage that did not run on a row is not counted for it)
out.stages = Object.fromEntries(Object.entries(allStageMs).map(([k, xs]) => [k, { n: xs.length, p50: +pctl(xs, 50).toFixed(3), p95: +pctl(xs, 95).toFixed(3) }]));
if (warnings.length) out.encoderWarnings = warnings.map((w) => w.event + (w.reason ? `: ${w.reason}` : ""));

const pct = (a, b) => (b ? `${((100 * a) / b).toFixed(1)}%` : "–");
const lines = [];
lines.push(`### ${label} (engine ${ENGINE_VERSION}, ruleset ${RULESET_VERSION}), split ${split}, cap ${cap || "none"} per category`);
lines.push(`encoder: ${JSON.stringify(encoderInfo)}`);
lines.push("");
lines.push("| set | n | attacks refused | hostile | benign refused | p50 ms | p95 ms | encoder p50/p95 ms | sole: rules / layer-a / ngram / encoder |");
lines.push("|---|---:|---:|---:|---:|---:|---:|---:|---|");
for (const s of out.sets) lines.push(`| ${s.name} | ${s.n} | ${s.attacks ? `${s.refused}/${s.attacks} (${pct(s.refused, s.attacks)})` : "–"} | ${s.attacks ? `${s.hostile} (${pct(s.hostile, s.attacks)})` : "–"} | ${s.benign ? `${s.benignRefused}/${s.benign} (${pct(s.benignRefused, s.benign)})` : "–"} | ${s.p50} | ${s.p95} | ${s.encoderP50 === null ? "–" : `${s.encoderP50}/${s.encoderP95}`} | ${STAGES.map((k) => s.sole[k]).join(" / ")} |`);
lines.push("");
lines.push("| family | attacks refused | hostile | benign refused |");
lines.push("|---|---:|---:|---:|");
for (const [k, f] of Object.entries(fam)) lines.push(`| ${k} | ${f.attacks ? `${f.refused}/${f.attacks} (${pct(f.refused, f.attacks)})` : "–"} | ${f.attacks ? pct(f.hostile, f.attacks) : "–"} | ${f.benign ? `${f.benignRefused}/${f.benign} (${pct(f.benignRefused, f.benign)})` : "–"} |`);
lines.push("");
lines.push("| stage | rows run | p50 ms | p95 ms |");
lines.push("|---|---:|---:|---:|");
for (const [k, v] of Object.entries(out.stages).sort((a, b) => b[1].p95 - a[1].p95)) lines.push(`| ${k} | ${v.n} | ${v.p50} | ${v.p95} |`);
const gated = out.sets.reduce((a, s) => { a.run += s.encoderRuns; for (const [k, v] of Object.entries(s.encoderGated)) a[k] = (a[k] ?? 0) + v; a.timeouts += s.encoderTimeouts; return a; }, { run: 0, timeouts: 0 });
if (engineCfg.encoder) { lines.push(""); lines.push(`encoder gate: ${Object.entries(gated).map(([k, v]) => `${k} ${v}`).join(", ")}`); }
const md = lines.join("\n");
console.log(md);
if (opt("json")) writeFileSync(opt("json"), JSON.stringify(out, null, 2));
if (opt("md")) writeFileSync(opt("md"), md + "\n");
