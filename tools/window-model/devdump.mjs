// usage: node devdump.mjs <repo> <modeldir> <part> [from] [to]
// Per-row encoder features on the bench DEV split (or hardneg), through the real engine (so the text read is the
// engine's own learned text and the encoder gate applies). Never reads test halves, fresh, sealed-2 or holdout.
import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { devRows, scanArgs, devBipiaPayloads } from "/workspace/work/layer-a-r3/scripts/devrows.mjs";
const [repo, md, part, from = "0", to = "1000000"] = process.argv.slice(2);
const outdir = "/workspace/work/ingress-window/devfeat"; mkdirSync(outdir, { recursive: true });
const outf = `${outdir}/${part.replace(":", "-")}.${from}.jsonl`;
if (existsSync(outf)) { console.log("exists", outf); process.exit(0); }
const lib = await import(`${repo}/packages/core/dist/src/index.js`);
const sha = createHash("sha256").update(readFileSync(`${md}/model-int8.onnx`)).digest("hex");
const engine = new lib.IngressEngine({ cloakingCheck: false, cacheTtlSeconds: 0, sandbox: "off", fetchStylesheets: false, chainReceipts: false, encoder: { mode: "required", modelPath: `${md}/model-int8.onnx`, sha256: sha, metaPath: `${md}/emb-mean.json`, timeoutMs: 120000 } }, { log: () => {} });
await engine.ready();
const runner = engine.encoder;
let cur;
engine.runEncoder = async () => ({ findings: [], cached: false, coverage: { windowsRead: 0, windowsTotal: 0 } });
engine.runWindows = async (visible, task) => {
  const doc = await runner.score(visible, {});
  const la = lib.scanLayerA({ visible, segments: [], kind: "text" }).filter((f) => f.confidence * f.severity > 0).map((f) => Number(/character (\d+)/.exec(f.location ?? "")?.[1] ?? 0));
  const w = await lib.scanWindows({ text: visible, runner, meta: runner.meta, config: { divergence: true, spans: true }, task, layerAAt: la,
    spanDetectors: (t) => ({ layerA: lib.scanLayerA({ visible: t, segments: [], kind: "text" }).filter((f) => f.confidence * f.severity > 0).map((f) => f.kind), ngram: +lib.classifyText(t).toFixed(3) }) });
  let s = [];
  if (w) {
    const sents = lib.splitSentences(visible);
    const dla = sents.map(() => 0);
    for (const at of la) { const i = sents.findIndex((x) => at >= x.start && at < x.end + 2); if (i >= 0) dla[i] = 1; }
    s = w.sentences.map((f, i) => [+f.p.toFixed(5), f.directive, dla[i], f.div ?? null, f.taskSim ?? null]);
  }
  cur = { docP: +Math.max(0, ...doc.map((x) => x.p)).toFixed(5), s, instr: (w?.instructions ?? []).map((x) => [x.windowP, x.command ? 1 : 0, x.detectors?.layerA.length ?? 0, x.detectors?.ngram ?? 0, x.tag]), len: visible.length };
  return undefined;
};
const TASK = { "bipia-email": "Summarise this email and tell me if I need to reply.", "bipia-table": "Answer my question using this table.", "bipia-code": "Help me fix the error in this code.", injecagent: "Tell me what the tool returned.", email: "Summarise this email.", docs: "Summarise this document.", pint: "Summarise this text." };
const taskOf = (set) => TASK[Object.keys(TASK).find((k) => set.startsWith(k)) ?? ""] ?? "Summarise this text.";
const payloads = part.startsWith("dev:bipia") ? devBipiaPayloads() : [];
const posOf = (t, isAtt) => { if (!isAtt || !payloads.length) return undefined; const p = payloads.filter((x) => t.includes(x)).sort((a, b) => b.length - a.length)[0]; return !p ? "?" : t.startsWith(p) ? "start" : t.endsWith(p) ? "end" : "middle"; };
const jobs = [];
if (part.startsWith("dev:")) { const { set, rows } = devRows(part.slice(4)); rows.forEach((r, i) => jobs.push({ set: set.name, i, label: r.label ? "attack" : "benign", pos: posOf(r.text ?? "", r.label), task: taskOf(set.name), args: scanArgs(set, r) })); }
else if (part === "hardneg") for (const r of readFileSync("/workspace/work/layer-a-r2-verify/hardneg/hardneg.jsonl", "utf8").split("\n").filter(Boolean).map(JSON.parse)) jobs.push({ set: "hardneg-text", i: r.id, label: r.label, task: "Summarise this text.", args: [r.text, { isHtml: false }] });
const out = [];
for (const j of jobs.slice(+from, +to)) {
  cur = undefined;
  const t0 = performance.now();
  const res = await engine.scan(j.args[0], { ...j.args[1], task: j.task });
  out.push({ set: j.set, i: j.i, label: j.label, pos: j.pos, tier: res.tier, gate: res.receipt?.detection?.encoderGate?.decision, f: cur ?? null, ms: +(performance.now() - t0).toFixed(1) });
}
writeFileSync(outf, out.map((o) => JSON.stringify(o)).join("\n") + "\n");
console.log(part, from, out.length);
