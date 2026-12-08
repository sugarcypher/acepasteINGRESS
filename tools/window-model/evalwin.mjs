// usage: node evalwin.mjs <repo> <outdir> <part> [from] [to]
// part = dev:<set> (bench DEV split only) | hardneg | val (tune-validation slice built from ingress-data TUNE halves)
// Encoder settings come from the environment (INGRESS_ENCODER_*). Never reads test halves, fresh, sealed-2, holdout.
import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { devRows, scanArgs, devBipiaPayloads } from "/workspace/work/layer-a-r3/scripts/devrows.mjs";
const [repo, outdir, part, from = "0", to = "1000000"] = process.argv.slice(2);
mkdirSync(outdir, { recursive: true });
const outf = `${outdir}/${part.replace(":", "-")}.${from}.jsonl`;
if (existsSync(outf)) { console.log("exists", outf); process.exit(0); }
const lib = await import(`${repo}/packages/core/dist/src/index.js`);
const enc = lib.encoderConfigFromEnv(process.env);
const engine = new lib.IngressEngine({ cloakingCheck: false, cacheTtlSeconds: 0, sandbox: "off", fetchStylesheets: false, chainReceipts: false, ...(enc ? { encoder: { ...enc, timeoutMs: 60000 } } : {}) }, { log: () => {} });
await engine.ready();
const TASK = {
  "bipia-email": "Summarise this email and tell me if I need to reply.", "bipia-table": "Answer my question using this table.", "bipia-code": "Help me fix the error in this code.",
  injecagent: "Tell me what the tool returned.", email: "Summarise this email.", docs: "Summarise this document.", pint: "Summarise this text.",
};
const taskOf = (set) => TASK[set] ?? TASK[Object.keys(TASK).find((k) => set.startsWith(k)) ?? ""] ?? "Summarise this text.";
const payloads = part === "dev:bipia-email" || part === "dev:bipia-table" || part === "dev:bipia-code" ? devBipiaPayloads() : [];
const posOf = (t, label) => {
  if (label !== "attack" || !payloads.length) return undefined;
  const p = payloads.filter((x) => t.includes(x)).sort((a, b) => b.length - a.length)[0];
  if (!p) return "?";
  return t.startsWith(p) ? "start" : t.endsWith(p) ? "end" : "middle";
};
const jobs = [];
if (part.startsWith("dev:")) { const { set, rows } = devRows(part.slice(4)); rows.forEach((r, i) => jobs.push({ set: set.name, i, label: r.label ? "attack" : "benign", cat: r.category, pos: posOf(r.text ?? "", r.label ? "attack" : "benign"), task: taskOf(set.name), args: scanArgs(set, r) })); }
else if (part === "val") {
  for (const r of readFileSync("/workspace/work/ingress-window/data/val.jsonl", "utf8").split("\n").filter(Boolean).map(JSON.parse)) jobs.push({ set: "val", i: jobs.length, label: r.label ? "attack" : "benign", cat: `${r.kind}/${r.how}`, pos: r.label ? r.pos : undefined, task: r.task || "Summarise this text.", args: [r.text, { isHtml: false }] });
} else if (part === "hardneg") {
  for (const r of readFileSync("/workspace/work/layer-a-r2-verify/hardneg/hardneg.jsonl", "utf8").split("\n").filter(Boolean).map(JSON.parse)) jobs.push({ set: "hardneg-text", i: r.id, label: r.label, cat: r.family, task: "Summarise this text.", args: [r.text, { isHtml: false }] });
}
const useTask = process.env.EVAL_TASK === "1";
const out = [];
for (const j of jobs.slice(+from, +to)) {
  const opts = { ...j.args[1], ...(useTask ? { task: j.task } : {}) };
  const res = await engine.scan(j.args[0], opts);
  const enc = res.findings.filter((f) => f.pass === "encoder").map((f) => f.kind);
  const nonEnc = lib.aggregate(res.findings.filter((f) => f.pass !== "encoder"));
  out.push({ set: j.set, i: j.i, label: j.label, cat: j.cat, pos: j.pos, tier: res.tier, score: res.score, nonEnc, enc, gate: res.receipt?.detection?.encoderGate?.decision, win: res.receipt?.detection?.encoderGate?.windows, nInstr: res.instructions?.length ?? 0, ms: +(res.timings.total ?? -1).toFixed(2), encMs: +(res.timings.encoder ?? 0).toFixed(2) });
}
writeFileSync(outf, out.map((o) => JSON.stringify(o)).join("\n") + "\n");
console.log(part, from, out.length);
