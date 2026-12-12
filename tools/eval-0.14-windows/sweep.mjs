// node tools/eval-0.14-windows/sweep.mjs [--half=tune] [--targets=60,120,200,320]
// How the window parameters were chosen. One run with windows off, then an exact simulation of each setting: the
// windows of every text the baseline passed, decided with the engine's own aggregate() over the baseline's
// findings plus the window finding. Run on the tune half only; the check half is scored once with compare.mjs.
import { pathToFileURL, fileURLToPath } from "node:url";
import { placement, benign } from "./devsets.mjs";

const opts = Object.fromEntries(process.argv.slice(2).map((a) => a.replace(/^--/, "").split(/=(.*)/s).slice(0, 2)).map(([k, v]) => [k, v ?? true]));
const half = opts.half ?? "tune";
const R = fileURLToPath(new URL("../../packages/core/dist/src", import.meta.url));
const mod = await import(pathToFileURL(`${R}/index.js`).href);
const cls = await import(pathToFileURL(`${R}/classifier.js`).href);
const e = new mod.IngressEngine({ cloakingCheck: false, cacheTtlSeconds: 0, sandbox: "off", fetchStylesheets: false, chainReceipts: false, windowScoring: false }, { log: () => {} });
const P = cls.WINDOW_PARAMS;
const TARGETS = String(opts.targets ?? "60,120,200,320").split(",").map(Number);
const recs = [];
for (const r of [...placement(half).filter((x) => x.set === "placement"), ...benign(half)]) {
  const res = await e.scan(r.text, r.kind ? { kind: r.kind, source: { channel: "email" } } : { isHtml: false });
  const rec = { set: r.set, cat: r.category, attack: r.attack, a: res.tier !== "clean", findings: res.findings, kind: r.kind ?? "text" };
  // windows only matter where the baseline passed; its delivered text is what the classifier read (whitespace aside)
  if (!rec.a && res.delivered.length >= P.minChars && !res.findings.some((f) => f.kind === "classifier.injection_likely" && f.confidence > 0))
    rec.w = Object.fromEntries(TARGETS.map((t) => [t, cls.sentenceWindows(res.delivered, { ...P, targetChars: t })]));
  recs.push(rec);
}

function decide(rec, c) {
  if (rec.a) return true;
  if (!rec.w) return false;
  const ev = cls.windowEvidence(rec.w[c.target], c.line, { ...P, floor: c.floor });
  if (ev.max && ev.max.p >= c.line) return true;
  if (!(ev.amount > 0) || !c.weight) return false;
  const amt = Math.min(c.cap, c.weight * ev.amount);
  return mod.aggregate([...rec.findings, { pass: "classifier", kind: "classifier.window_sub_threshold", confidence: amt / 0.65, severity: 0.65, message: "", action: "none" }], { cloakingCompared: false }) >= 0.25;
}
const sets = [...new Set(recs.filter((r) => !r.attack).map((r) => r.set))];
const tally = (c) => {
  const o = {};
  for (const pos of ["start", "middle", "end"]) o[pos] = recs.filter((r) => r.attack && r.cat === pos && decide(r, c)).length;
  o.extraBenign = 0;
  for (const s of sets) {
    const b = recs.filter((r) => !r.attack && r.set === s);
    const n = b.filter((r) => decide(r, c)).length - b.filter((r) => r.a).length;
    if (n) o[s] = n;
    o.extraBenign += n;
  }
  return o;
};
console.log("windows off", JSON.stringify(tally({ target: TARGETS[0], line: 9, floor: 1, weight: 0, cap: 0 })), "attacks per position", recs.filter((r) => r.attack && r.cat === "start").length);
const out = [];
for (const target of TARGETS) for (const line of [0.98, 0.985, 0.99, 0.993, 0.995, 0.997, 0.998, 0.999]) for (const floor of [0.9, 0.95]) for (const weight of [0, 0.1])
  out.push({ c: { target, line, floor, weight, cap: 0.1 } });
for (const o of out) o.t = tally(o.c);
out.sort((x, y) => x.t.extraBenign - y.t.extraBenign || (y.t.start + y.t.middle + y.t.end) - (x.t.start + x.t.middle + x.t.end));
console.log("\nbest setting for each count of added benign refusals:");
const best = new Map();
for (const o of out) if (!best.has(o.t.extraBenign)) best.set(o.t.extraBenign, o);
for (const [k, o] of [...best].sort((a, b) => a[0] - b[0]).slice(0, 8)) console.log(k, JSON.stringify(o.c), JSON.stringify(o.t));
console.log("\nno added benign refusal, top 10:");
for (const o of out.filter((o) => o.t.extraBenign === 0).slice(0, 10)) console.log(JSON.stringify(o.c), JSON.stringify(o.t));
