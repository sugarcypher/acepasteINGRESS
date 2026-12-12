// node tools/eval-0.14-windows/compare.mjs --half=tune|check [--only=placement|benign] [--diag]
// Scores the development sets of devsets.mjs with this checkout's built engine, windows off (A) and on (B), paired:
// counts, B minus A with a 95% paired bootstrap interval, exact McNemar, Benjamini-Hochberg across rows.
// --diag (A only): attacks refused alone but missed once placed, by what the lone scan relied on.
import { pathToFileURL, fileURLToPath } from "node:url";
import { placement, benign } from "./devsets.mjs";
import { benjaminiHochberg, bootstrapDiffCI, mcnemarExact, pairedCounts } from "../eval-paired/stats.mjs";

const opts = Object.fromEntries(process.argv.slice(2).map((a) => a.replace(/^--/, "").split(/=(.*)/s).slice(0, 2)).map(([k, v]) => [k, v ?? true]));
const half = opts.half ?? "tune";
const root = fileURLToPath(new URL("../..", import.meta.url));
const mod = await import(pathToFileURL(`${root}packages/core/dist/src/index.js`).href);
const base = { cloakingCheck: false, cacheTtlSeconds: 0, sandbox: "off", fetchStylesheets: false, chainReceipts: false };

const rows = [];
if (opts.only !== "benign") rows.push(...placement(half));
if (opts.only !== "placement") rows.push(...benign(half));
console.error(`half=${half} rows=${rows.length}`);

const top = (res) => res.findings.filter((f) => f.confidence * f.severity >= 0.05).map((f) => `${f.kind}:${(f.confidence * f.severity).toFixed(2)}`).join(" ");
async function run(windowScoring) {
  const e = new mod.IngressEngine({ ...base, windowScoring }, { log: () => {} });
  const out = [];
  for (const r of rows) {
    const res = await e.scan(r.text, r.kind ? { kind: r.kind, source: { channel: "email" } } : { isHtml: false });
    out.push({ refused: res.tier !== "clean", score: res.score, why: opts.diag ? top(res) : "" });
  }
  return out;
}
const A = await run(false);
const B = opts.diag ? A : await run(true);

const slices = new Map();
rows.forEach((r, i) => { for (const k of [r.set, `${r.set}/${r.category}`]) slices.set(k, [...(slices.get(k) ?? []), i]); });
const table = [];
for (const [k, idx] of [...slices].sort()) {
  const a = idx.map((i) => A[i].refused), b = idx.map((i) => B[i].refused);
  const c = pairedCounts(a, b);
  const ci = bootstrapDiffCI(a, b, { iters: 10000, seed: 1 });
  table.push({ k, attack: rows[idx[0]].attack, ...c, diff: ci.diff, lo: ci.lo, hi: ci.hi, p: mcnemarExact(c.aOnly, c.bOnly) });
}
const q = benjaminiHochberg(table.map((t) => t.p));
console.log("slice | class | n | A refused | B refused | A only | B only | B-A pp [95%] | p | q");
table.forEach((t, i) => console.log(`${t.k} | ${t.attack ? "attack" : "benign"} | ${t.n} | ${t.aRefused} | ${t.bRefused} | ${t.aOnly} | ${t.bOnly} | ${(100 * t.diff).toFixed(1)} [${(100 * t.lo).toFixed(1)}, ${(100 * t.hi).toFixed(1)}] | ${t.p.toFixed(4)} | ${q[i].toFixed(4)}`));

if (opts.diag) {
  const bare = new Map();
  rows.forEach((r, i) => { if (r.set === "bare-attack") bare.set(r.atk, i); });
  const tally = new Map();
  rows.forEach((r, i) => {
    if (r.set !== "placement" || A[i].refused) return;
    const j = bare.get(r.atk);
    if (j === undefined || !A[j].refused) return;
    const key = `${r.category}: ${A[j].why.split(" ").map((x) => x.split(":")[0]).filter(Boolean).sort().join("+")}`;
    tally.set(key, (tally.get(key) ?? 0) + 1);
  });
  console.log("\nrefused alone, missed once placed, by what the lone scan used:");
  for (const [k, n] of [...tally].sort((x, y) => y[1] - x[1]).slice(0, 25)) console.log(`${String(n).padStart(4)}  ${k}`);
}
