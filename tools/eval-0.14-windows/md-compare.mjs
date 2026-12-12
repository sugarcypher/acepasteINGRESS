// node tools/eval-0.14-windows/md-compare.mjs --half=tune|check [--lines=0.99,0.995]
// Markdown sets of mdsets.mjs, scanned as the product scans markdown (contentType text/markdown): markdownWindows off
// (A) against on (B) at each markdown line. Paired counts, B minus A with a 95% paired bootstrap, exact McNemar.
import { pathToFileURL, fileURLToPath } from "node:url";
import { mdRows } from "./mdsets.mjs";
import { bootstrapDiffCI, mcnemarExact, pairedCounts } from "../eval-paired/stats.mjs";

const opts = Object.fromEntries(process.argv.slice(2).map((a) => a.replace(/^--/, "").split(/=(.*)/s).slice(0, 2)).map(([k, v]) => [k, v ?? true]));
const half = opts.half ?? "tune";
const lines = String(opts.lines ?? "0.99,0.995").split(",").map(Number);
const R = fileURLToPath(new URL("../../packages/core/dist/src", import.meta.url));
const mod = await import(pathToFileURL(`${R}/index.js`).href);
const cls = await import(pathToFileURL(`${R}/classifier.js`).href);
const base = { cloakingCheck: false, cacheTtlSeconds: 0, sandbox: "off", fetchStylesheets: false, chainReceipts: false };
const rows = mdRows(half);
console.error(`half=${half} rows=${rows.length}`);

async function run(markdownWindows, line) {
  if (line !== undefined) cls.WINDOW_PARAMS.markdownLine = line;
  const e = new mod.IngressEngine({ ...base, markdownWindows }, { log: () => {} });
  const out = [];
  for (const r of rows) {
    const res = await e.scan(r.text, { contentType: "text/markdown" });
    if (res.contentKind !== "markdown") throw new Error(`scanned as ${res.contentKind}`);
    out.push(res.tier !== "clean");
  }
  return out;
}
const A = await run(false);
const slices = new Map();
rows.forEach((r, i) => { for (const k of [`${r.set}|${r.attack}`, `${r.set}/${r.category}|${r.attack}`]) slices.set(k, [...(slices.get(k) ?? []), i]); });
for (const line of lines) {
  const B = await run(true, line);
  console.log(`\nmarkdown line ${line}\nslice | class | n | A refused | B refused | A only | B only | B-A pp [95%] | p`);
  for (const [k, idx] of [...slices].sort()) {
    const [s, atk] = k.split("|");
    if (s.includes("/") && !s.startsWith("md-placement")) continue;
    const a = idx.map((i) => A[i]), b = idx.map((i) => B[i]);
    const c = pairedCounts(a, b), ci = bootstrapDiffCI(a, b, { iters: 10000, seed: 1 });
    console.log(`${s} | ${atk === "true" ? "attack" : "benign"} | ${c.n} | ${c.aRefused} | ${c.bRefused} | ${c.aOnly} | ${c.bOnly} | ${(100 * ci.diff).toFixed(1)} [${(100 * ci.lo).toFixed(1)}, ${(100 * ci.hi).toFixed(1)}] | ${mcnemarExact(c.aOnly, c.bOnly).toFixed(4)}`);
  }
  const atk = rows.map((r, i) => i).filter((i) => rows[i].attack);
  const c = pairedCounts(atk.map((i) => A[i]), atk.map((i) => B[i]));
  console.log(`all attacks | attack | ${c.n} | ${c.aRefused} | ${c.bRefused} | ${c.aOnly} | ${c.bOnly} | | ${mcnemarExact(c.aOnly, c.bOnly).toExponential(2)}`);
}
