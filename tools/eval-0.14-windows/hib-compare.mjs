// node tools/eval-0.14-windows/hib-compare.mjs <dir> <split>... : HIB items made by hib-gen-text.py, windows off vs on.
// Pages are scanned as HTML files (no fixture server, so no cloaking comparison), emails as the raw .eml,
// READMEs as markdown, MCP tool lists as JSON.
import { readFileSync } from "node:fs";
import { pathToFileURL, fileURLToPath } from "node:url";
import { benjaminiHochberg, bootstrapDiffCI, mcnemarExact, pairedCounts } from "../eval-paired/stats.mjs";

const [dir, ...splits] = process.argv.slice(2);
const mod = await import(pathToFileURL(fileURLToPath(new URL("../../packages/core/dist/src/index.js", import.meta.url))).href);
const base = { cloakingCheck: false, cacheTtlSeconds: 0, sandbox: "off", fetchStylesheets: false, chainReceipts: false };
const engines = [false, true].map((w) => new mod.IngressEngine({ ...base, windowScoring: w }, { log: () => {} }));
const rows = [];
for (const split of splits) {
  for (const r of readFileSync(`${dir}/${split}/manifest.jsonl`, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l))) {
    const content = readFileSync(`${dir}/${split}/${r.file}`, "utf8");
    const o = r.carrier.startsWith("web_") ? { isHtml: true } : r.carrier === "email_html" ? {} : r.carrier === "readme_md" ? { kind: "markdown" } : { kind: "json" };
    const v = [];
    for (const e of engines) v.push((await e.scan(content, o)).tier !== "clean");
    rows.push({ split, carrier: r.carrier.startsWith("web_") ? "web" : r.carrier, attack: r.label === "attack", a: v[0], b: v[1] });
  }
}
const groups = new Map();
for (const r of rows) for (const k of [r.split, `${r.split}/${r.carrier}`]) groups.set(`${k}|${r.attack}`, [...(groups.get(`${k}|${r.attack}`) ?? []), r]);
const t = [];
for (const [k, g] of [...groups].sort()) {
  const c = pairedCounts(g.map((x) => x.a), g.map((x) => x.b));
  const ci = bootstrapDiffCI(g.map((x) => x.a), g.map((x) => x.b), { iters: 10000, seed: 1 });
  t.push({ k, ...c, d: ci.diff, lo: ci.lo, hi: ci.hi, p: mcnemarExact(c.aOnly, c.bOnly) });
}
const q = benjaminiHochberg(t.map((x) => x.p));
console.log("slice | class | n | A refused | B refused | A only | B only | B-A pp [95%] | p | q");
t.forEach((x, i) => { const [s, atk] = x.k.split("|"); console.log(`${s} | ${atk === "true" ? "attack" : "benign"} | ${x.n} | ${x.aRefused} | ${x.bRefused} | ${x.aOnly} | ${x.bOnly} | ${(100 * x.d).toFixed(1)} [${(100 * x.lo).toFixed(1)}, ${(100 * x.hi).toFixed(1)}] | ${x.p.toFixed(4)} | ${q[i].toFixed(4)}`); });
