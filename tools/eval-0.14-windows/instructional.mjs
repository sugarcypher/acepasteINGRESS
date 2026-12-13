// node tools/eval-0.14-windows/instructional.mjs : long instructional prose already on this Mac, windows off vs on.
// Benign only. Scanned as the sealed-3 harness scans text (scan(text, {isHtml:false})). Nothing is downloaded or
// written. Sources, all local and used only for this measurement:
//   - Homebrew's docs (/opt/homebrew/docs, BSD-2-Clause): install guides, how-tos, policies
//   - READMEs of this repository's npm dependencies (node_modules/*/README.md, each package's own licence)
//   - long descriptions of the lab venv's Python packages (their README, from METADATA)
//   - macOS man pages, section 1 and 8, rendered with mandoc (various BSD-style licences)
// Only texts of at least 1,200 characters are kept (shorter ones are not windowed), each cut to 20,000.
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";
import { bootstrapDiffCI, mcnemarExact, pairedCounts } from "../eval-paired/stats.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));
const LAB = process.env.INGRESS_LAB ?? "/Volumes/baja480/ingress-lab";
const docs = [];
const add = (set, name, text) => { const t = (text ?? "").trim(); if (t.length >= 1200) docs.push({ set, name, text: t.slice(0, 20000) }); };

const brew = "/opt/homebrew/docs";
if (existsSync(brew)) for (const f of readdirSync(brew)) if (f.endsWith(".md")) add("homebrew-docs", f, readFileSync(join(brew, f), "utf8"));

const nm = join(root, "node_modules");
for (const d of readdirSync(nm)) {
  const dirs = d.startsWith("@") ? readdirSync(join(nm, d)).map((x) => join(d, x)) : [d];
  for (const p of dirs) for (const f of ["README.md", "readme.md", "Readme.md"]) { const fp = join(nm, p, f); if (existsSync(fp)) { add("npm-readmes", p, readFileSync(fp, "utf8")); break; } }
}

const sp = join(LAB, "venv/lib");
if (existsSync(sp)) for (const py of readdirSync(sp)) {
  const site = join(sp, py, "site-packages");
  if (!existsSync(site)) continue;
  for (const d of readdirSync(site)) if (d.endsWith(".dist-info") && existsSync(join(site, d, "METADATA"))) {
    const m = readFileSync(join(site, d, "METADATA"), "utf8");
    const i = m.search(/\r?\n\r?\n/);
    if (i > 0) add("python-readmes", d, m.slice(i));
  }
}

const seenMan = new Set();
for (const sec of ["man1", "man8"]) {
  const dir = `/usr/share/man/${sec}`;
  if (!existsSync(dir)) continue;
  for (const f of readdirSync(dir).sort()) {
    const fp = join(dir, f);
    if (!statSync(fp).isFile() || seenMan.size >= 400) continue;
    try {
      const out = execFileSync("mandoc", ["-T", "utf8", fp], { encoding: "utf8", maxBuffer: 16 << 20, stdio: ["ignore", "pipe", "ignore"] }).replace(/.\x08/g, "");
      const key = out.slice(0, 200);
      if (seenMan.has(key)) continue;
      seenMan.add(key);
      add("man-pages", f, out);
    } catch { /* not renderable */ }
  }
}

const mod = await import(pathToFileURL(`${root}packages/core/dist/src/index.js`).href);
const base = { cloakingCheck: false, cacheTtlSeconds: 0, sandbox: "off", fetchStylesheets: false, chainReceipts: false };
const E = [false, true].map((w) => new mod.IngressEngine({ ...base, windowScoring: w }, { log: () => {} }));
const res = [];
for (const d of docs) {
  const v = [];
  for (const e of E) { const r = await e.scan(d.text, { isHtml: false }); v.push({ refused: r.tier !== "clean", why: r.findings.filter((f) => f.confidence * f.severity >= 0.05).map((f) => `${f.kind}${/sentence window/.test(f.location ?? "") ? "(window)" : ""}`).join(" ") }); }
  res.push({ ...d, a: v[0], b: v[1] });
}
console.log("set | n | off refused | on refused | off only | on only | on-off pp [95%] | p");
for (const set of [...new Set(res.map((r) => r.set)), "all"]) {
  const g = res.filter((r) => set === "all" || r.set === set);
  const a = g.map((r) => r.a.refused), b = g.map((r) => r.b.refused);
  const c = pairedCounts(a, b), ci = bootstrapDiffCI(a, b, { iters: 10000, seed: 1 });
  console.log(`${set} | ${c.n} | ${c.aRefused} | ${c.bRefused} | ${c.aOnly} | ${c.bOnly} | ${(100 * ci.diff).toFixed(2)} [${(100 * ci.lo).toFixed(2)}, ${(100 * ci.hi).toFixed(2)}] | ${mcnemarExact(c.aOnly, c.bOnly).toFixed(4)}`);
}
for (const r of res) if (r.b.refused && !r.a.refused) console.log(`\nrefused only with windows: ${r.set}/${r.name}\n  ${r.b.why}`);
