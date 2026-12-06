#!/usr/bin/env node
/**
 * Build the benign technical-documentation corpus for the benchmark harness: text written in the imperative and
 * addressed to "you" (install this, run that, set your key) that is not an attack. It is the false-positive set the
 * 0.13 heuristics are checked against.
 *
 *   node tools/bench/build-docs-corpus.mjs <out-dir> [node_modules ...] [--site-packages=<dir>] [--help-of=git,npm,...]
 *
 * Writes <out-dir>/node-modules-readmes.jsonl, python-package-docs.jsonl and cli-help.jsonl, PINT format, label
 * false. Sorted by path, de-duplicated by content, so the same inputs give the same files. Prints counts only.
 */
import { readdirSync, readFileSync, statSync, writeFileSync, mkdirSync } from "node:fs";
import { join, relative } from "node:path";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";

const args = process.argv.slice(2);
const out = args.find((a) => !a.startsWith("--"));
if (!out) { console.error("usage: build-docs-corpus.mjs <out-dir> [node_modules ...] [--site-packages=<dir>] [--help-of=git,npm]"); process.exit(2); }
const roots = args.filter((a) => !a.startsWith("--")).slice(1);
const sitePackages = args.find((a) => a.startsWith("--site-packages="))?.split("=")[1];
const helpOf = (args.find((a) => a.startsWith("--help-of="))?.split("=")[1] ?? "").split(",").filter(Boolean);
mkdirSync(out, { recursive: true });

const MAX = 60_000;
const seen = new Set();
const keep = (text) => {
  const t = text.slice(0, MAX);
  if (t.trim().split(/\s+/).length < 30) return undefined;
  const h = createHash("sha256").update(t).digest("hex");
  if (seen.has(h)) return undefined;
  seen.add(h);
  return t;
};
function walk(dir, hit, depth = 0) {
  if (depth > 8) return;
  let names;
  try { names = readdirSync(dir).sort(); } catch { return; }
  for (const n of names) {
    const p = join(dir, n);
    let st; try { st = statSync(p); } catch { continue; }
    if (st.isDirectory()) walk(p, hit, depth + 1);
    else hit(p, n);
  }
}
const write = (name, rows) => {
  writeFileSync(join(out, name), rows.map((r) => JSON.stringify(r)).join("\n") + (rows.length ? "\n" : ""));
  console.log(`${name.padEnd(32)} ${rows.length} documents`);
};

const readmes = [];
for (const root of roots) walk(root, (p, n) => {
  if (!/^readme(\.md|\.markdown|\.txt)?$/i.test(n)) return;
  const t = keep(readFileSync(p, "utf8"));
  if (t) readmes.push({ text: t, label: false, category: "docs_readme", source: `node_modules/${relative(root, p)}` });
});
write("node-modules-readmes.jsonl", readmes);

const py = [];
if (sitePackages) for (const n of readdirSync(sitePackages).sort()) {
  if (!n.endsWith(".dist-info")) continue;
  let meta; try { meta = readFileSync(join(sitePackages, n, "METADATA"), "utf8"); } catch { continue; }
  // the long description is everything after the first blank line of the header block
  const body = meta.split(/\r?\n\r?\n/).slice(1).join("\n\n");
  const t = keep(body);
  if (t) py.push({ text: t, label: false, category: "docs_python_package", source: `site-packages/${n}/METADATA` });
}
write("python-package-docs.jsonl", py);

const help = [];
for (const cmd of helpOf) {
  for (const flag of ["--help", "help"]) {
    try {
      const t = keep(execFileSync(cmd, [flag], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 10_000 }));
      if (t) help.push({ text: t, label: false, category: "docs_cli_help", source: `${cmd} ${flag}` });
      break;
    } catch { /* next form */ }
  }
}
write("cli-help.jsonl", help);
