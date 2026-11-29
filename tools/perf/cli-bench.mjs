#!/usr/bin/env node
// Folder throughput through the CLI: `ingress corpusscan <dir> --json --quiet` and `ingress filescan <files...> --json`,
// for one build. Wall time and peak RSS of the process tree; the JSON report is saved for an equality check.
//   node tools/perf/cli-bench.mjs --repo <build> --name <label> --dir <folder> --files N   (reports written to the current folder)
import { spawn } from "node:child_process";
import { readFileSync, writeFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
const args = process.argv.slice(2);
const opt = (k, d) => { const i = args.indexOf(`--${k}`); return i >= 0 ? args[i + 1] : d; };
const repo = opt("repo"), name = opt("name"), dir = opt("dir"), nFiles = Number(opt("files", 300));
const cli = join(repo, "packages/core/dist/src/cli.js");
const PAGE_KB = 4;
function treeRss(root) {
  const kids = new Map(); const rss = new Map();
  for (const n of readdirSync("/proc")) { if (!/^\d+$/.test(n)) continue; try { const st = readFileSync(`/proc/${n}/stat`, "utf8"); const f = st.slice(st.lastIndexOf(")") + 2).split(" "); rss.set(Number(n), Number(f[21]) * PAGE_KB); const pp = Number(f[1]); if (!kids.has(pp)) kids.set(pp, []); kids.get(pp).push(Number(n)); } catch {} }
  let tot = 0; const st = [root]; while (st.length) { const p = st.pop(); tot += rss.get(p) ?? 0; for (const c of kids.get(p) ?? []) st.push(c); } return tot / 1024;
}
function run(argv, outFile) {
  return new Promise((resolve) => {
    const t0 = performance.now();
    const p = spawn(process.execPath, [cli, ...argv], { stdio: ["ignore", "pipe", "ignore"] });
    const chunks = []; p.stdout.on("data", (c) => chunks.push(c));
    let peak = 0; const timer = setInterval(() => { peak = Math.max(peak, treeRss(p.pid)); }, 100);
    p.on("close", (code) => { clearInterval(timer); writeFileSync(outFile, Buffer.concat(chunks)); resolve({ code, wall_s: +((performance.now() - t0) / 1000).toFixed(1), peak_rss_tree_mb: Math.round(peak) }); });
  });
}
const files = readdirSync(dir).filter((f) => !f.endsWith(".jsonl") && f !== "assets").sort();
const pick = files.filter((_, i) => i % Math.ceil(files.length / nFiles) === 0).slice(0, nFiles).map((f) => join(dir, f));
const res = { name };
res.corpusscan = { files: files.length, ...(await run(["corpusscan", dir, "--json", "--quiet"], `cli-${name}-corpus.json`)) };
console.log(JSON.stringify(res.corpusscan));
res.filescan = { files: pick.length, ...(await run(["filescan", ...pick, "--json"], `cli-${name}-filescan.json`)) };
console.log(JSON.stringify(res.filescan));
writeFileSync(`cli-${name}.json`, JSON.stringify(res));
