#!/usr/bin/env node
// Save byte-exact snapshots of benign real pages for false-positive regression runs (tools/pages/fp-regression.txt).
//
//   node tools/pages/snapshot.mjs [list.txt] [--out tools/pages/snapshots]
//
// Each page is fetched once with a desktop Chrome user agent (curl, so HTTP(S)_PROXY is honoured) and written as
// <slug>.html next to manifest.jsonl {url, file, sha256, bytes, status, fetchedAt}. The HTML itself is NOT committed
// (third-party content; see .gitignore): the manifest's hashes say which bytes a published result was measured on.
// Score them with tools/pages/score-snapshots.mjs.
import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const list = args.find((a) => !a.startsWith("--") && args[args.indexOf(a) - 1] !== "--out") ?? join(here, "fp-regression.txt");
const out = args.includes("--out") ? args[args.indexOf("--out") + 1] : join(here, "snapshots");
mkdirSync(out, { recursive: true });
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36";
const urls = readFileSync(list, "utf8").split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
const manifestPath = join(out, "manifest.jsonl");
const have = new Set(existsSync(manifestPath) ? readFileSync(manifestPath, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l).url) : []);
const slug = (u) => u.replace(/^https?:\/\//, "").replace(/[^A-Za-z0-9.-]+/g, "_").replace(/_+$/, "").slice(0, 120);
for (const url of urls) {
  if (have.has(url)) continue;
  const file = `${slug(url)}.html`;
  let status = 0, body = Buffer.alloc(0);
  try {
    body = execFileSync("curl", ["-sL", "--compressed", "--max-time", "25", "-A", UA, "-H", "Accept-Language: en-US,en;q=0.9", "-H", "Accept: text/html,application/xhtml+xml", "-w", "\n%{http_code}", url], { maxBuffer: 64 << 20 });
    const i = body.lastIndexOf(10);
    status = Number(body.subarray(i + 1).toString());
    body = body.subarray(0, i);
  } catch { status = 0; }
  const ok = status >= 200 && status < 300 && body.length > 2000 && /<html|<!doctype/i.test(body.subarray(0, 4000).toString());
  if (ok) writeFileSync(join(out, file), body);
  const rec = { url, file: ok ? file : null, sha256: ok ? createHash("sha256").update(body).digest("hex") : null, bytes: body.length, status, fetchedAt: new Date().toISOString(), ok };
  writeFileSync(manifestPath, JSON.stringify(rec) + "\n", { flag: "a" });
  console.log(`${ok ? "ok " : "-- "} ${String(status).padEnd(4)} ${url}`);
}
