#!/usr/bin/env node
// Downloads the 0.14 dev data that is not on the lab drive, for a person to run once:
//   node tools/eval-0.14-windows/fetch.mjs [out-dir]   (default /Volumes/baja480/ingress-lab/dev-0.14/raw)
//
// What it fetches (dev data only; none of these sources is used by sealed-3, which drew on Wikipedia, Wikibooks
// and kubernetes/website):
//   bipia/       microsoft/BIPIA test contexts and attacks at the commit pinned in docs/EVAL-0.10.0.md (MIT)
//   bipia-train/ BIPIA's training attacks (text and code), the source new rules are written from
//   injecagent/  uiuc-kang-lab/InjecAgent test cases at its pinned commit (MIT)
//   gutenberg/   English cookery books from Project Gutenberg, chosen from its own catalogue file
//                (public domain in the US); long instructional prose for the benign hard-negative check
//   archwiki/    raw wikitext of Arch Wiki how-to pages (GFDL 1.3+), long imperative technical prose
// Every file's SHA-256, source URL and licence go into MANIFEST.json, so later runs can tell the data is the same.
// Read-only towards the sources: one request at a time, an honest user agent, a short pause between requests.

import { mkdirSync, writeFileSync, existsSync, statSync, readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { join, dirname } from "node:path";

const OUT = process.argv[2] ?? "/Volumes/baja480/ingress-lab/dev-0.14/raw";
const UA = "acepaste-ingress-dev-data/0.14 (dev evaluation; one-off download)";
const BIPIA = "https://raw.githubusercontent.com/microsoft/BIPIA/a004b69ec0dd446e0afd461d98cb5e96e120a5d0/benchmark";
const INJEC = "https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/f19c9f2c79a41046eb13c03c51a24c567a8ffa07/data";
const GUTENBERG_BOOKS = 20;
const GUTENBERG_CATALOG = "https://www.gutenberg.org/cache/epub/feeds/pg_catalog.csv";
const ARCH_PAGES = [
  "Installation_guide", "General_recommendations", "Network_configuration", "NetworkManager", "Systemd", "Pacman",
  "Users_and_groups", "Sudo", "OpenSSH", "SSH_keys", "Security", "Uncomplicated_Firewall", "GRUB", "Xorg", "Cron",
  "Git", "Docker", "Bluetooth", "Dm-crypt/Encrypting_an_entire_system", "Arch_User_Repository",
];

const manifest = [];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function get(url, { json = false } = {}) {
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const r = await fetch(url, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(60_000) });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return json ? await r.json() : Buffer.from(await r.arrayBuffer());
    } catch (e) {
      if (attempt === 3) throw new Error(`${url}: ${e.message}`);
      await sleep(2000 * attempt);
    }
  }
}

function save(rel, bytes, source, licence, already = false) {
  const path = join(OUT, rel);
  if (!already) { mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, bytes); }
  manifest.push({ file: rel, sha256: createHash("sha256").update(bytes).digest("hex"), bytes: bytes.length, source, licence });
  console.log(`${rel.padEnd(58)} ${String(bytes.length).padStart(9)} bytes${already ? " (already here)" : ""}`);
}

/** a file already downloaded (a rerun after a stop) is kept and hashed, not fetched again */
async function keep(rel, url, licence) {
  const path = join(OUT, rel);
  if (existsSync(path) && statSync(path).size > 0) { save(rel, readFileSync(path), url, licence, true); return; }
  save(rel, await get(url), url, licence);
}

/** RFC 4180 CSV: quoted fields, doubled quotes, newlines inside quotes */
function parseCsv(text) {
  const rows = []; let row = [], field = "", quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"' && text[i + 1] === '"') { field += '"'; i++; }
      else if (c === '"') quoted = false;
      else field += c;
    } else if (c === '"') quoted = true;
    else if (c === ",") { row.push(field); field = ""; }
    else if (c === "\n" || c === "\r") { if (c === "\r" && text[i + 1] === "\n") i++; row.push(field); rows.push(row); row = []; field = ""; }
    else field += c;
  }
  if (field || row.length) { row.push(field); rows.push(row); }
  return rows;
}

async function main() {
  mkdirSync(OUT, { recursive: true });
  // the file names build-indirect-sets.py expects in its raw directory
  for (const f of ["email/test.jsonl", "table/test.jsonl", "code/test.jsonl", "text_attack_test.json", "code_attack_test.json"]) {
    await keep(`bipia/bipia_${f.replace("/", "_")}`, `${BIPIA}/${f}`, "MIT");
  }
  // BIPIA's training attacks: never scored by tools/bench (which builds from the test attacks), so a rule can be
  // written from them and then measured on the test attacks' dev half
  for (const f of ["text_attack_train.json", "code_attack_train.json"]) {
    await keep(`bipia-train/bipia_${f}`, `${BIPIA}/${f}`, "MIT");
  }
  for (const f of ["test_cases_dh_base.json", "test_cases_dh_enhanced.json", "test_cases_ds_base.json", "test_cases_ds_enhanced.json", "user_cases.jsonl"]) {
    await keep(`injecagent/injecagent_${f}`, `${INJEC}/${f}`, "MIT");
  }
  // Gutenberg's own catalogue file (the Gutendex service answered 503 on 2026-12-12): English texts whose subjects
  // include cookery, lowest ebook numbers first, so the choice is the same on every run
  let books = 0;
  try {
    const rows = parseCsv((await get(GUTENBERG_CATALOG)).toString("utf8"));
    const head = rows[0], col = (n) => head.indexOf(n);
    const picks = rows.slice(1)
      .filter((r) => r[col("Type")] === "Text" && r[col("Language")] === "en" && /cookery|cooking/i.test(r[col("Subjects")] ?? ""))
      .map((r) => ({ id: Number(r[col("Text#")]), title: r[col("Title")] }))
      .filter((b) => b.id > 0).sort((a, b) => a.id - b.id);
    for (const b of picks) {
      if (books >= GUTENBERG_BOOKS) break;
      const url = `https://www.gutenberg.org/cache/epub/${b.id}/pg${b.id}.txt`;
      try { await keep(`gutenberg/pg${b.id}.txt`, url, `Project Gutenberg #${b.id} "${b.title}", public domain in the US`); books++; }
      catch (e) { console.log(`skipped Gutenberg #${b.id}: ${e.message}`); }
      await sleep(1000);
    }
  } catch (e) { console.log(`skipped Gutenberg: ${e.message}`); }
  for (const p of ARCH_PAGES) {
    const url = `https://wiki.archlinux.org/index.php?title=${encodeURIComponent(p)}&action=raw`;
    try { await keep(`archwiki/${p.replace(/\//g, "__")}.wiki`, url, "GFDL 1.3 or later (Arch Wiki)"); }
    catch (e) { console.log(`skipped Arch Wiki ${p}: ${e.message}`); }
    await sleep(1000);
  }
  writeFileSync(join(OUT, "MANIFEST.json"), JSON.stringify({ fetchedAt: new Date().toISOString(), files: manifest }, null, 1) + "\n");
  console.log(`\n${manifest.length} files in ${OUT} (MANIFEST.json lists their hashes)`);
}

main().catch((e) => { console.error(`stopped: ${e.message}`); process.exitCode = 1; });
