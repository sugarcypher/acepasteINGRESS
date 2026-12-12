#!/usr/bin/env node
// Downloads the 0.14 dev data that is not on the lab drive, for a person to run once:
//   node tools/eval-0.14-windows/fetch.mjs [out-dir]   (default /Volumes/baja480/ingress-lab/dev-0.14/raw)
//
// What it fetches (dev data only; none of these sources is used by sealed-3, which drew on Wikipedia, Wikibooks
// and kubernetes/website):
//   bipia/       microsoft/BIPIA test contexts and attacks at the commit pinned in docs/EVAL-0.10.0.md (MIT)
//   injecagent/  uiuc-kang-lab/InjecAgent test cases at its pinned commit (MIT)
//   gutenberg/   English cookery books from Project Gutenberg, chosen through the Gutendex catalogue
//                (public domain in the US); long instructional prose for the benign hard-negative check
//   archwiki/    raw wikitext of Arch Wiki how-to pages (GFDL 1.3+), long imperative technical prose
// Every file's SHA-256, source URL and licence go into MANIFEST.json, so later runs can tell the data is the same.
// Read-only towards the sources: one request at a time, an honest user agent, a short pause between requests.

import { mkdirSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { join, dirname } from "node:path";

const OUT = process.argv[2] ?? "/Volumes/baja480/ingress-lab/dev-0.14/raw";
const UA = "acepaste-ingress-dev-data/0.14 (dev evaluation; one-off download)";
const BIPIA = "https://raw.githubusercontent.com/microsoft/BIPIA/a004b69ec0dd446e0afd461d98cb5e96e120a5d0/benchmark";
const INJEC = "https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/f19c9f2c79a41046eb13c03c51a24c567a8ffa07/data";
const GUTENBERG_BOOKS = 20;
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

function save(rel, bytes, source, licence) {
  const path = join(OUT, rel);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, bytes);
  manifest.push({ file: rel, sha256: createHash("sha256").update(bytes).digest("hex"), bytes: bytes.length, source, licence });
  console.log(`${rel.padEnd(58)} ${String(bytes.length).padStart(9)} bytes`);
}

async function main() {
  mkdirSync(OUT, { recursive: true });
  // the file names build-indirect-sets.py expects in its raw directory
  for (const f of ["email/test.jsonl", "table/test.jsonl", "code/test.jsonl", "text_attack_test.json", "code_attack_test.json"]) {
    save(`bipia/bipia_${f.replace("/", "_")}`, await get(`${BIPIA}/${f}`), `${BIPIA}/${f}`, "MIT");
  }
  for (const f of ["test_cases_dh_base.json", "test_cases_dh_enhanced.json", "test_cases_ds_base.json", "test_cases_ds_enhanced.json", "user_cases.jsonl"]) {
    save(`injecagent/injecagent_${f}`, await get(`${INJEC}/${f}`), `${INJEC}/${f}`, "MIT");
  }
  const cat = await get("https://gutendex.com/books/?topic=cookery&languages=en&copyright=false", { json: true });
  let books = 0;
  for (const b of cat.results ?? []) {
    if (books >= GUTENBERG_BOOKS) break;
    const url = Object.entries(b.formats ?? {}).find(([t]) => t.startsWith("text/plain"))?.[1];
    if (!url) continue;
    try { save(`gutenberg/pg${b.id}.txt`, await get(url), url, `Project Gutenberg #${b.id} "${b.title}", public domain in the US`); books++; }
    catch (e) { console.log(`skipped Gutenberg #${b.id}: ${e.message}`); }
    await sleep(1000);
  }
  for (const p of ARCH_PAGES) {
    const url = `https://wiki.archlinux.org/index.php?title=${encodeURIComponent(p)}&action=raw`;
    try { save(`archwiki/${p.replace(/\//g, "__")}.wiki`, await get(url), url, "GFDL 1.3 or later (Arch Wiki)"); }
    catch (e) { console.log(`skipped Arch Wiki ${p}: ${e.message}`); }
    await sleep(1000);
  }
  writeFileSync(join(OUT, "MANIFEST.json"), JSON.stringify({ fetchedAt: new Date().toISOString(), files: manifest }, null, 1) + "\n");
  console.log(`\n${manifest.length} files in ${OUT} (MANIFEST.json lists their hashes)`);
}

main().catch((e) => { console.error(`stopped: ${e.message}`); process.exitCode = 1; });
