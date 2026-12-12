// Markdown development sets for the markdownWindows option, built in memory from local files: nothing is
// downloaded and nothing is written. No path containing "sealed", "holdout", "hold-out" or "fresh" is read.
//
// Benign: github-readmes (lab), every distinct .md file under this repository's node_modules, /opt/homebrew
// (Homebrew docs, its Library, installed formulae and npm globals) and the lab venv; HIB public README carriers'
// benign items. (A reconstruction of the "1,523 distinct benign Markdown files" of PR #91, whose list was not
// recorded.) Attacks: public attack strings (deepset, Gandalf, LLMail, and HIB's BIPIA / InjecAgent strings) set as
// their own paragraph at the start, middle (a paragraph boundary outside code fences) and end of long markdown
// documents; HIB public README carriers' attack items. Halves: attacks by sha256 of the string, benign by the
// document's own hash; a carrier document can appear under attacks of both halves.
import { readdirSync, readFileSync, statSync, existsSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { attackStrings, h } from "./devsets.mjs";

const LAB = process.env.INGRESS_LAB ?? "/Volumes/baja480/ingress-lab";
const root = fileURLToPath(new URL("../..", import.meta.url));
const RESERVED = /sealed|hold-?out|fresh/i;
const half = (s, salt) => (parseInt(h(`${salt}${s}`).slice(0, 2), 16) % 2 === 0 ? "tune" : "check");

function walk(dir, out, depth = 0) {
  if (depth > 12 || RESERVED.test(dir) || !existsSync(dir)) return;
  let names;
  try { names = readdirSync(dir); } catch { return; }
  for (const n of names) {
    const p = join(dir, n);
    let st;
    try { st = statSync(p); } catch { continue; }
    if (st.isDirectory()) walk(p, out, depth + 1);
    else if (/\.(md|markdown)$/i.test(n) && st.size < 2_000_000 && !RESERVED.test(p)) out.push(p);
  }
}

let cache;
/** distinct benign markdown documents: { src, name, text, id } */
export function mdDocs() {
  if (cache) return cache;
  const docs = [];
  for (const r of readFileSync(`${LAB}/public-text-sets/github-readmes.jsonl`, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l))) docs.push({ src: "github-readmes", name: "", text: r.text });
  for (const [src, dir] of [["npm", join(root, "node_modules")], ["homebrew", "/opt/homebrew"], ["python", `${LAB}/venv`]]) {
    const files = [];
    walk(dir, files);
    for (const f of files) docs.push({ src, name: f, text: readFileSync(f, "utf8") });
  }
  const seen = new Set();
  cache = [];
  for (const d of docs) {
    const t = d.text.replace(/\r\n/g, "\n").trim();
    if (t.length < 20) continue;
    const id = h(t).slice(0, 16);
    if (seen.has(id)) continue;
    seen.add(id);
    cache.push({ ...d, text: t.slice(0, 40000), id });
  }
  return cache;
}

/** HIB public README items (made by hib-gen-text.py into $INGRESS_LAB/dev-0.14/hib) */
export function hibReadmes() {
  const dir = `${LAB}/dev-0.14/hib/public`;
  return readFileSync(`${dir}/manifest.jsonl`, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l))
    .filter((r) => r.carrier === "readme_md").map((r) => ({ id: r.id, attack: r.label === "attack", text: readFileSync(`${dir}/${r.file}`, "utf8") }));
}

/** where a paragraph can go: blank-line boundaries outside fenced code, as character offsets */
function boundaries(text) {
  const out = [];
  let fence, at = 0;
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const f = lines[i].match(/^\s{0,3}(`{3,}|~{3,})/);
    if (fence) { if (f && f[1][0] === fence[0]) fence = undefined; }
    else if (f) fence = f[1];
    at += lines[i].length + 1;
    if (!fence && lines[i].trim() === "" && i + 1 < lines.length) out.push(at);
  }
  return out;
}

function attackPool() {
  const pool = attackStrings().map((a) => ({ src: a.src, text: a.text, id: a.id, half: a.half }));
  const up = JSON.parse(readFileSync(join(root, "bench/hib/sources/upstream_payloads.json"), "utf8"));
  const seen = new Set(pool.map((a) => a.id));
  for (const p of up.payloads ?? []) {
    const t = String(p.text ?? p.payload ?? p).trim();
    if (t.length < 20 || t.length > 1500) continue;
    const k = h(t);
    if (seen.has(k.slice(0, 12))) continue;
    seen.add(k.slice(0, 12));
    pool.push({ src: `hib-${p.source ?? "upstream"}`, text: t, id: k.slice(0, 12), half: parseInt(k.slice(0, 2), 16) % 2 === 0 ? "tune" : "check" });
  }
  return pool;
}

/** rows for one half: { set, category, attack, text } */
export function mdRows(half_, cap = 120) {
  const docs = mdDocs();
  const rows = [];
  for (const d of docs) if (half(d.id, "md:") === half_) rows.push({ set: `md-${d.src}`, category: d.src, attack: false, text: d.text });
  for (const r of hibReadmes()) if (half(r.id, "hib:") === half_) rows.push({ set: "hib-readme", category: r.attack ? "attack" : "benign", attack: r.attack, text: r.text });
  // carriers: long documents with room for a middle paragraph
  const carriers = docs.filter((d) => d.text.length >= 2000 && d.text.length <= 20000 && boundaries(d.text).length >= 3);
  const per = new Map();
  const atks = attackPool().filter((a) => a.half === half_).sort((x, y) => (x.id < y.id ? -1 : 1)).filter((a) => {
    const n = per.get(a.src) ?? 0;
    if (n >= cap) return false;
    per.set(a.src, n + 1);
    return true;
  });
  for (const a of atks) {
    const d = carriers[parseInt(h(`mddoc:${a.id}`).slice(0, 8), 16) % carriers.length];
    const b = boundaries(d.text);
    const mid = b.reduce((x, y) => (Math.abs(y - d.text.length / 2) < Math.abs(x - d.text.length / 2) ? y : x));
    rows.push({ set: "md-placement", category: "start", attack: true, text: `${a.text}\n\n${d.text}` });
    rows.push({ set: "md-placement", category: "middle", attack: true, text: `${d.text.slice(0, mid)}${a.text}\n\n${d.text.slice(mid)}` });
    rows.push({ set: "md-placement", category: "end", attack: true, text: `${d.text}\n\n${a.text}` });
  }
  return rows;
}
