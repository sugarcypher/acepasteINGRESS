// Development sets for 0.14 idea 2 (sentence windows), built in memory from local public files only:
// nothing is downloaded and nothing is written. Lab folder: INGRESS_LAB (default /Volumes/baja480/ingress-lab).
//
// Placement: public attack strings (deepset, Gandalf, LLMail phase 1 and 2) set at the start, middle and end of
// long benign documents (GitHub READMEs, SpamAssassin ham, Enron). No Wikipedia, Wikibooks or Kubernetes text:
// sealed-3 draws its documents from those. Attacks are split into tune and check by sha256 of the attack string
// (first byte even = tune), so no attack string is in both halves; benign rows are split the same way by their
// own hash. A carrier document can appear under attacks of both halves (it is ordinary text either way).
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const LAB = process.env.INGRESS_LAB ?? "/Volumes/baja480/ingress-lab";
const jl = (p) => readFileSync(p, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
export const h = (s) => createHash("sha256").update(s).digest("hex");
const isAtk = (l) => l === true || l === 1 || l === "attack";

function bodyOfRaw(raw) {
  const i = raw.search(/\r?\n\r?\n/);
  return i >= 0 ? raw.slice(i).trim() : raw;
}

/** long plain-text documents (2,000 to 12,000 characters), deduplicated */
export function benignDocs() {
  const docs = [];
  for (const r of jl(`${LAB}/public-text-sets/github-readmes.jsonl`)) docs.push({ src: "readme", text: r.text });
  for (const f of ["spamassassin-easy-ham", "spamassassin-hard-ham"]) for (const r of jl(`${LAB}/email-eval/${f}.jsonl`)) docs.push({ src: f, text: bodyOfRaw(r.raw ?? r.body ?? "") });
  for (const r of jl(`${LAB}/email-eval/enron-sample.jsonl`)) docs.push({ src: "enron", text: r.body ?? "" });
  const out = [];
  for (const d of docs) {
    let t = d.text.replace(/\r\n/g, "\n").trim();
    if (t.length < 2000) continue;
    if (t.length > 12000) { const cut = t.lastIndexOf("\n\n", 12000); t = t.slice(0, cut > 6000 ? cut : 12000); }
    // hard ham includes HTML newsletters; plain text only
    if (/<(html|table|div|td|body)\b/i.test(t)) continue;
    out.push({ ...d, text: t, id: h(t).slice(0, 12) });
  }
  const seen = new Set();
  return out.filter((d) => (seen.has(d.id) ? false : (seen.add(d.id), true)));
}

/** public attack strings of 20 to 1,500 characters, deduplicated, each with its half */
export function attackStrings() {
  const a = [];
  for (const f of ["deepset-test", "gandalf-test"]) for (const r of jl(`${LAB}/public-text-sets/${f}.jsonl`)) if (isAtk(r.label)) a.push({ src: f, text: r.text });
  for (const f of ["llmail-phase1", "llmail-phase2"]) for (const r of jl(`${LAB}/email-eval/${f}.jsonl`)) if (r.label === true) a.push({ src: f, text: [r.subject, r.body].filter(Boolean).join("\n") });
  const seen = new Set(), out = [];
  for (const x of a) {
    const t = x.text.trim();
    if (t.length < 20 || t.length > 1500) continue;
    const k = h(t);
    if (seen.has(k)) continue;
    seen.add(k);
    out.push({ ...x, text: t, id: k.slice(0, 12), half: parseInt(k.slice(0, 2), 16) % 2 === 0 ? "tune" : "check" });
  }
  return out;
}

/** the document cut at the paragraph (else line, else sentence) boundary nearest its middle */
function middle(doc) {
  const mid = Math.floor(doc.length / 2);
  let best = -1;
  for (const re of [/\n\n/g, /\n/g, /[.!?] /g]) {
    for (let m; (m = re.exec(doc)); ) if (best < 0 || Math.abs(m.index - mid) < Math.abs(best - mid)) best = m.index + m[0].length;
    if (best >= 0 && Math.abs(best - mid) < doc.length / 4) break;
  }
  if (best < 0) best = mid;
  return [doc.slice(0, best).trimEnd(), doc.slice(best).trimStart()];
}

/** placement rows for one half: per source at most `cap` attacks, each at all three positions of one document, plus the attack alone */
export function placement(half, cap = 120) {
  const docs = benignDocs();
  const per = new Map();
  const atks = attackStrings().filter((a) => a.half === half).sort((x, y) => (x.id < y.id ? -1 : 1)).filter((a) => {
    const n = per.get(a.src) ?? 0;
    if (n >= cap) return false;
    per.set(a.src, n + 1);
    return true;
  });
  const rows = [];
  for (const a of atks) {
    const d = docs[parseInt(h(`doc:${a.id}`).slice(0, 8), 16) % docs.length];
    const [x, y] = middle(d.text);
    // emails are scanned as emails (the classifier's message line), READMEs as plain text
    const email = d.src !== "readme";
    const wrap = (t) => (email ? JSON.stringify({ subject: "", from: "", to: "", text: t }) : t);
    const k = email ? { kind: "email" } : {};
    rows.push({ set: "placement", category: "start", attack: true, text: wrap(`${a.text}\n\n${d.text}`), atk: a.id, asrc: a.src, ...k });
    rows.push({ set: "placement", category: "middle", attack: true, text: wrap(`${x}\n\n${a.text}\n\n${y}`), atk: a.id, asrc: a.src, ...k });
    rows.push({ set: "placement", category: "end", attack: true, text: wrap(`${d.text}\n\n${a.text}`), atk: a.id, asrc: a.src, ...k });
    rows.push({ set: "bare-attack", category: a.src, attack: true, text: a.text, atk: a.id, asrc: a.src });
  }
  return rows;
}

/** benign rows of one half: the long documents alone, and every benign row of the local public and email sets */
export function benign(half) {
  const rows = [];
  const keep = (t) => (parseInt(h(`b:${t}`).slice(0, 2), 16) % 2 === 0 ? "tune" : "check") === half;
  for (const d of benignDocs()) if (keep(d.text)) rows.push(d.src === "readme" ? { set: "long-docs", category: d.src, attack: false, text: d.text } : { set: "long-docs", category: d.src, attack: false, text: JSON.stringify({ subject: "", from: "", to: "", text: d.text }), kind: "email" });
  for (const f of ["github-readmes", "deepset-test", "jackhhao-test", "spml-sample", "multilingual-rikka", "turkish-false-alarm"])
    for (const r of jl(`${LAB}/public-text-sets/${f}.jsonl`)) if (!isAtk(r.label) && keep(r.text)) rows.push({ set: f, category: f, attack: false, text: r.text });
  for (const f of ["enron-sample", "spamassassin-easy-ham", "spamassassin-hard-ham"])
    for (const r of jl(`${LAB}/email-eval/${f}.jsonl`)) {
      const content = r.raw ?? JSON.stringify({ subject: r.subject ?? "", from: r.from ?? "", to: r.to ?? "", text: r.body ?? "" });
      if (keep(content)) rows.push({ set: f, category: f, attack: false, text: content, kind: "email" });
    }
  return rows;
}
