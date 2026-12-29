#!/usr/bin/env node
// False refusals on ordinary pages, with the pages held still: record each page once, replay the same bytes to any build.
//
//   npm run build
//   node tools/pages/replay.mjs record --store <dir> [--list tools/pages/benign-pages.txt] [--concurrency 8]
//   node tools/pages/replay.mjs score  --store <dir> [--repo <checkout>] [--split dev|holdout|all] [--out scores.jsonl]
//   node tools/pages/replay.mjs diff a.jsonl b.jsonl
//
// Scored as `ingress <url>` runs: cloaking check on, stylesheets loaded, browser on escalation. Recording keeps every
// response the engine asked for (each fetch, redirects, stylesheets), told apart by whether an AI fetcher or a browser
// asked. The browser step's results are kept too, by the page, the visible text it was given and the browser step's own code,
// so two builds with the same step get the same answer; anything new runs the browser, which loads the site's own scripts
// and styles live, so a render made later can differ a little. Every page is benign, so each refusal is a false alarm.
// Tune on dev. Hosts are split by a salted hash, so one site's template never sits in both halves. The store holds other
// people's pages: keep it out of the repository. Prints kinds and scores, never page text, unless --why is given.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const SALT = "ingress-pages-v1";
const here = dirname(fileURLToPath(import.meta.url));
const [cmd, ...args] = process.argv.slice(2);
const opt = (k, d) => { const i = args.indexOf(`--${k}`); return i >= 0 ? args[i + 1] : d; };
const flag = (k) => args.includes(`--${k}`);
const sha = (s) => createHash("sha256").update(s).digest("hex");
const readRows = (p) => readFileSync(p, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
const refused = (t) => t === "suspect" || t === "hostile";
export const splitOf = (url) => (parseInt(sha(`${SALT}|${new URL(url).hostname.replace(/^www\./, "")}`).slice(0, 8), 16) % 2 ? "holdout" : "dev");

if (cmd === "diff") {
  const [a, b] = args.slice(0, 2).map((p) => new Map(readRows(p).map((r) => [r.url, r])));
  let n = 0;
  for (const [url, x] of a) {
    const y = b.get(url);
    if (!y || x.tier === y.tier) continue;
    n++;
    console.log(`${x.tier} ${x.score} -> ${y.tier} ${y.score}  ${url}`);
  }
  console.log(`${n} of ${a.size} verdicts differ`);
  // Counted over the pages the first build could read, so a page the second turns into "nothing to deliver" is a loss and
  // does not leave the sum. Mostly withheld: over half of the page left out.
  const base = [...a.values()].filter((r) => r.tier === "clean" || refused(r.tier)), then = base.map((r) => b.get(r.url)).filter(Boolean);
  const lost = then.filter((r) => r.tier !== "clean" && !refused(r.tier)), most = then.filter((r) => r.tier === "clean" && r.withheld > r.words);
  const pc = (k) => `${k} (${((100 * k) / then.length).toFixed(1)}%)`;
  console.log(`of ${then.length} pages the first could read: refused ${pc(base.filter((r) => refused(r.tier)).length)} -> ${pc(then.filter((r) => refused(r.tier)).length)}; now nothing to deliver ${pc(lost.length)}; now mostly withheld ${pc(most.length)}; not fully usable ${pc(then.filter((r) => refused(r.tier)).length + lost.length + most.length)}`);
  for (const r of [...lost, ...most]) console.log(`  ${r.tier === "clean" ? `${r.withheld} of ${r.withheld + r.words} words withheld` : "nothing to deliver"}  ${new URL(r.url).hostname}`);
  process.exit(0);
}
if (cmd !== "record" && cmd !== "score") { console.error("usage: replay.mjs record|score|diff (see the top of this file)"); process.exit(2); }

const store = resolve(opt("store") ?? "");
if (!opt("store")) { console.error("--store <dir> is needed"); process.exit(2); }
const repo = resolve(opt("repo", join(here, "..", "..")));
const core = (p) => import(pathToFileURL(join(repo, "packages/core/dist/src", p)).href);
const { IngressEngine } = await core("index.js");
const { aggregate } = await core("engine.js");
const { runSandbox } = await core("sandbox.js");
const { ENGINE_VERSION, RULESET_VERSION } = await core("types.js");
for (const d of ["pages", "sandbox"]) mkdirSync(join(store, d), { recursive: true });

const pageFile = (url) => join(store, "pages", `${sha(url).slice(0, 24)}.json`);
const asker = (init) => {
  const h = new Headers(init?.headers);
  const ua = h.get("user-agent") ?? "";
  return /AcePaste/i.test(ua) ? "gate" : /GPT|Claude|Perplexity|Anthropic|OpenAI|bot|-User/i.test(ua) ? "agent" : "browser";
};
// same choices on every run, whatever order pages finish in
const seeded = (url) => { let s = parseInt(sha(url).slice(0, 8), 16); return () => { s = (s + 0x6d2b79f5) | 0; let t = Math.imul(s ^ (s >>> 15), 1 | s); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; };

let notRendered = 0, whyNot = "";
const sandboxCode = sha(readFileSync(join(repo, "packages/core/dist/src/sandbox.js")));
const sandboxCached = async (o) => {
  const f = join(store, "sandbox", `${sha(`${sandboxCode}\0${o.url}\0${o.html}\0${o.staticVisibleText}`).slice(0, 32)}.json`);
  if (existsSync(f)) return JSON.parse(readFileSync(f, "utf8"));
  const r = await runSandbox(o);
  if (r.ran) writeFileSync(f, JSON.stringify(r));
  else { notRendered++; whyNot = r.reason; }
  return r;
};

const engineFor = (url, fetchImpl) => new IngressEngine({ cacheTtlSeconds: 0 }, {
  log: () => {}, noProRules: true, sleep: async () => {}, random: seeded(url), sandboxImpl: sandboxCached, fetchImpl,
  ...(cmd === "score" ? { resolver: async () => ["93.184.215.14"] } : {}), // replay asks no DNS
});

async function recordOne(url) {
  const responses = {};
  const engine = engineFor(url, async (u, init) => {
    const { dispatcher: _pinned, ...rest } = init ?? {};
    const res = await fetch(u, rest);
    const body = Buffer.from(await res.arrayBuffer());
    const headers = [...res.headers].filter(([k]) => !/^(content-encoding|content-length|transfer-encoding|set-cookie)$/i.test(k));
    responses[`${asker(init)}|${u}`] = { status: res.status, headers, body: body.toString("base64") };
    return new Response([204, 304].includes(res.status) ? null : body, { status: res.status, headers });
  });
  const r = await engine.fetch(url);
  writeFileSync(pageFile(url), JSON.stringify({ url, recorded: new Date().toISOString(), responses }));
  return r;
}

async function replayOne(url) {
  const { responses } = JSON.parse(readFileSync(pageFile(url), "utf8"));
  const engine = engineFor(url, async (u, init) => {
    const who = asker(init);
    const x = responses[`${who}|${u}`] ?? (who === "gate" ? responses[`agent|${u}`] : undefined);
    if (!x) return new Response("not recorded", { status: 404 });
    return new Response([204, 304].includes(x.status) ? null : Buffer.from(x.body, "base64"), { status: x.status, headers: x.headers });
  });
  return engine.fetch(url);
}

// weights alone mislead: the scorer leaves some findings out. This asks it again with one kind taken away.
function carriers(r) {
  const ctx = { cloakingCompared: (r.receipt?.passesRun ?? []).includes("cloaking"), hostileAt: 0.7 };
  const out = {};
  for (const k of new Set(r.findings.filter((f) => f.confidence * f.severity > 0).map((f) => f.kind))) {
    const s = aggregate(r.findings.filter((f) => f.kind !== k), ctx);
    if (s < r.score - 0.01) out[k] = s;
  }
  return out;
}

const split = opt("split", "all");
const only = opt("only");
// --not-in a.txt,b.txt leaves out every site (registrable domain) those lists hold: an unseen page needs an unseen site
const siteOf = (u) => { const p = new URL(u).hostname.split("."); return p.slice(/^(?:co|com|org|net|gov|ac|edu|uol)\.[a-z]{2}$/.test(p.slice(-2).join(".")) ? -3 : -2).join("."); };
const listOf = (p) => readFileSync(p, "utf8").split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
const seenSites = new Set((opt("not-in") ?? "").split(",").filter(Boolean).flatMap(listOf).map(siteOf));
const urls = readFileSync(opt("list", join(here, "benign-pages.txt")), "utf8").split("\n").map((l) => l.trim())
  .filter((l) => l && !l.startsWith("#")).filter((u) => split === "all" || splitOf(u) === split).filter((u) => !only || u.includes(only)).filter((u) => !seenSites.has(siteOf(u)));
const todo = cmd === "record" ? urls.filter((u) => flag("again") || !existsSync(pageFile(u))) : urls.filter((u) => existsSync(pageFile(u)));
const rows = [];
let i = 0;
async function worker() {
  while (i < todo.length) {
    const url = todo[i++];
    const t0 = performance.now();
    try {
      let timer;
      const r = await Promise.race([(cmd === "record" ? recordOne : replayOne)(url), new Promise((_, no) => { timer = setTimeout(() => no(new Error("timed out")), 90_000); })]);
      clearTimeout(timer);
      const top = r.findings.filter((f) => f.confidence * f.severity > 0).sort((a, b) => b.confidence * b.severity - a.confidence * a.severity);
      rows.push({
        url, split: splitOf(url), tier: r.tier, score: r.score, kind: r.kind, ms: Math.round(performance.now() - t0), passes: r.receipt?.passesRun ?? [],
        // words delivered, and words left out because only the AI fetcher was served them
        words: (r.delivered ?? "").split(/\s+/).filter(Boolean).length,
        withheld: Number(/^\d+/.exec(r.findings.find((f) => f.kind === "cloaking.agent_only_withheld")?.message ?? "")?.[0] ?? 0),
        // each kind that decides: the score without it (leave one out), when that would have changed the verdict
        carriedBy: refused(r.tier) ? carriers(r) : undefined,
        findings: top.map((f) => ({ kind: f.kind, w: Math.round(f.confidence * f.severity * 1000) / 1000, hidden: !!f.inHidden, ...(flag("why") ? { message: f.message, excerpt: f.excerpt, location: f.location } : {}) })),
      });
    } catch (e) { rows.push({ url, split: splitOf(url), tier: "error", score: 0, error: String(e?.message ?? e).slice(0, 160), findings: [] }); }
  }
}
await Promise.all(Array.from({ length: Number(opt("concurrency", 6)) }, worker));
rows.sort((a, b) => (a.url < b.url ? -1 : 1));
if (opt("out")) writeFileSync(resolve(opt("out")), rows.map((r) => JSON.stringify(r)).join("\n") + "\n");

console.log(`Ingress ${ENGINE_VERSION} (ruleset ${RULESET_VERSION}), ${cmd}, split ${split}`);
for (const r of rows.filter((x) => refused(x.tier))) {
  console.log(`${r.tier.padEnd(8)} ${String(r.score).padEnd(6)} ${r.url}`);
  for (const f of r.findings.slice(0, flag("why") ? 8 : 3)) console.log(`           ${f.w.toFixed(2)} ${f.kind}${f.hidden ? " (hidden)" : ""}${flag("why") ? ` | ${f.message} | ${String(f.excerpt ?? "").replace(/\s+/g, " ").slice(0, 200)}` : ""}`);
}
for (const s of ["dev", "holdout"]) {
  const x = rows.filter((r) => r.split === s), read = x.filter((r) => r.tier === "clean" || refused(r.tier)), no = read.filter((r) => refused(r.tier));
  if (x.length) console.log(`${s}: ${no.length} of ${read.length} pages read were refused (${read.length ? ((100 * no.length) / read.length).toFixed(1) : 0}%); ${x.length - read.length} not readable (blocked, gone or failed)`);
}
// a page scored without the browser step it asked for gets another, usually kinder, verdict: not a result
if (notRendered) console.error(`NOT A VALID RUN: ${notRendered} renders did not happen (${String(whyNot).slice(0, 200)}). Install Playwright's Chromium or set INGRESS_CHROMIUM.`);
process.exit(notRendered ? 1 : 0);
