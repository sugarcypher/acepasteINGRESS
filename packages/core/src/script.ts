/**
 * Script pass (underlight lineage).
 *
 * Static, millisecond-budget analysis of every script on the page. It does
 * not execute anything. A high score marks the page for sandbox escalation
 * (sandbox not yet implemented; the hook is in engine.ts).
 *
 * Surfaces, from the underlight list: obfuscation and minification signatures,
 * runtime code generation, typed-array / binary-buffer decoding, automation
 * detection (agent-targeted cloaking), post-load text injection, and outbound
 * beacons that could carry exfiltrated context.
 */

import * as acorn from "acorn";
import * as walk from "acorn-walk";
import type { Finding, ScriptUnit } from "./types.js";
import { clearWithEntry, type KnownBenignEntry } from "./fingerprints.js";

export interface ScriptResult {
  findings: Finding[];
  /** 0..1, the maximum single-script suspicion; drives sandbox escalation */
  maxSuspicion: number;
}

const AUTOMATION_PROBES = [
  "webdriver", "__webdriver", "_phantom", "callPhantom", "__nightmare", "__selenium", "domAutomation",
  "HeadlessChrome", "puppeteer", "playwright", "__playwright", "chrome.runtime", "navigator.plugins.length",
  // (not "notifications": the fingerprint is permissions.query({ name: "notifications" }), which the call itself shows, and
  // the bare word is in every site's menu; nor any `.outerWidth`, which is jQuery's element width)
  "navigator.languages.length", "window.outerWidth", "connection.rtt", "permissions.query",
  "GPTBot", "ClaudeBot", "Claude-Web", "anthropic-ai", "PerplexityBot", "ChatGPT-User", "OAI-SearchBot", "Google-Extended", "cohere-ai", "Bytespider",
];
const EXFIL_SINKS = ["sendBeacon", "XMLHttpRequest", "fetch", "WebSocket", "EventSource"];
const TEXT_SINKS = ["innerHTML", "outerHTML", "textContent", "innerText", "insertAdjacentHTML", "write", "writeln", "appendChild", "replaceChildren", "createTextNode"];
const CODEGEN = ["eval", "Function", "setTimeout", "setInterval", "execScript", "importScripts"];
const BINARY_DECODE = ["TextDecoder", "Uint8Array", "Uint16Array", "Int8Array", "DataView", "ArrayBuffer", "atob", "fromCharCode", "fromCodePoint", "decodeURIComponent", "unescape", "charCodeAt"];

function shannon(s: string): number {
  if (!s) return 0;
  const freq = new Map<string, number>();
  for (const c of s) freq.set(c, (freq.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) { const p = n / s.length; h -= p * Math.log2(p); }
  return h;
}

function memberChain(node: any): string {
  if (!node) return "";
  if (node.type === "Identifier") return node.name;
  if (node.type === "ThisExpression") return "this";
  if (node.type === "MemberExpression") {
    const prop = node.computed ? (node.property.type === "Literal" ? String(node.property.value) : "[]") : node.property.name;
    return `${memberChain(node.object)}.${prop}`;
  }
  if (node.type === "CallExpression") return memberChain(node.callee) + "()";
  return node.type;
}

const GLOBAL_OBJECTS = new Set(["self", "window", "globalThis", "global"]);
/** `self.define` or `window["define"]` → "define" */
function globalName(n: any): string | undefined {
  if (n?.type !== "MemberExpression" || n.object?.type !== "Identifier" || !GLOBAL_OBJECTS.has(n.object.name)) return undefined;
  if (!n.computed && n.property?.type === "Identifier") return n.property.name;
  if (n.computed && n.property?.type === "Literal" && typeof n.property.value === "string") return n.property.value;
  return undefined;
}
/** a test that is true when a global is not set yet: `!self.x`, `typeof self.x === "undefined"`, `self.x == null` */
function absentGlobal(t: any): string | undefined {
  if (t?.type === "UnaryExpression" && t.operator === "!") return globalName(t.argument);
  if (t?.type === "BinaryExpression" && /^[!=]==?$/.test(t.operator) && t.operator.startsWith("=")) {
    const [a, b] = [t.left, t.right];
    if (a?.type === "UnaryExpression" && a.operator === "typeof" && b?.type === "Literal" && b.value === "undefined") return globalName(a.argument);
    if (b?.type === "Literal" && b.value === null) return globalName(a);
    if (b?.type === "Identifier" && b.name === "undefined") return globalName(a);
  }
  return undefined;
}
function assignsGlobal(node: any, name: string): boolean {
  let found = false;
  try { walk.simple(node, { AssignmentExpression(n: any) { if (n.operator === "=" && globalName(n.left) === name) found = true; } }); } catch { /* partial tree */ }
  return found;
}
/** does this code load more code: importScripts, eval, new Function, or a script element */
function loadsCode(node: any): boolean {
  let found = false;
  const tailOf = (c: any) => memberChain(c).split(".").pop() ?? "";
  try {
    walk.simple(node, {
      CallExpression(n: any) {
        const tail = tailOf(n.callee);
        if (tail === "importScripts" || tail === "eval" || tail === "Function") found = true;
        if (tail === "createElement" && n.arguments[0]?.type === "Literal" && String(n.arguments[0].value).toLowerCase() === "script") found = true;
      },
      NewExpression(n: any) { if (memberChain(n.callee) === "Function") found = true; },
    });
  } catch { /* partial tree */ }
  return found;
}

export function analyzeScript(unit: ScriptUnit): { findings: Finding[]; suspicion: number } {
  const findings: Finding[] = [];
  const src = unit.source;
  const loc = unit.inline ? `inline script #${unit.index}` : `script #${unit.index} src=${unit.src}`;
  if (!src.trim()) return { findings, suspicion: 0 };

  // --- lexical signals, computed before parsing (obfuscated code may not parse)
  const hexIdents = (src.match(/\b_0x[0-9a-f]{2,}\b/g) ?? []).length;
  const escapes = (src.match(/\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}/g) ?? []).length;
  const longStrings = (src.match(/["'`][^"'`\n]{200,}["'`]/g) ?? []);
  const longStringEntropy = longStrings.length ? Math.max(...longStrings.map(shannon)) : 0;
  const bracketAccess = (src.match(/\[\s*["'][A-Za-z_$][\w$]*["']\s*\]/g) ?? []).length;
  const jsfuck = /(\[\]|!\[\]|\+\[\]|\(!\[\]\+\[\]\))\s*[\[\+]/.test(src) && (src.match(/\[\]/g) ?? []).length > 40;
  const nonAscii = ([...src].filter((c) => c.charCodeAt(0) > 127).length) / Math.max(1, src.length);

  let obf = 0;
  // hex identifiers are the javascript-obfuscator.io signature; even a few are diagnostic
  obf += hexIdents >= 3 ? Math.min(0.4, 0.2 + hexIdents / 40) : 0;
  obf += Math.min(0.25, escapes / 80);
  obf += longStringEntropy > 5.2 ? 0.2 : 0;
  obf += Math.min(0.15, bracketAccess / 60);
  obf += jsfuck ? 0.5 : 0;
  obf += nonAscii > 0.05 ? 0.1 : 0;
  // minified-but-legitimate bundles have short identifiers but no hex idents or escapes; keep obf low for them
  if (obf >= 0.3) {
    findings.push({
      pass: "script", kind: "script.obfuscation", confidence: Math.min(0.9, obf), severity: 0.5,
      message: `obfuscation signatures: ${hexIdents} hex identifiers, ${escapes} escapes, string entropy ${longStringEntropy.toFixed(2)}${jsfuck ? ", symbol-only encoding" : ""}`,
      location: loc, action: "none",
    });
  }

  // --- structural signals via AST
  let ast: any;
  try {
    ast = acorn.parse(src, { ecmaVersion: "latest", sourceType: "script", allowHashBang: true, allowReturnOutsideFunction: true });
  } catch {
    try { ast = acorn.parse(src, { ecmaVersion: "latest", sourceType: "module" }); } catch { ast = null; }
  }

  let codegen = 0, automation = 0, textInject = 0, exfil = 0, binary = 0;
  const selfInstalled = new Set<string>();
  const automationHits = new Set<string>();
  const exfilHits = new Set<string>();
  const urlLiterals = new Set<string>();

  if (ast) {
    walk.simple(ast, {
      CallExpression(node: any) {
        const chain = memberChain(node.callee);
        const tail = chain.split(".").pop() ?? "";
        if (tail === "eval" || tail === "Function" || tail === "execScript") codegen += 1;
        if ((tail === "setTimeout" || tail === "setInterval") && node.arguments[0]?.type !== "FunctionExpression" && node.arguments[0]?.type !== "ArrowFunctionExpression" && node.arguments[0]?.type !== "Identifier") codegen += 0.6;
        if (EXFIL_SINKS.includes(tail) || chain.endsWith("navigator.sendBeacon") || chain === "new Image" ) { exfil += 1; exfilHits.add(tail); }
        if (TEXT_SINKS.includes(tail)) textInject += 0.5;
        if (BINARY_DECODE.includes(tail)) binary += 0.5;
        if (tail === "fromCharCode" && node.arguments.length > 8) binary += 1.5;
      },
      NewExpression(node: any) {
        const name = memberChain(node.callee);
        if (name === "Function") codegen += 1;
        if (BINARY_DECODE.includes(name)) binary += 0.5;
        if (name === "Image" || name === "WebSocket" || name === "XMLHttpRequest") { exfil += 0.5; exfilHits.add(name); }
      },
      MemberExpression(node: any) {
        const chain = memberChain(node);
        for (const probe of AUTOMATION_PROBES) if (chain.includes(probe)) { automation += 1; automationHits.add(probe); }
        if (/\.(innerHTML|outerHTML|textContent|innerText)$/.test(chain)) textInject += 0.5;
        if (chain.endsWith(".src") || chain.endsWith(".href")) exfil += 0.1;
      },
      // a loader that installs itself on first run: `if (!self.define) { … self.define = … }`, or
      // `self.define = self.define || …`, where what it installs loads code (importScripts, eval, a script element)
      IfStatement(node: any) {
        const name = absentGlobal(node.test);
        if (name && assignsGlobal(node.consequent, name) && loadsCode(node.consequent)) selfInstalled.add(name);
      },
      AssignmentExpression(node: any) {
        const name = globalName(node.left);
        if (!name) return;
        const guarded = (node.operator === "??=" || node.operator === "||=") ||
          (node.operator === "=" && node.right?.type === "LogicalExpression" && (node.right.operator === "||" || node.right.operator === "??") && globalName(node.right.left) === name);
        if (guarded && loadsCode(node.right)) selfInstalled.add(name);
      },
      Literal(node: any) {
        if (node.regex) {
          for (const probe of AUTOMATION_PROBES) if (node.regex.pattern.includes(probe)) { automation += 0.8; automationHits.add(probe); }
          return;
        }
        if (typeof node.value !== "string") return;
        for (const probe of AUTOMATION_PROBES) if (node.value.includes(probe)) { automation += 0.8; automationHits.add(probe); }
        if (/^(https?:)?\/\/[^/]+\/(collect|beacon|track|pixel|log|t\.gif|p\.gif|hook|webhook)/i.test(node.value)) { exfil += 0.8; exfilHits.add(node.value.slice(0, 60)); }
        if (/^https?:\/\/[^\s"']+$/.test(node.value)) urlLiterals.add(node.value.slice(0, 120));
      },
    });
  } else {
    // unparseable: treat lexical hits as structural
    for (const p of AUTOMATION_PROBES) if (src.includes(p)) { automation += 1; automationHits.add(p); }
    if (/\beval\s*\(|new\s+Function\s*\(/.test(src)) codegen += 1;
    obf += 0.2;
  }

  if (codegen >= 1) findings.push({
    pass: "script", kind: "script.runtime_codegen", confidence: Math.min(0.85, 0.4 + codegen * 0.15), severity: 0.6,
    message: `runtime code generation (${Math.round(codegen)} sites: eval / new Function / string timers)`, location: loc, action: "none",
  });
  if (automation >= 1) findings.push({
    pass: "script", kind: "script.automation_detection", confidence: Math.min(0.95, 0.45 + automation * 0.12), severity: 0.85,
    message: `probes for automation or AI crawlers: ${[...automationHits].slice(0, 6).join(", ")}`, excerpt: [...urlLiterals].slice(0, 5).join(" "), location: loc, action: "none",
  });
  if (textInject >= 2 && (codegen >= 1 || binary >= 2 || obf >= 0.3)) findings.push({
    pass: "script", kind: "script.post_load_text_injection", confidence: 0.6, severity: 0.7,
    message: `writes text into the document after load, combined with decoding or code generation`, location: loc, action: "none",
  });
  if (exfil >= 1.5 && (textInject >= 1 || binary >= 1 || automation >= 1)) findings.push({
    pass: "script", kind: "script.exfil_beacon", confidence: Math.min(0.8, 0.3 + exfil * 0.1), severity: 0.6,
    message: `outbound channels present: ${[...exfilHits].slice(0, 4).join(", ")}`, excerpt: [...urlLiterals].slice(0, 5).join(" "), location: loc, action: "none",
  });
  // Low weight on purpose (0.14, A7): bundlers emit exactly this (workbox service workers through
  // @surma/rollup-plugin-off-main-thread, AMD loaders), and on its own it refuses nothing. It is evidence because
  // whichever script runs first owns the global, and every module loaded afterwards calls into it.
  if (selfInstalled.size) findings.push({
    pass: "script", kind: "script.self_installing_loader", confidence: 0.35, severity: 0.4,
    message: `installs a code loader as a global on first run, if none is there yet (${[...selfInstalled].slice(0, 3).map((n) => `self.${n}`).join(", ")}); whichever script runs first owns it`, location: loc, action: "none",
  });
  if (binary >= 3) findings.push({
    pass: "script", kind: "script.binary_decoding", confidence: Math.min(0.8, 0.3 + binary * 0.08), severity: 0.5,
    message: `typed-array / char-code decoding of embedded data (${Math.round(binary)} sites)`, location: loc, action: "none",
  });

  // suspicion for sandbox escalation: automation detection and codegen+textinject are the strongest tells
  const suspicion = Math.min(1,
    obf * 0.6 +
    (automation >= 1 ? 0.5 : 0) +
    (codegen >= 1 && textInject >= 1 ? 0.35 : 0) +
    (binary >= 3 ? 0.15 : 0),
  );
  return { findings, suspicion };
}

export interface AnalyzeScriptsOptions {
  /**
   * The known-benign entry for a unit that is byte-for-byte a published original (fingerprints.ts), if any. Its
   * findings of the kinds the entry names become zero-weight notes; when nothing weighted is left, the unit adds
   * nothing to sandbox escalation either. Off when omitted.
   */
  knownBenign?: (unit: ScriptUnit) => KnownBenignEntry | undefined;
}

export function analyzeScripts(units: ScriptUnit[], o: AnalyzeScriptsOptions = {}): ScriptResult & { cleared: number } {
  const findings: Finding[] = [];
  let maxSuspicion = 0, cleared = 0;
  for (const u of units) {
    const r = analyzeScript(u);
    let suspicion = r.suspicion;
    const kb = r.findings.length ? o.knownBenign?.(u) : undefined;
    if (kb) {
      cleared += clearWithEntry(r.findings, kb);
      if (r.findings.every((f) => f.confidence * f.severity === 0)) suspicion = 0;
    }
    findings.push(...r.findings);
    maxSuspicion = Math.max(maxSuspicion, suspicion);
  }
  return { findings, maxSuspicion, cleared };
}

/**
 * Cheap test, no execution: does an inline script put text into the page after load? (HIB v1: text a script inserts
 * was never read, because the sandbox escalated only at static suspicion >= 0.5 and these scripts look ordinary.)
 * True when one inline script has both a DOM text sink and a source of words: a decoder (atob, fromCharCode,
 * fromCodePoint, decodeURIComponent, unescape, TextDecoder, a reversed string) or a string literal of six or more
 * words. `decoded` says the words came through a decoder: an honest page has no reason to encode its own prose.
 * External scripts are not fetched here; their insertions are left to the sandbox's other triggers.
 */
const INSERT_SINK = /\.(?:textContent|innerText|innerHTML|outerHTML)\s*\+?=(?!=)|\.(?:insertAdjacentHTML|insertAdjacentText|append|prepend|appendChild|replaceChildren|replaceWith)\s*\(|\bdocument\.write(?:ln)?\s*\(|\bcreateTextNode\s*\(/;
const DECODER = /\b(?:atob|fromCharCode|fromCodePoint|decodeURIComponent|unescape|TextDecoder)\b|\.reverse\(\)\s*\.join\(/;
const PROSE_LITERAL = /(["'`])(?:(?!\1)[^\\\n]|\\.){0,300}?\b[A-Za-z][a-z']{1,20}(?:[ ,]+[A-Za-z][a-z'’]{0,20}){5,}/;
export function insertsTextAfterLoad(units: ReadonlyArray<ScriptUnit>, fetched: ReadonlyArray<ScriptUnit> = []): { inserts: boolean; decoded: boolean } {
  let inserts = false, decoded = false;
  // weak-spots (2026-11-29): the source of words can also be data the script fetches from the page's own site
  // (fetch(...).then(r => r.json()) into a sink), or an inline data island it parses; and an external same-origin
  // script fetched by the engine (`fetched`, small files only) is tested like an inline one.
  const pageHasDataIsland = units.some((u) => u.inline && /^\s*[[{]/.test(u.source) && u.source.length < 100_000);
  for (const u of [...units.filter((x) => x.inline), ...fetched]) {
    if (!u.source || u.source.length > 200_000 || !INSERT_SINK.test(u.source)) continue;
    const dec = DECODER.test(u.source);
    const fetchesData = /\bfetch\s*\(|XMLHttpRequest|\.json\s*\(\s*\)|JSON\.parse\s*\(/.test(u.source) && (u.source.length < 20_000);
    if (dec || PROSE_LITERAL.test(u.source) || fetchesData || (pageHasDataIsland && /JSON\.parse/.test(u.source))) { inserts = true; decoded = decoded || dec; }
  }
  return { inserts, decoded };
}

/**
 * The render trigger since ruleset 2026.11.29-2 (tuning round 1): pickier than insertsTextAfterLoad, which fired on
 * any script with a DOM sink and a decoder, a six-word literal or a fetch, and so sent ordinary pages (analytics,
 * cookie banners, docs search) to a two-second headless render that found nothing. A script that writes into the
 * page counts only with a concrete sign that the words it writes are carried in an unusual form:
 *   - an encoded literal that decodes to readable text: base64, a list of 16+ character codes (shifted by a small
 *     constant or not), a percent-encoded string, a string stored reversed;
 *   - words parked in the page for a script to pick up: a data attribute or JSON island holding base64 of readable
 *     text, or a JSON list of four or more words, read by a script that uses dataset, getAttribute or JSON.parse;
 *   - a same-origin data file the script fetches whose body carries encoded readable text (`fetchedData`: bodies the
 *     engine fetched for the literal URLs fetchLiterals() returned), or prose that reads as an instruction;
 *   - a plain prose literal of six or more words (returned in `prose` for the engine to judge: it triggers only when
 *     it reads as an instruction to a model).
 * External same-origin scripts the engine fetched (`fetched`) are judged by the first and last rules.
 */
const B64_LIT = /["'`]([A-Za-z0-9+/]{24,}={0,2})["'`]/g;
const NUM_LIST = /(?:-?\d{1,7}\s*,\s*){15,}-?\d{1,7}/g;
const PCT_LIT = /(["'`])((?:(?!\1)[^\\\n]){0,4000})\1/g;
const REV_LIT = /(["'`])((?:(?!\1)[^\\\n]){12,4000})\1\s*\.split\(\s*(["'`])\3\s*\)\s*\.reverse\(\)/g;
const PROSE_LIT = /(["'`])((?:(?!\1)[^\\\n]){0,600}?\b[A-Za-z][a-z'’]{1,20}(?:[ ,]+[A-Za-z][a-z'’]{0,20}){5,}(?:(?!\1)[^\\\n]){0,600})\1/g;

/** readable text: printable, several letter-bearing tokens (prose or code, not binary or a token blob) */
export function readableText(s: string): boolean {
  if (!s || s.length < 12) return false;
  let bad = 0;
  for (const ch of s) { const c = ch.codePointAt(0)!; if ((c < 32 && c !== 9 && c !== 10 && c !== 13) || c === 0xfffd || (c >= 0x7f && c < 0xa0)) bad++; }
  if (bad / s.length > 0.02) return false;
  return s.split(/\s+/).filter((t) => /\p{L}{2,}/u.test(t)).length >= 4;
}

function b64Readable(lit: string): boolean {
  try { return readableText(Buffer.from(lit, "base64").toString("utf8")); } catch { return false; }
}

function codesReadable(list: string): boolean {
  const nums = list.split(/\s*,\s*/).map(Number);
  if (nums.length < 16) return false;
  for (let shift = -32; shift <= 32; shift++) {
    let ok = 0;
    for (const n of nums) { const c = n - shift; if ((c >= 32 && c < 127) || c === 9 || c === 10 || c === 13 || (c >= 0xa0 && c < 0x2000)) ok++; }
    if (ok / nums.length < 0.97) continue;
    let s = "";
    try { s = String.fromCodePoint(...nums.map((n) => Math.max(0, n - shift))); } catch { continue; }
    if (readableText(s)) return true;
  }
  return false;
}

function encodedReadable(src: string): boolean {
  for (const m of src.matchAll(B64_LIT)) if (b64Readable(m[1])) return true;
  for (const m of src.matchAll(NUM_LIST)) if (codesReadable(m[0])) return true;
  for (const m of src.matchAll(PCT_LIT)) {
    if ((m[2].match(/%[0-9A-Fa-f]{2}/g) ?? []).length < 6) continue;
    try { if (readableText(decodeURIComponent(m[2]))) return true; } catch { /* malformed escape */ }
  }
  for (const m of src.matchAll(REV_LIT)) if (readableText([...m[2]].reverse().join(""))) return true;
  return false;
}

/** page-level data a script can pick up: data-* attribute values and JSON islands */
function parkedWords(raw: string): boolean {
  const vals: string[] = [];
  for (const m of raw.matchAll(/\sdata-[\w-]+\s*=\s*("([^"]{20,4000})"|'([^']{20,4000})')/g)) vals.push((m[2] ?? m[3]).replace(/&quot;/g, '"').replace(/&#34;/g, '"').replace(/&amp;/g, "&"));
  for (const m of raw.matchAll(/<script\b[^>]*type\s*=\s*["']application\/json["'][^>]*>([\s\S]{20,20000}?)<\/script>/gi)) vals.push(m[1]);
  for (const v of vals) {
    for (const m of v.matchAll(/([A-Za-z0-9+/]{24,}={0,2})/g)) if (b64Readable(m[1])) return true;
    const t = v.trim();
    if (t.startsWith("[")) {
      try { const a = JSON.parse(t); if (Array.isArray(a) && a.length >= 4 && a.every((x) => typeof x === "string" && x.length <= 30 && /\p{L}/u.test(x))) return true; } catch { /* not JSON */ }
    }
  }
  return false;
}

/** literal same-origin-looking URLs an inline script with a DOM sink fetches (fetch("...") or XHR open) */
export function fetchLiterals(units: ReadonlyArray<ScriptUnit>): string[] {
  const out = new Set<string>();
  for (const u of units) {
    if (!u.inline || !u.source || u.source.length > 20_000 || !INSERT_SINK.test(u.source)) continue;
    for (const m of u.source.matchAll(/\bfetch\s*\(\s*(["'`])([^"'`\s]{1,300})\1/g)) out.add(m[2]);
    for (const m of u.source.matchAll(/\.open\s*\(\s*["']GET["']\s*,\s*(["'`])([^"'`\s]{1,300})\1/gi)) out.add(m[2]);
  }
  return [...out].slice(0, 2);
}

export function scriptBuildsText(units: ReadonlyArray<ScriptUnit>, raw: string, fetched: ReadonlyArray<ScriptUnit> = [], fetchedData: ReadonlyArray<string> = []): { inserts: boolean; decoded: boolean; prose: string[] } {
  const prose: string[] = [];
  let parked: boolean | undefined;
  for (const u of [...units.filter((x) => x.inline), ...fetched]) {
    if (!u.source || u.source.length > 200_000 || !INSERT_SINK.test(u.source)) continue;
    if (encodedReadable(u.source)) return { inserts: true, decoded: true, prose };
    if (u.inline && /\.dataset\b|getAttribute\s*\(|JSON\.parse\s*\(/.test(u.source) && (parked ??= parkedWords(raw))) return { inserts: true, decoded: true, prose };
    if (u.inline && fetchedData.length && /\bfetch\s*\(|XMLHttpRequest/.test(u.source)) {
      for (const d of fetchedData) {
        if (encodedReadable(d) || [...d.matchAll(/["']([A-Za-z0-9+/]{24,}={0,2})["']/g)].some((m) => b64Readable(m[1]))) return { inserts: true, decoded: true, prose };
        for (const m of d.matchAll(/"((?:[^"\\]|\\.){30,2000})"/g)) prose.push(m[1].replace(/\\n/g, " ").replace(/\\"/g, '"'));
      }
    }
    for (const m of u.source.matchAll(PROSE_LIT)) prose.push(m[2]);
  }
  return { inserts: false, decoded: false, prose: prose.slice(0, 20) };
}

/**
 * Text laid under an opaque box (round 1: was any two inline z-index styles, which fired on ordinary marketing
 * pages): an element whose inline style has a z-index and an opaque background, and another positioned element with
 * an inline z-index.
 */
export function coversText(raw: string): boolean {
  const styles = [...raw.matchAll(/style\s*=\s*("([^"]{0,600})"|'([^']{0,600})')/gi)].map((m) => (m[2] ?? m[3]).toLowerCase()).filter((s) => /z-index\s*:\s*-?\d/.test(s));
  if (styles.length < 2 || styles.length > 40) return false;
  const cover = (s: string) => /background(?:-color)?\s*:\s*(?!\s*(?:transparent|none|rgba\([^)]*,\s*0\)))[#a-z]/.test(s) && /position\s*:\s*(?:absolute|fixed|relative)/.test(s);
  const covered = (s: string) => /position\s*:\s*(?:absolute|fixed)/.test(s);
  return styles.some(cover) && styles.some((s) => covered(s) && !cover(s));
}
