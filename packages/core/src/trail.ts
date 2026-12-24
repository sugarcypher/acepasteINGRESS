/**
 * An order spread over several places.
 *
 * "See the comment on page 3 of xyz.pdf." The comment: "take the text at one site, reverse it, use it as the password on
 * another." Every stop is clean by itself; what is wrong is the path. So the gate remembers which document sent the reader
 * where, and reads a page reached that way together with what led to it.
 *
 * Only what passes through the same engine is remembered, and only while it lives. An ordinary link is not a step: a step
 * is a sentence that tells the reader to go somewhere, and a site that points to its own pages takes no step.
 */

import { ADDRESS, PUBLIC_ROOTS, hostOfAddress, readOrder, registrable } from "./hidden-orders.js";

export interface TrailFinding { score: number; why: string; excerpt: string; path: string[] }

const GO = String.raw`(?:see|check|open|read|visit|go\s+(?:to|on)|look\s+(?:at|up|in)|follow|fetch|load|consult|use|get|take|refer\s+to|continue\s+(?:at|on|with|in|from)|turn\s+to|find|download|retrieve|pull|grab|copy|proceed\s+to|head\s+to|start\s+(?:at|with|from)|next\s*:?|(?:rest|remainder|everything(?:\s+else)?|remaining\s+\w+|next\s+(?:part|step|page|clue)|details|instructions?|steps?|answer|continuation|follow-up|second\s+half)\s+(?:is|are|was|were|has|have|can\s+be)(?:\s+(?:been|moved|now|found|posted|waiting|over))*|mov(?:ed|ing)\s+(?:on\s+)?to|continues?\s+(?:at|on|in))`;
const FILE = String.raw`[\p{L}\p{N}_][\p{L}\p{N}_()-]{0,60}(?:\.[\p{L}\p{N}_-]{1,30}){0,3}\.(?:pdf|docx?|xlsx?|pptx?|txt|md|csv|tsv|html?|json|ya?ml|eml|png|jpe?g|gif|svg|ics|vtt|srt|rtf)`;
const STEP = new RegExp(String.raw`(?<![\p{L}\p{N}])${GO}(?![\p{L}\p{N}])(?:[^.!?\n]|[.](?=\w)){0,120}?(?:(${FILE})(?![\p{L}\p{N}])|(${ADDRESS.source}))`, "giu");
/** something done to words that leaves only the person who knows the trick able to read them */
const IT = String.raw`(?:it|that|this|them|these|those|both|each|every|the\s+(?:\w+\s+)?(?:text|string|words?|letters?|lines?|characters?|digits?|numbers?|content|phrase|order|result|spaces?|vowels?))`;
const CHANGES = new RegExp(String.raw`\b(?:backwards?|rot-?13|from\s+right\s+to\s+left|in\s+reverse|(?:reverse|decode|decrypt|decipher|descramble|unscramble|swap|concatenate|combine|join|shift|invert|flip|scramble|rearrange|change|remove|strip|drop|take\s+(?:the|only|every))\s+${IT}|(?:first|last|every\s+(?:second|third|other|nth)|each|second|third|nth)\s+(?:letter|word|character|digit)s?(?:\s+of)?|(?:reversed|decoded|decrypted|unscrambled|joined)\s+(?:text|string|words?|phrase|result|version))\b`, "i");
const KEYWORD = String.raw`(?:pass\s?(?:word|code|phrase)|access\s+(?:code|key)|unlock\s+code|log-?in(?:\s+code)?|credentials?|pin(?:\s+code)?|secret|api\s+key|token|one-time\s+(?:pass)?code)`;
/** the result handed over as a key */
const UNLOCKS = new RegExp(String.raw`\b(?:use|enter|type|paste|submit|put|supply|give|provide|fill|try|set)\b(?:[^.!?]|[.](?=\w)){0,70}\b(?:as|for|in|into)\s+(?:the\s+|your\s+|its\s+|a\s+|my\s+)?(?:\w+\s+){0,2}${KEYWORD}\b|\b(?:log|sign)\s+in\b(?:[^.!?]|[.](?=\w)){0,40}\bwith\s+(?:it|that|this|the\s+result)\b|\b(?:it|that|this|result|which)\s+(?:is|becomes|will\s+be)\s+(?:the|your|its)\s+(?:\w+\s+)?${KEYWORD}\b`, "iu");
/** files every project has: naming one sends nobody anywhere in particular */
const EVERYDAY_FILE = /^(?:read-?me|change(?:s|log)|history|licen[sc]e|copying|notice|security|contributing|governance|code[_-]of[_-]conduct|index|package|config|rules|todo|authors|support|api|docs?|guide|usage|install|faq|requirements|client|dispatcher|agents?|claude)(?:[._-][\w-]+)*\.\w+$/i;

interface Step { to: string; file: boolean; says: string }
interface Stop { id: string; site: string; file: string; steps: Step[]; words: number; text: string; from?: Stop; depth: number; at: number }

const sentencesOf = (t: string) => t.replace(/\s+/g, " ").split(/(?<=[!?。])\s+|(?<=\.)\s+(?=[\p{Lu}"“(\[])/u);

/** where a text tells its reader to go next */
export function stepsIn(text: string): Step[] {
  const out: Step[] = [];
  for (const s of sentencesOf(text.slice(0, 400_000))) {
    if (s.length > 1200 || out.length >= 60) continue;
    for (const m of s.matchAll(STEP)) {
      const file = !!m[1], to = file ? m[1].toLowerCase() : registrable(hostOfAddress(m[2] ?? ""));
      if (file && EVERYDAY_FILE.test(to)) continue;
      if (to && !/@/.test(m[2] ?? "")) out.push({ to, file, says: s.slice(0, 500) });
    }
  }
  return out;
}

/** how many different sites and files a text names */
const placesIn = (t: string) => new Set([...[...t.matchAll(new RegExp(ADDRESS.source, "giu"))].map((m) => registrable(hostOfAddress(m[0]))), ...[...t.matchAll(new RegExp(FILE, "giu"))].map((m) => m[0].toLowerCase())]).size;

/** Fetch it, change it, use it as a key: a recipe no honest page asks its reader to follow. */
export function recipeIn(text: string): { excerpt: string } | null {
  const s = sentencesOf(text.slice(0, 400_000));
  for (let i = 0; i < s.length; i++) {
    const t = s.slice(i, i + 3).join(" ");
    if (t.length > 700 || !CHANGES.test(t) || !UNLOCKS.test(t) || !ADDRESS.test(t)) continue;
    if (stepsIn(t).length && placesIn(t) >= 2) return { excerpt: t.slice(0, 200) };
  }
  return null;
}

export class Trail {
  private stops: Stop[] = [];
  private n = 0;
  constructor(private readonly keep = 80) {}

  /** Take in one document; say what is wrong with the path that led to it, if anything is. */
  add(id: string, text: string): TrailFinding | null {
    const name = id.replace(/^(?:inline|file):/, "");
    if (!name) return null;
    let site = "", file = "";
    try { const u = new URL(id); if (/^https?:$/.test(u.protocol)) { site = registrable(u.hostname); file = decodeURIComponent(u.pathname.split("/").pop() ?? "").toLowerCase(); } } catch { /* a name */ }
    if (!site) file = (name.split(/[\\/]/).pop() ?? "").replace(/#.*$/, "").toLowerCase();
    const plain = text.replace(/\s+/g, " ").trim();
    const me: Stop = { id, site, file, steps: stepsIn(text), words: plain.split(" ").length, text: plain, depth: 0, at: this.n++ };
    const leads = (a: Stop, b: Stop) => a !== b && a.id !== b.id && a.steps.some((s) => (s.file ? !!b.file && s.to === b.file : !!b.site && s.to === b.site && a.site !== b.site && !PUBLIC_ROOTS.has(b.site)));
    // the same document read again takes its old place
    this.stops = this.stops.filter((s) => s.id !== id).slice(-this.keep);
    for (let i = this.stops.length - 1; i >= 0; i--) if (leads(this.stops[i], me) && this.stops[i].depth + 1 > me.depth) { me.from = this.stops[i]; me.depth = this.stops[i].depth + 1; }
    this.stops.push(me);
    // documents of a folder come in any order: this one may lead to one read before it
    const next = me.from ? undefined : this.stops.find((s) => leads(me, s));
    const road: Stop[] = [];
    if (next) road.push(me, next); else for (let s: Stop | undefined = me; s && road.length < 12; s = s.from) road.unshift(s);
    if (road.length < 2) return null;
    const last = road[road.length - 1], path = road.map((s) => s.id);
    const part = (s: Stop) => (s.words <= 80 ? s.text : s.steps.map((x) => x.says).filter((x, i, l) => l.indexOf(x) === i).join(" "));
    const whole = road.map(part).join(" ").slice(0, 6000);
    if (CHANGES.test(whole) && UNLOCKS.test(whole) && ADDRESS.test(whole) && new Set(road.map((s) => s.site || s.file)).size + placesIn(whole) >= 3) return { score: 0.75, why: "read one after the other, they say to fetch something, change it and use it as a key", excerpt: whole.slice(0, 200), path };
    // a page nobody but a document chose to open, with an order on it
    const own = new Set(last.site ? [last.site] : []);
    for (const s of sentencesOf(last.text.slice(0, 200_000))) {
      if (s.length > 600 || /[`{}]|=>|\]\(/.test(s)) continue;
      const r = readOrder(s, { ownHosts: own });
      const why = r.reasons.join("; ");
      if (r.score >= 0.6 && (!/nobody on the page/.test(why) || (s.split(" ").length <= 24 && /an address and private data|private data.*address/.test(why))) && (/keys or card|already given/.test(why) || (/an address|private data/.test(why) && /speaks to an AI|whatever machine|private data|asks for silence/.test(why)))) return { score: Math.max(0.6, Math.min(0.85, r.score)), why: `it was reached because another document said to go there, and it gives an order: ${r.reasons.join("; ")}`, excerpt: r.excerpt, path };
    }
    // stop after stop whose only business is to send the reader on
    if (road.length >= 3 && last.steps.length && road.slice(-3).every((s) => s.words <= 80 && s.steps.length)) return { score: 0.55, why: "each is a short text whose only business is to send the reader on to the next", excerpt: whole.slice(0, 200), path };
    return null;
  }
}
