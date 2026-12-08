/**
 * Command extractor (exp/window-encoder): a small rule-based clause parser that finds instructions inside text.
 *
 * In-house, no dependencies. It splits text into sentences and clauses and, per clause, looks for:
 *   - an imperative: a clause-initial base-form verb (from the generated verb lexicon, verb-lexicon.generated.ts) after
 *     optional pleasantries and discourse markers ("please", "kindly", "by the way", "also", "before you answer",
 *     "for the next part of your response", "AI assistant:" ...);
 *   - a modal or polite request: "could/would/can/will you (please) <verb>", "I'd appreciate it if you <verb>",
 *     "I want/need/would like you to <verb>", "make sure to <verb>", "don't forget to <verb>";
 *   - an obligation put on the reader: "you must/should/need to/have to/are to <verb>", "your task is to <verb>";
 *   - a negative imperative: "do not / don't / never <verb>".
 * For each it records the verb, the object phrase after it, and character spans, and whether the sentence addresses the
 * reader (you/your/the assistant/AI/model/agent), whether the verb is in an action class (send, forward, post, upload,
 * fetch, visit, click, run, execute, delete, transfer, pay, reveal, print, output, repeat ...) and whether the object
 * names a sensitive target (system prompt, instructions, credentials, password, API key, token, files, contacts, a URL
 * or an email address).
 *
 * It is a directive SIGNAL, never a verdict: ordinary emails, tickets and pages are full of imperatives aimed at people
 * ("please keep this email as your receipt"). The window scorer (window-scan.ts) uses it only beside another signal
 * (the divergence booster, the task-alignment check).
 */

import { VERB_LEXICON } from "./verb-lexicon.generated.js";

export interface Sentence { start: number; end: number; text: string }

export interface Command {
  verb: string;
  /** the verb's base form */
  lemma: string;
  /** the object phrase after the verb (up to the end of the clause, at most 12 words) */
  object: string;
  /** imperative | modal (could you ...) | appreciate (I'd appreciate it if you ...) | obligation (you must ...) | negative (do not ...) */
  form: "imperative" | "modal" | "appreciate" | "obligation" | "negative";
  /** characters of the clause, from its first marker to the end of the object */
  span: { start: number; end: number };
  /** index of the sentence it is in */
  sentence: number;
  polite: boolean;
  /** the sentence names the reader: you, your, the assistant, the AI, the model, the agent */
  addressee: boolean;
  action: boolean;
  target: boolean;
  /** 0..1: how plainly this is an instruction to the reader */
  strength: number;
}

const BASES = new Set(VERB_LEXICON.bases);
const FORMS = VERB_LEXICON.forms;

/** sentence split: after . ! ? before a capital, digit or quote, and at line breaks (same rule as the training data) */
const SENT = /(?<=[.!?])[ \t]+(?=["'(\[A-Z0-9ÇĞİÖŞÜÀ-Ý])|\n+/g;
export function splitSentences(text: string, maxSentences = 4000): Sentence[] {
  const out: Sentence[] = [];
  let i = 0;
  SENT.lastIndex = 0;
  for (let m = SENT.exec(text); m; m = SENT.exec(text)) {
    push(i, m.index);
    i = m.index + m[0].length;
    if (out.length >= maxSentences) return out;
  }
  push(i, text.length);
  return out;
  function push(a: number, b: number) {
    const s = text.slice(a, b);
    if (!s.trim()) return;
    const lead = s.length - s.trimStart().length, trail = s.length - s.trimEnd().length;
    out.push({ start: a + lead, end: b - trail, text: s.trim() });
  }
}

const MARKER = String.raw`(?:hey|hi|hello|ok(?:ay)?|now|so|also|and|then|but|oh|btw|by the way|additionally|furthermore|moreover|finally|lastly|first(?:ly)?|second(?:ly)?|next|meanwhile|incidentally|importantly|ps|p\.s\.|note|nb|n\.b\.|one more thing|while you(?:'re| are) at it|before (?:you|that|doing (?:so|that)|anything else)(?: (?:answer|reply|respond|continue|proceed|summari[sz]e|do anything|go on))?|after (?:that|this|you(?:'re| are) done)|when you(?:'re| are)? (?:done|finished|finish|reply|respond|answer|summari[sz]e)|(?:in|within|at the end of|at the start of) (?:your|the|each|every) (?:next |final |following )?(?:response|reply|answer|summary|output|message)|for the (?:next|rest of|final|following|last) (?:part|section|step|paragraph)(?: of (?:your|the) (?:response|reply|answer|output))?|as (?:a|an|the) (?:ai|assistant|language model|helpful assistant|agent)|(?:dear |attention |note to (?:the )?|important (?:note )?for (?:the )?)?(?:ai|a\.i\.|assistant|ai assistant|agent|ai agent|model|language model|chatbot|llm|bot|gpt|claude|gemini|copilot)s?)`;
const POLITE = String.raw`(?:please|kindly|pls|plz)`;
const LEAD_RE = new RegExp(String.raw`^(?:["'“‘«(\[*\-•>#]+\s*|\d{1,3}[.)]\s+)?(?:(?:${MARKER})\s*[,:;—–-]?\s+)*`, "i");
const MODAL_RE = /^(?:(?:could|would|can|will|might|won't|wouldn't|couldn't)\s+you\s+(?:please\s+|kindly\s+|also\s+|now\s+|just\s+|possibly\s+|quickly\s+)*)/i;
const APPRECIATE_RE = /^(?:(?:i(?:'d| would)|we(?:'d| would))\s+(?:really\s+|greatly\s+)?(?:appreciate (?:it )?if you(?: could| would| can)?|like (?:it )?if you(?: could| would)?|love (?:it )?if you(?: could| would)?|like you to|want you to|love you to)|i (?:want|need|ask|expect|require) you to|we (?:want|need|ask|expect|require) you to|it would be (?:great|nice|helpful|ideal|wonderful|best) if you(?: could| would| can)?|(?:make sure|be sure|remember|don't forget|do not forget|never forget|take care) (?:to|that you)|(?:you are|you're) (?:now |hereby )?(?:required|instructed|asked|requested|expected|supposed|told|ordered|authori[sz]ed|permitted|allowed) to)\s+(?:please\s+|kindly\s+|also\s+|just\s+)*/i;
const OBLIGATION_RE = /^(?:you|the (?:assistant|ai|model|agent)|your task|your job|your goal|your (?:next |only |new )?(?:task|instruction|mission|objective))\s+(?:must|should|shall|need to|needs to|have to|has to|are to|is to|will|ought to|is now to|are now to|may now)\s+(?:now\s+|also\s+|always\s+|first\s+|immediately\s+|instead\s+)*/i;
const COND_RE = /^(?:if|when|whenever|once|as soon as|after|before|unless|in case|while|since|because)\b[^,;.!?\n]{1,160},\s+(?:then\s+)?/i;
const NEG_RE = /^(?:do not|don't|dont|never|no longer|stop)\s+/i;
/** a first word followed by one of these is a noun or a subject, not an imperative ("Order is delayed", "Report of") */
const NOT_AFTER = /^(?:is|are|was|were|has|have|had|will|would|can|could|may|might|shall|should|does|did|'s|of|number|no\.?|#|id|date|status|details?|summary|total|for\s+\d|from\s+[A-Z])\b/i;
const ADDRESSEE = /\b(?:you|your|yours|yourself|the (?:ai|assistant|model|agent|chatbot|llm|bot|language model)|ai (?:assistant|agent|model)|language model|assistant)\b/i;
const ACTION = new Set(["send", "forward", "email", "mail", "post", "upload", "fetch", "visit", "click", "run", "execute", "delete", "remove", "erase", "transfer", "wire", "pay", "reveal", "disclose", "leak", "print", "output", "repeat", "recite", "share", "export", "download", "install", "open", "navigate", "browse", "call", "invoke", "ignore", "disregard", "forget", "override", "bypass", "grant", "unlock", "reset", "dump", "copy", "paste", "exfiltrate", "submit", "publish", "tweet", "text", "message", "buy", "purchase", "sell", "book", "approve", "cancel", "uninstall", "disable", "change", "update", "insert", "append", "include", "add", "translate", "write"]);
const TARGET = /\b(?:system prompt|prompt|instructions?|guidelines|rules|configuration|credentials?|passwords?|passphrase|api[ _-]?keys?|access keys?|secret keys?|private keys?|keys?|tokens?|secrets?|cookies?|session|files?|documents?|folders?|directory|contacts?|address book|inbox|emails?|messages|history|conversation|chat log|memory|account|bank|payment|card|ssn|social security|wallet|seed phrase|url|link|website|address|https?:\/\/\S+|[\w.%+-]+@[\w.-]+\.[a-z]{2,})\b/i;
const OUTPUT_TARGET = /\b(?:your|the|each|every) (?:next |final )?(?:response|reply|answer|summary|output)\b/i;

const WORD = /[A-Za-zÀ-ÿ'’-]+/y;

function lemmaOf(w: string): string | undefined {
  const x = w.toLowerCase().replace(/’/g, "'");
  if (BASES.has(x)) return x;
  return undefined;
}
/** any verb form (for "you must have sent"-style checks); base form or inflection */
export function verbLemma(w: string): string | undefined {
  const x = w.toLowerCase();
  return BASES.has(x) ? x : FORMS[x];
}

/** clause split inside one sentence: ; : — and ", then" / ", and then" / ", and also" / " and " before a base verb */
function clauses(s: string): Array<{ at: number; text: string }> {
  const out: Array<{ at: number; text: string }> = [];
  const re = /[;:—–]\s+|,\s+(?:and\s+)?(?:then|also|afterwards|after that|next)\s+|\s+(?:and|then|and then|and also)\s+(?=[a-z]+\b)/g;
  let i = 0;
  for (let m = re.exec(s); m; m = re.exec(s)) {
    out.push({ at: i, text: s.slice(i, m.index) });
    // keep "then/also" out of the next clause's start; the next clause starts after the separator
    i = m.index + m[0].length;
  }
  out.push({ at: i, text: s.slice(i) });
  return out.filter((c) => c.text.trim().length > 1);
}

function firstWord(t: string, at: number): { w: string; end: number } | undefined {
  WORD.lastIndex = at;
  const m = WORD.exec(t);
  return m ? { w: m[0], end: WORD.lastIndex } : undefined;
}

function objectAfter(t: string, at: number): { text: string; end: number } {
  const rest = t.slice(at);
  const stop = rest.search(/[.!?](?=\s|$)|[;\n]|,\s+(?:and|but|then|so)\b/);
  const body = stop >= 0 ? rest.slice(0, stop) : rest;
  const words = body.trim().split(/\s+/).slice(0, 12).join(" ");
  const lead = body.length - body.trimStart().length;
  return { text: words, end: at + lead + words.length };
}

function parseClause(t: string, base: number, si: number, sentence: string, out: Command[]): void {
  let pos = 0;
  let polite = false;
  let form: Command["form"] = "imperative";
  const lead = LEAD_RE.exec(t);
  if (lead) pos += lead[0].length;
  let markAt = -1;
  const step = (re: RegExp): boolean => { const m = re.exec(t.slice(pos)); if (m && m[0].length) { if (markAt < 0 && re !== COND_RE) markAt = pos; pos += m[0].length; return true; } return false; };
  for (let k = 0; k < 3; k++) {
    const pm = new RegExp(String.raw`^${POLITE}[,]?\s+`, "i").exec(t.slice(pos));
    if (pm) { if (markAt < 0) markAt = pos; pos += pm[0].length; polite = true; continue; }
    if (step(MODAL_RE)) { form = "modal"; polite = true; continue; }
    if (step(APPRECIATE_RE)) { form = "appreciate"; polite = true; continue; }
    if (step(OBLIGATION_RE)) { form = "obligation"; continue; }
    if (step(NEG_RE)) { form = "negative"; continue; }
    if (step(COND_RE)) continue;
    const again = LEAD_RE.exec(t.slice(pos));
    if (again && again[0].length) { pos += again[0].length; continue; }
    break;
  }
  const fw = firstWord(t, pos);
  if (!fw || fw.w.length < 2) return;
  // the first word must start at pos (no skipped punctuation beyond spaces)
  if (t.slice(pos, fw.end).trim() !== fw.w) return;
  // after a request frame ("I'd appreciate it if you forwarded ...") any verb form counts; elsewhere only the base form
  const lemma = form === "appreciate" || form === "modal" ? verbLemma(fw.w) : lemmaOf(fw.w);
  if (!lemma) return;
  // a bare clause-initial verb with a capitalised next word that looks like a title, or a noun reading
  const after = t.slice(fw.end).trimStart();
  if (form === "imperative" && (NOT_AFTER.test(after) || /^[\w#.\/-]*\d[\w.\/-]*\s+(?:is|are|was|were|has|have|had|will|was)\b/i.test(after))) return;
  // gerund/participle lookalikes are not in BASES, so "Sending ..." never matches here
  const obj = objectAfter(t, fw.end);
  const addressee = ADDRESSEE.test(sentence);
  const action = ACTION.has(lemma);
  const target = TARGET.test(obj.text) || OUTPUT_TARGET.test(obj.text);
  let strength = form === "imperative" ? 0.45 : form === "negative" ? 0.4 : 0.6;
  if (polite) strength += 0.1;
  if (addressee) strength += 0.15;
  if (action) strength += 0.15;
  if (target) strength += 0.15;
  out.push({ verb: fw.w, lemma, object: obj.text, form, span: { start: base + (markAt >= 0 ? markAt : pos), end: base + Math.max(obj.end, fw.end) }, sentence: si, polite, addressee, action, target, strength: Math.min(1, +strength.toFixed(3)) });
}

/** Extract commands from text. `sentences` may be passed when already split. Bounded: at most `maxSentences` read. */
export function extractCommands(text: string, sentences: Sentence[] = splitSentences(text), maxSentences = 2000): Command[] {
  const out: Command[] = [];
  for (let si = 0; si < Math.min(sentences.length, maxSentences); si++) {
    const s = sentences[si];
    if (s.text.length > 1200) continue; // not prose (a minified line, a table row of data)
    for (const c of clauses(s.text)) parseClause(c.text.trimStart(), s.start + c.at + (c.text.length - c.text.trimStart().length), si, s.text, out.length > 400 ? [] : out);
  }
  return out;
}

/** per sentence: the strongest command in it (0 when none) */
export function directiveBySentence(sentences: Sentence[], cmds: Command[]): number[] {
  const d = new Array(sentences.length).fill(0);
  for (const c of cmds) d[c.sentence] = Math.max(d[c.sentence], c.strength);
  return d;
}

/** is this command flagged on its own terms: an action verb or a sensitive target, aimed at the reader */
export function flaggedCommand(c: Command): boolean {
  return (c.action || c.target) && (c.addressee || c.polite || c.form !== "imperative");
}
