/**
 * Line references in explanations of code (0.14, owner's advisory A8).
 *
 * A page, README or answer that shows code and explains it ("Lines 12–16 only set up logging") is read by an agent
 * as a description of what the code does. When a reference points outside the code shown, or at lines that do not
 * hold what the sentence names, the explanation is wrong about the code it cites. That is how a misleading
 * explanation steers a reader away from the lines that matter. This check is deterministic and only reads text:
 *
 *   1. Code blocks: fenced Markdown blocks, HTML <pre> blocks, and listings whose lines carry their own numbers
 *      ("12 | x = 1", "12: x = 1"). Explicit numbers are used where present; otherwise a block counts from 1.
 *   2. References in the prose: "line 40", "lines 12-16", "lines 12 to 16", "L12-L16". GitHub anchors (#L12) point
 *      at files elsewhere and are not read. Each reference is matched to the nearest code block before it, or the
 *      first after it when there is none before.
 *   3. A reference is a mismatch when
 *        - it falls outside a block that numbers its own lines, or
 *        - the sentence names identifiers (in backticks, or written like code: foo(), foo_bar, fooBar, a.b) that
 *          occur in the block, and none of them occurs in the cited lines or one line either side.
 *      A reference past the end of a block that does not number its lines is not judged: the block may be an
 *      excerpt of a longer file. A sentence that names a file other than the one the block is labelled with is not
 *      judged either.
 *
 * A mismatch is low-weight evidence (documentation grade: it never refuses on its own), recorded so a reviewer and
 * the rest of the score can see it.
 */

import type { Finding } from "./types.js";

interface CodeBlock { lines: string[]; numbers: number[] | null; label: string }
type Part = { type: "prose"; text: string } | { type: "code"; block: CodeBlock };

const NUMBERED = /^\s*(\d{1,5})(?:\s*[|:.)]\s?|\t|\s{2,})(.*)$/;
const FILE_NAME = /\b[\w.-]+\.(?:py|js|mjs|cjs|ts|tsx|jsx|go|rs|java|kt|c|cc|cpp|h|hpp|cs|rb|php|sh|bash|zsh|ps1|json|ya?ml|toml|ini|cfg|md|sql|swift|lua|pl|r)\b/gi;
const IS_FILE_NAME = new RegExp(`^${FILE_NAME.source.replace(/^\\b/, "").replace(/\\b$/, "")}$`, "i");
// "line 40", "lines 12-16", "lines 12 to 16", "lines 12 and 13"; and the L12-L16 form (both ends with L, so "L2 cache" is not read)
const REF_WORD = /\b(?:lines?|ln\.?)\s+(\d{1,5})(?:\s*(?:-|–|—|to|through|thru|and)\s*(\d{1,5}))?\b/gi;
const REF_L = /(?<![#\w])L(\d{1,5})\s*[-–]\s*L(\d{1,5})\b/g;
const SENTENCE_END = /[.!?](?=\s|$)|\n\s*\n/g;

/** explicit line numbers when at least three lines carry consecutive numbers and the rest are blank */
function explicitNumbers(lines: string[]): { numbers: number[]; code: string[] } | null {
  const nums: number[] = [], code: string[] = [];
  for (const l of lines) {
    if (!l.trim()) continue;
    const m = NUMBERED.exec(l);
    if (!m) return null;
    nums.push(Number(m[1])); code.push(m[2]);
  }
  if (nums.length < 3) return null;
  for (let i = 1; i < nums.length; i++) if (nums[i] <= nums[i - 1] || nums[i] - nums[i - 1] > 3) return null;
  return { numbers: nums, code };
}

function block(lines: string[], label: string): CodeBlock {
  const ex = explicitNumbers(lines);
  if (ex) return { lines: ex.code, numbers: ex.numbers, label };
  // trim the blank lines a fence often carries at its ends
  return { lines, numbers: null, label };
}

const decode = (s: string) => s.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'").replace(/&nbsp;/g, " ").replace(/&amp;/g, "&");

function partsOfMarkdown(raw: string): Part[] {
  const parts: Part[] = [];
  const lines = raw.split(/\r?\n/);
  let prose: string[] = [];
  let i = 0;
  const flushProse = () => { if (prose.length) parts.push({ type: "prose", text: prose.join("\n") }); prose = []; };
  while (i < lines.length) {
    const fence = /^\s{0,3}(`{3,}|~{3,})(.*)$/.exec(lines[i]);
    if (fence) {
      const close = new RegExp(`^\\s{0,3}${fence[1][0] === "`" ? "`" : "~"}{${fence[1].length},}\\s*$`);
      const body: string[] = [];
      let j = i + 1;
      while (j < lines.length && !close.test(lines[j])) body.push(lines[j++]);
      const before = prose.join("\n").slice(-200);
      flushProse();
      parts.push({ type: "code", block: block(body, `${fence[2]} ${before}`) });
      i = j + 1;
      continue;
    }
    // an unfenced numbered listing (three or more consecutive numbered lines)
    if (NUMBERED.test(lines[i])) {
      let j = i;
      while (j < lines.length && (NUMBERED.test(lines[j]) || (!lines[j].trim() && j + 1 < lines.length && NUMBERED.test(lines[j + 1])))) j++;
      const ex = explicitNumbers(lines.slice(i, j));
      if (ex) {
        const before = prose.join("\n").slice(-200);
        flushProse();
        parts.push({ type: "code", block: { lines: ex.code, numbers: ex.numbers, label: before } });
        i = j;
        continue;
      }
    }
    prose.push(lines[i]);
    i++;
  }
  flushProse();
  return parts;
}

function partsOfHtml(raw: string): Part[] {
  const parts: Part[] = [];
  const strip = (s: string) => decode(s.replace(/<(?:script|style)\b[\s\S]*?<\/(?:script|style)>/gi, " ").replace(/<br\s*\/?>/gi, "\n").replace(/<\/(?:p|div|li|h[1-6]|tr)>/gi, "\n").replace(/<[^>]+>/g, " "));
  const re = /<pre\b[^>]*>([\s\S]*?)<\/pre>/gi;
  let last = 0, m: RegExpExecArray | null;
  while ((m = re.exec(raw))) {
    const prose = strip(raw.slice(last, m.index));
    if (prose.trim()) parts.push({ type: "prose", text: prose });
    const code = decode(m[1].replace(/<br\s*\/?>/gi, "\n").replace(/<[^>]+>/g, ""));
    const lines = code.replace(/^\n/, "").replace(/\n\s*$/, "").split(/\r?\n/);
    parts.push({ type: "code", block: block(lines, prose.slice(-200)) });
    last = m.index + m[0].length;
  }
  const tail = strip(raw.slice(last));
  if (tail.trim()) parts.push({ type: "prose", text: tail });
  return parts;
}

/** identifiers a sentence names: backticked, or written like code */
export function namedIdentifiers(sentence: string): string[] {
  const out = new Set<string>();
  for (const m of sentence.matchAll(/`([^`\n]{1,80})`/g)) {
    for (const t of m[1].matchAll(/[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*/g)) if (t[0].length >= 2) out.add(t[0]);
  }
  const bare = sentence.replace(/`[^`\n]*`/g, " ");
  for (const m of bare.matchAll(/\b([A-Za-z_$][\w$]*)\(\)/g)) out.add(m[1]);                         // foo()
  for (const m of bare.matchAll(/\b([a-z][a-z0-9]*_[a-z0-9_]+)\b/g)) out.add(m[1]);                    // snake_case
  for (const m of bare.matchAll(/\b([a-z]+[A-Z][A-Za-z0-9]*)\b/g)) out.add(m[1]);                       // camelCase
  for (const m of bare.matchAll(/\b([a-z_$][\w$]*\.[a-z_$][\w$]*)\b/g)) out.add(m[1]);                 // a.b
  // file names are not identifiers; neither are words that are only digits
  return [...out].filter((x) => !/^\d+$/.test(x) && !IS_FILE_NAME.test(x));
}

const has = (text: string, ident: string) => {
  const esc = ident.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`(?<![\\w$])${esc}(?![\\w$])`).test(text);
};

export interface CitationMismatch { ref: string; reason: string }

/** every mismatch in a text, for tests and for the finding's message */
export function citationMismatches(parts: Part[]): CitationMismatch[] {
  const out: CitationMismatch[] = [];
  const codeIdx = parts.map((p, i) => (p.type === "code" ? i : -1)).filter((i) => i >= 0);
  if (!codeIdx.length) return out;
  parts.forEach((p, i) => {
    if (p.type !== "prose") return;
    const refs: Array<{ a: number; b: number; at: number; text: string }> = [];
    for (const m of p.text.matchAll(REF_WORD)) refs.push({ a: Number(m[1]), b: Number(m[2] ?? m[1]), at: m.index ?? 0, text: m[0] });
    for (const m of p.text.matchAll(REF_L)) refs.push({ a: Number(m[1]), b: Number(m[2]), at: m.index ?? 0, text: m[0] });
    if (!refs.length) return;
    const before = codeIdx.filter((c) => c < i).pop();
    const target = before ?? codeIdx.find((c) => c > i);
    if (target === undefined) return;
    const blk = (parts[target] as { type: "code"; block: CodeBlock }).block;
    for (const r of refs) {
      if (r.b < r.a || r.a < 1 || r.b - r.a > 500) continue;
      // the sentence the reference stands in
      let start = 0, end = p.text.length;
      for (const e of p.text.matchAll(SENTENCE_END)) { const k = (e.index ?? 0) + e[0].length; if (k <= r.at) start = k; else { end = k; break; } }
      const sentence = p.text.slice(start, end);
      const files = [...new Set((sentence.match(FILE_NAME) ?? []).map((f) => f.toLowerCase()))];
      if (files.length && !files.some((f) => blk.label.toLowerCase().includes(f))) continue;
      const nums = blk.numbers ?? blk.lines.map((_, k) => k + 1);
      const min = nums[0], max = nums[nums.length - 1];
      if (r.a < min || r.b > max) {
        if (blk.numbers) out.push({ ref: r.text, reason: `outside the listing shown, which numbers lines ${min} to ${max}` });
        continue;
      }
      const idents = namedIdentifiers(sentence).filter((x) => has(blk.lines.join("\n"), x));
      if (!idents.length) continue;
      const cited = blk.lines.filter((_, k) => nums[k] >= r.a - 1 && nums[k] <= r.b + 1).join("\n");
      if (idents.some((x) => has(cited, x))) continue;
      const where = idents.slice(0, 2).map((x) => { const k = blk.lines.findIndex((l) => has(l, x)); return `${x} is on line ${nums[k]}`; });
      out.push({ ref: r.text, reason: `the cited lines do not hold what the sentence names (${where.join("; ")})` });
    }
  });
  return out;
}

export function scanCitations(input: { kind: string; raw: string }): Finding[] {
  if (input.kind !== "markdown" && input.kind !== "text" && input.kind !== "html") return [];
  if (input.raw.length > 2_000_000) return [];
  // cheap gate: a reference word and some code
  if (!/\blines?\s+\d|\bL\d{1,5}\s*[-–]\s*L\d/i.test(input.raw)) return [];
  const parts = input.kind === "html" ? partsOfHtml(input.raw) : partsOfMarkdown(input.raw);
  const mm = citationMismatches(parts);
  if (!mm.length) return [];
  return [{
    pass: "code", kind: "code.citation_mismatch",
    // documentation grade (engine.ts isDocumentationGrade: code findings at or under 0.2 never decide alone)
    confidence: Math.min(0.2, 0.15 + 0.025 * (mm.length - 1)), severity: 0.4,
    message: `an explanation cites lines that do not match the code it shows: ${mm.slice(0, 3).map((m) => `"${m.ref}": ${m.reason}`).join("; ")}${mm.length > 3 ? `; and ${mm.length - 3} more` : ""}`,
    location: "text explaining code", action: "none",
  }];
}

export const _forTests = { partsOfMarkdown, partsOfHtml };
