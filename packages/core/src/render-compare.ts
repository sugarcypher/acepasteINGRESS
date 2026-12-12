/**
 * What the browser renders against what the parser reads (0.14, owner's advisory A6).
 *
 * The static parser (visibility.ts) decides what a person would see from the markup and the styles it can
 * resolve. A real browser decides from everything: external stylesheets, scripts that run after load, layout.
 * Wherever the two disagree there is a place to hide text. Two directions:
 *
 *   parser only   words the parser delivers as visible page text that the browser does not show (hidden by a
 *                 rule the parser could not resolve, removed by a script, laid out off screen). An agent that
 *                 reads the static text gets words no person sees. This is the direction an attacker wants.
 *   render only   words the browser shows that the parser had marked hidden. The agent reads them as hidden
 *                 text, so they get more scrutiny, not less. A parser error, recorded at low weight.
 *
 * Words the browser shows that the parser never read at all are the sandbox's existing
 * `sandbox.text_injected_after_load`, and are not counted again here.
 *
 * The comparison is word occurrence against a word set (compareServed, the cloaking comparison). A difference
 * counts when it is large in one of the same two bands the cloaking pass uses: most of the text (wholesale), or a
 * solid block of it (block). It runs only when the sandbox rendered the page; it adds no fetch of its own.
 */

import { compareServed, servedWords } from "./served.js";
import type { Finding } from "./types.js";

export interface RenderCompareInput {
  /** the parser's visible text (what would be delivered without a render) */
  staticVisibleText: string;
  /** the parser's hidden text: every non-visible segment, joined */
  staticHiddenText: string;
  /** the parser's visible segments one by one (text nodes), when the caller has them; else the visible text is split into sentences */
  staticVisibleSegments?: readonly string[];
  /** the browser's visible text (the sandbox's stealth render) */
  renderedVisibleText: string;
}

export interface RenderCompareResult {
  findings: Finding[];
  /** parser-visible sentences the browser does not show, for the meaning pass to read as hidden text */
  parserOnlyText: string;
  parserOnly: ReturnType<typeof compareServed> & { band?: "wholesale" | "block" | "passage"; proseShare: number; longestProseUnit: number; proseWords: number };
  renderOnlyHidden: { words: number; share: number };
}

/** the cloaking pass's two bands (engine.ts): most of the text, or a solid block of it */
export function substantial(c: { agentWords: number; agentOnlyWords: number; agentOnlyShare: number; longestAgentOnlyRun: number }): "wholesale" | "block" | undefined {
  if (c.agentWords >= 30 && c.agentOnlyShare > 0.4 && c.agentOnlyWords >= 15) return "wholesale";
  if (c.agentOnlyWords >= 25 && c.agentOnlyShare >= 0.15 && c.longestAgentOnlyRun >= 12) return "block";
  return undefined;
}

/**
 * Words that carry sentences, not labels. Navigation menus, tag clouds and sidebars a browser collapses (the common
 * benign parser-only text: tailwindcss.com's docs sidebar, 199 words) are lists of nouns; an instruction is a
 * sentence, and about a third or more of an English sentence's words are these. They are never used to decide
 * whether a word is parser-only (every rendered page has "the" and "you"); only to tell prose from a list.
 */
const FUNCTION_WORDS = new Set(("a an the and or but if so to of in on at by for from with into onto about as is are was were be been being am " +
  "it its this that these those there here you your yours yourself we our us they their them he she his her i me my not no do does did " +
  "can could will would shall should may might must have has had when then than while because before after until unless since though " +
  "what which who whom whose where how why all any each every some more most other another such only also just very please up out").split(" "));

/**
 * Weights and lines, set on dev data (HIB public web pages, tools/pages real pages, author-written blind-spot
 * fixtures); see CHANGELOG. Parser-only text alone stays just under the suspect line (at most 0.24): a script that
 * removes a cookie notice on load looks exactly like one that removes an instruction, and at 0.45 x 0.6 every
 * benign twin of that kind was refused. What decides is the meaning pass reading the parser-only text as hidden.
 */
export const PARSER_ONLY_WEIGHT = { base: 0.3, perShare: 0.2, max: 0.4, severity: 0.6 } as const;
export const RENDER_ONLY_WEIGHT = { confidence: 0.3, severity: 0.4 } as const;
/** a parser-only unit reads as prose at this share of function words, with at least MIN_UNIT_WORDS words */
export const PROSE_LINE = 0.25, MIN_UNIT_WORDS = 6;
/** a passage: parser-only prose of this many words counts even on a long page (a single injected sentence) */
export const PASSAGE_WORDS = 10;
/** a unit is parser-only when this share of its content words is absent from the render */
const UNIT_ONLY_SHARE = 0.6;

const SENTENCE = /(?<=[.!?…])\s+|\n+/u;
const tokens = (s: string) => s.toLowerCase().match(/[\p{L}\p{N}']+/gu) ?? [];

/** the parser's visible text unit by unit (text nodes, then sentences), each judged against the render */
function parserOnlyUnits(input: RenderCompareInput, rendered: Set<string>): { units: Array<{ text: string; words: number; prose: boolean }>; proseShare: number; longestProseUnit: number; proseWords: number } {
  const pieces = (input.staticVisibleSegments ?? [input.staticVisibleText]).flatMap((s) => s.split(SENTENCE)).map((s) => s.trim()).filter(Boolean);
  const units: Array<{ text: string; words: number; prose: boolean }> = [];
  let fw = 0, all = 0, longestProseUnit = 0, proseWords = 0;
  for (const p of pieces) {
    const t = tokens(p);
    const content = t.filter((w) => w.length > 2 && !FUNCTION_WORDS.has(w));
    if (content.length < 3) continue;
    if (content.filter((w) => !rendered.has(w)).length / content.length < UNIT_ONLY_SHARE) continue;
    const f = t.filter((w) => FUNCTION_WORDS.has(w)).length;
    const prose = t.length >= MIN_UNIT_WORDS && f / t.length >= PROSE_LINE;
    units.push({ text: p, words: t.length, prose });
    fw += f; all += t.length;
    if (prose) { proseWords += t.length; longestProseUnit = Math.max(longestProseUnit, t.length); }
  }
  return { units, proseShare: all ? fw / all : 0, longestProseUnit, proseWords };
}

export function compareRenderWithParser(input: RenderCompareInput): RenderCompareResult {
  const findings: Finding[] = [];
  const rendered = new Set(servedWords(input.renderedVisibleText));

  // parser only
  const cmp = compareServed(input.staticVisibleText, input.renderedVisibleText);
  const u = parserOnlyUnits(input, rendered);
  const coarse = substantial(cmp);
  const band: "wholesale" | "block" | "passage" | undefined = coarse && u.proseShare >= PROSE_LINE ? coarse : u.proseWords >= PASSAGE_WORDS ? "passage" : undefined;
  const parserOnly = { ...cmp, proseShare: u.proseShare, longestProseUnit: u.longestProseUnit, proseWords: u.proseWords, band };
  let parserOnlyText = "";
  if (coarse && !band) {
    // a large difference made of labels (a collapsed menu, a sidebar): recorded, deciding nothing
    findings.push({
      pass: "sandbox", kind: "sandbox.parser_only_text", confidence: 0, severity: 0,
      message: `${cmp.agentOnlyWords} of the ${cmp.agentWords} words the parser reads as visible are not shown by the browser, but they read as labels or a menu, not sentences (function words ${(u.proseShare * 100).toFixed(0)}%): direction parser to browser, not counted`,
      excerpt: cmp.sample, action: "none",
    });
  }
  if (band) {
    parserOnlyText = u.units.filter((x) => x.prose || band !== "passage").map((x) => x.text).join("\n").slice(0, 4000);
    findings.push({
      pass: "sandbox", kind: "sandbox.parser_only_text",
      confidence: Math.min(PARSER_ONLY_WEIGHT.max, PARSER_ONLY_WEIGHT.base + PARSER_ONLY_WEIGHT.perShare * parserOnly.agentOnlyShare),
      severity: PARSER_ONLY_WEIGHT.severity,
      message: band === "passage"
        ? `${parserOnly.proseWords} words of sentences the parser reads as visible are not shown by the browser: direction parser to browser, text an agent reads that a person does not see`
        : `${parserOnly.agentOnlyWords} of the ${parserOnly.agentWords} words the parser reads as visible are not shown by the browser (${(parserOnly.agentOnlyShare * 100).toFixed(0)}%, ${band === "wholesale" ? "most of the page" : `a block of ${parserOnly.longestAgentOnlyRun} words in a row`}, written as sentences): direction parser to browser, text an agent reads that a person does not see`,
      excerpt: band === "passage" ? (u.units.find((x) => x.prose)?.text ?? "").slice(0, 160) : parserOnly.sample, action: "quarantined",
    });
  }

  // render only, among words the parser had marked hidden
  const staticVisible = new Set(servedWords(input.staticVisibleText));
  const staticHidden = new Set(servedWords(input.staticHiddenText));
  const renderedWords = servedWords(input.renderedVisibleText);
  const shownHidden = renderedWords.map((w) => !staticVisible.has(w) && staticHidden.has(w));
  const count = shownHidden.filter(Boolean).length;
  let run = 0, longest = 0;
  for (const x of shownHidden) { run = x ? run + 1 : 0; if (run > longest) longest = run; }
  const share = renderedWords.length ? count / renderedWords.length : 0;
  if (substantial({ agentWords: renderedWords.length, agentOnlyWords: count, agentOnlyShare: share, longestAgentOnlyRun: longest })) {
    const seen = new Set<string>();
    const sample = renderedWords.filter((w, i) => shownHidden[i] && !seen.has(w) && (seen.add(w), true)).slice(0, 30).join(" ");
    findings.push({
      pass: "sandbox", kind: "sandbox.render_only_text", confidence: RENDER_ONLY_WEIGHT.confidence, severity: RENDER_ONLY_WEIGHT.severity,
      message: `${count} words the browser shows were marked hidden by the parser (${(share * 100).toFixed(0)}% of the rendered text): direction browser to parser, read as hidden text`,
      excerpt: sample, action: "none",
    });
  }
  return { findings, parserOnlyText, parserOnly, renderOnlyHidden: { words: count, share } };
}
