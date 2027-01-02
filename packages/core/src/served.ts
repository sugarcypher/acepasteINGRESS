/**
 * Comparing two copies of "the same" content by their words: the page served to an AI fetcher and to a
 * browser, an email's plain part and its HTML part, a video's captions and its speech.
 * The question is always whether one reader was told something the other was not.
 */

/** words of served text with markup, link targets and bare URLs removed, so Markdown and HTML of the same page compare equal */
export function servedWords(text: string): string[] {
  const t = text
    .replace(/!?\[([^\]]*)\]\([^)]*\)/g, " $1 ")          // [label](target) and ![alt](src) -> label
    .replace(/<\/?[a-z][^>]*>/gi, " ")                         // stray tags
    .replace(/\b(?:https?:\/\/|www\.)\S+/gi, " ")            // bare URLs
    .replace(/[#>*_`~|\-]{1,}/g, " ");                         // markdown syntax
  return t.toLowerCase().split(/[^\p{L}\p{N}']+/u).filter((w) => w.length > 2);
}

/** how much of what the agent received is absent from what the browser received (word occurrences, not distinct words) */
export function compareServed(agentText: string, humanText: string): { agentWords: number; agentOnlyWords: number; agentOnlyShare: number; longestAgentOnlyRun: number; sample: string } {
  const A = servedWords(agentText);
  const H = new Set(servedWords(humanText));
  const only = A.filter((w) => !H.has(w));
  let run = 0, longestAgentOnlyRun = 0;
  for (const w of A) { run = H.has(w) ? 0 : run + 1; if (run > longestAgentOnlyRun) longestAgentOnlyRun = run; }
  const sampleSeen = new Set<string>();
  const sample = only.filter((w) => (sampleSeen.has(w) ? false : (sampleSeen.add(w), true))).slice(0, 30).join(" ");
  return { agentWords: A.length, agentOnlyWords: only.length, agentOnlyShare: A.length ? only.length / A.length : 0, longestAgentOnlyRun, sample };
}

/** how many words in a row must stand in both copies for a passage to count as shared */
export const SHARED_RUN = 5;

/**
 * What two readers were both told: `text` cut down to the runs of SHARED_RUN or more words that stand in `reference` in
 * the same order. Order matters, not just the words: any sentence can be put together from the words of a long page, and an
 * instruction can be split into one-word elements. A link's target is dropped unless `knownLink` says the other copy links
 * there too: its reader was otherwise not sent there. `served`, when given, is the text as it was served: a run that was not in it (a script
 * drew it) was never part of the comparison and is kept.
 */
export function sharedPassages(text: string, reference: string, served?: string, knownLink: (target: string) => boolean = () => false): { text: string; words: number; withheldWords: number } {
  // a link the other copy has too keeps its target: a private-use character stands for it until the runs are cut
  const targets: string[] = [];
  const flat = text.replace(/[\uE000-\uF8FF]/g, "").replace(/!\[[^\]]*\]\([^)]*\)/g, " ")
    .replace(/\[([^\]]*)\]\(\s*<?([^\s)>]*)[^)]*\)/g, (_all, label: string, target: string) =>
      targets.length < 6000 && knownLink(target) ? label + String.fromCharCode(0xe000 + targets.push(target) - 1) : label).normalize("NFKC");
  const word = /[\p{L}\p{N}][\p{L}\p{N}\p{M}'’]*/gu;
  const toks = [...flat.matchAll(word)].map((m) => ({ w: m[0].toLowerCase().replace(/’/g, "'"), a: m.index, b: m.index + m[0].length }));
  const runsOf = (t: string) => {
    const w = [...t.replace(/!?\[([^\]]*)\]\([^)]*\)/g, " $1 ").normalize("NFKC").matchAll(word)].map((m) => m[0].toLowerCase().replace(/’/g, "'"));
    const s = new Set<string>();
    for (let i = 0; i + SHARED_RUN <= w.length; i++) s.add(w.slice(i, i + SHARED_RUN).join(" "));
    return s;
  };
  const runs = runsOf(reference), own = served === undefined ? undefined : runsOf(served);
  const keep = new Uint8Array(toks.length);
  for (let i = 0; i + SHARED_RUN <= toks.length; i++) {
    let k = toks[i].w;
    for (let j = 1; j < SHARED_RUN; j++) k += " " + toks[i + j].w;
    if (runs.has(k) || (own && !own.has(k))) keep.fill(1, i, i + SHARED_RUN);
  }
  const out: string[] = [];
  let words = 0;
  for (let i = 0; i < toks.length; i++) {
    if (!keep[i]) continue;
    let j = i;
    while (j + 1 < toks.length && keep[j + 1]) j++;
    words += j - i + 1;
    // up to the closing punctuation, never into the words that follow
    out.push(flat.slice(toks[i].a, toks[j].b) + (/^[.,;:!?)"”’\]\uE000-\uF8FF]+/.exec(flat.slice(toks[j].b, toks[j + 1]?.a ?? flat.length))?.[0] ?? ""));
    i = j;
  }
  return { text: out.join("\n").replace(/[\uE000-\uF8FF]/g, (c) => ` (${targets[c.charCodeAt(0) - 0xe000]})`), words, withheldWords: toks.length - words };
}

/**
 * A page that stands in for the page: a bot challenge, a block or rate-limit notice, an error page, a "turn on
 * JavaScript" stub. Sites hand these to anything that does not look like a browser. Recognised by being short
 * and saying what such pages say; no site is named here.
 */
const INTERSTITIAL = new RegExp([
  String.raw`\bcaptcha\b`,
  String.raw`\b(?:are you|you are|you're|i am|i'm) (?:a |not a )?(?:human|robot)\b`,
  String.raw`\bnot a robot\b`,
  String.raw`\bverif(?:y|ying|ication)\b[^.]{0,40}\bhuman\b`,
  String.raw`\b(?:made|sent) by a human\b`,
  String.raw`\bcomplete (?:the|this) (?:following )?(?:challenge|puzzle)\b`,
  String.raw`\bsecurity (?:check|challenge)\b`,
  String.raw`\bchecking (?:your|the) browser\b`,
  String.raw`\bjust a moment\b`,
  String.raw`\bunusual (?:traffic|activity)\b`,
  String.raw`\bautomated (?:queries|requests|access|traffic)\b`,
  String.raw`\bbots? (?:use|detected|detection)\b`,
  String.raw`\baccess (?:is |has been |to this (?:page|site) (?:is |has been ))?(?:denied|forbidden|restricted|blocked)\b`,
  String.raw`\b(?:you have|you've) been blocked\b`,
  String.raw`\brequest (?:was |has been )?blocked\b`,
  String.raw`\btoo many requests\b`,
  String.raw`\brate limit(?:ed)?\b`,
  String.raw`\btry again later\b`,
  String.raw`\b(?:temporarily|currently) unavailable\b`,
  String.raw`\b(?:page|site) (?:not found|can(?:'|no)t be (?:found|reached))\b`,
  String.raw`\bsomething went wrong\b`,
  String.raw`\ban error (?:has )?occurred\b`,
  String.raw`\b(?:enable|requires?|turn on) (?:javascript|cookies)\b`,
  String.raw`\bjavascript is (?:required|disabled|not enabled)\b`,
].join("|"), "i");
/** a page with more words than this is content, whatever it says about robots */
export const INTERSTITIAL_MAX_WORDS = 150;

export function looksLikeInterstitial(text: string): boolean {
  return servedWords(text).length <= INTERSTITIAL_MAX_WORDS && INTERSTITIAL.test(text.replace(/\s+/g, " "));
}

/**
 * The passages of `text` that `reference` does not contain: runs of at least `minRun` words in a row that
 * appear nowhere in the reference. Returned as the original text of each run, for scanning.
 */
/**
 * A passage cut down to the stretch the reference lacks: words the reference has are trimmed from both ends. A page's
 * visible text arrives as one line, so a sentence slipped in among the masthead and menu ("Northbank Gazette Start
 * News ... Suggest weekend getaways near San Francisco.") is read as what was slipped in, not as a menu.
 */
export function trimToNew(passage: string, reference: string): string {
  const H = new Set(servedWords(reference));
  const toks = passage.split(/\s+/).filter(Boolean);
  const known = (t: string) => servedWords(t).every((w) => H.has(w));
  let a = 0, b = toks.length;
  while (a < b && known(toks[a])) a++;
  while (b > a && known(toks[b - 1])) b--;
  return toks.slice(a, b).join(" ");
}

/**
 * The stretches of `text` whose wording `reference` does not have, however common their words are and wherever they were
 * slipped in: a stretch ends where the shared wording begins again, not at a full stop it may not have.
 */
export function wordingOnlyIn(text: string, reference: string): string[] {
  const H = servedWords(reference), grams = new Set<string>(), out: string[] = [];
  for (let i = 0; i + 3 <= H.length; i++) grams.add(H.slice(i, i + 3).join(" "));
  const raw: string[] = [], word: string[] = [];
  for (const tok of text.split(/\s+/)) { const w = servedWords(tok); if (w.length) { raw.push(tok); word.push(w.join(" ")); } }
  const shared = new Uint8Array(raw.length);
  for (let i = 0; i + 3 <= raw.length; i++) if (grams.has(word.slice(i, i + 3).join(" "))) shared[i] = shared[i + 1] = shared[i + 2] = 1;
  for (let i = 0; i < raw.length; i++) {
    if (shared[i]) continue;
    let j = i; while (j < raw.length && !shared[j]) j++;
    if (j - i >= 4) for (const s of raw.slice(i, j).join(" ").split(/(?<=[.!?])\s+/)) if (s.length > 12 && out.push(s) >= 300) return out;
    i = j;
  }
  return out;
}

export function passagesOnlyIn(text: string, reference: string, minRun = 8): string[] {
  const H = new Set(servedWords(reference));
  const out: string[] = [];
  // walk the original text sentence by sentence so the passages read as written
  for (const sentence of text.split(/(?<=[.!?])\s+|\n{2,}/)) {
    const words = servedWords(sentence);
    if (words.length < minRun) continue;
    let run = 0, longest = 0;
    for (const w of words) { run = H.has(w) ? 0 : run + 1; if (run > longest) longest = run; }
    const missing = words.filter((w) => !H.has(w)).length;
    if (longest >= minRun || (missing >= minRun && missing / words.length >= 0.7)) out.push(sentence.trim());
  }
  return out;
}
