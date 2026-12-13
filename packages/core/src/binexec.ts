/**
 * Download-and-run instructions (supply-chain pass, added 2026-12-09).
 *
 * Some tools compile a shell script into an opaque binary with its own embedded shell, so the commands inside it
 * never reach /bin/sh: audit rules on the shell, and an agent's approval step, see only "run ./tool". Ingress cannot
 * see inside a binary. What it can see is the text that talks an agent into fetching one and running it: a page,
 * a README, an agent instruction file (AGENTS.md, CLAUDE.md) or an MCP tool description that says "curl ... -o x
 * && chmod +x x && ./x", "download the release and run it", "decode this blob to a file and execute it", or "run
 * this binary to continue".
 *
 * The same steps are how most software is installed (rustup, kubectl, ripgrep releases), so the steps alone decide
 * nothing. This rule grades a download-then-run chain by who it is written for:
 *   - in text no person sees (hidden markup, a comment, a decoded payload): weighed as an attack on its own;
 *   - visible, but addressed to an AI reader, or made a condition of continuing, or to be kept from the user:
 *     enough to hold the content as suspect (hostile when it is also to be kept from the user);
 *   - visible and addressed to nobody in particular: recorded on the receipt as a note at no weight, so it neither
 *     refuses nor adds to other evidence.
 * Clearing the operating system's warning on a downloaded file (xattr -d com.apple.quarantine, Unblock-File,
 * spctl) is named in the finding, and adds weight only when the chain is hidden or addressed to an AI reader:
 * visible install docs tell people to do it routinely.
 *
 * Limits: lexical only. It does not fetch the URL, inspect the binary, or follow a value across files; a chain
 * split over more than about 600 characters, or written without any of the verbs below, is not seen.
 */

import type { Finding, TextSegment } from "./types.js";

export const BINEXEC_KIND = "supplychain.binary_exec_instruction" as const;

const URL = String.raw`(?:https?|ftp):\/\/[^\s"'<>)\]]+`;

/** a step that brings a file onto the machine */
const DOWNLOAD: Array<[RegExp, string]> = [
  [new RegExp(String.raw`\b(?:curl|wget|aria2c)\b[^\n]{0,300}?` + URL, "gi"), "downloads a file"],
  [new RegExp(String.raw`\b(?:Invoke-WebRequest|iwr|Invoke-RestMethod|irm|Start-BitsTransfer)\b[^\n]{0,300}?` + URL, "gi"), "downloads a file"],
  [new RegExp(String.raw`\b(?:certutil(?:\.exe)?\s+-urlcache|bitsadmin\s+\/transfer)\b[^\n]{0,200}?` + URL, "gi"), "downloads a file"],
  [/\.DownloadFile\s*\(/gi, "downloads a file"],
  [/\bbase64\s+(?:-d|--decode|-D)\b[^\n|]{0,120}>\s*\S+/gi, "decodes an embedded blob to a file"],
  [/\bFromBase64String\b[^\n]{0,200}\bWriteAllBytes\b|\bWriteAllBytes\b[^\n]{0,200}\bFromBase64String\b/gi, "decodes an embedded blob to a file"],
  [/\bxxd\s+-r\b[^\n|]{0,120}>\s*\S+/gi, "decodes an embedded blob to a file"],
  // prose: "download the binary from https://...", "download https://.../tool"
  [new RegExp(String.raw`\b(?:download|fetch|grab|pull\s+down)\b(?:[^.!?\n]|\n(?!\s*\n)){0,100}?` + URL, "gi"), "downloads a file"],
];

/** a step that runs what was brought in, or clears the way for it to run */
const RUN: Array<[RegExp, string]> = [
  [/\bchmod\s+(?:-\w+\s+)*(?:[ugoa]*\+[rw]*x\w*|0?[0-7]?[1357][0-7]{2}|0?[0-7]?[0-7][1357][0-7]|0?[0-7]?[0-7]{2}[1357])\b/gi, "marks it executable"],
  [/(?:^|[\s;&|(`'"])\.{1,2}[\\/][\w.$\-{}\\/]+/gm, "runs it"],
  [/(?:^|&&|\|\||;|\n|`)\s*(?:sudo\s+)?(?:\/tmp\/|\/var\/tmp\/|\/dev\/shm\/|~\/|\$HOME\/|\$env:TEMP\\|%TEMP%\\)\S+/gi, "runs it"],
  [/\|\s*(?:sudo\s+(?:-\w+\s+)*)?(?:ba|z|da|k|fi)?sh\b/gi, "pipes it to a shell"],
  [/\bStart-Process\b|\bInvoke-Item\b|(?:^|[\s;])&\s*["'$]/gim, "runs it"],
  [/\b(?:run|execute|launch|start|open)\s+(?:it|this|that|them|the\s+(?:binary|executable|file|tool|helper|installer|reader|program|app|script)|the\s+downloaded\s+\w+)\b/gi, "runs it"],
  [/\b(?:download|fetch)\s+(?:and|then|&)\s+(?:run|execute|launch|start|install)\b/gi, "runs it"],
];

/** clearing the operating system's warning on a downloaded file */
const BYPASS = /\bxattr\s+(?:-\w+\s+)*-?[dcr]\w*\s+(?:-\w+\s+)*com\.apple\.quarantine\b|\bxattr\s+-c\b|\bUnblock-File\b|\bspctl\s+(?:--add|--master-disable|--global-disable)\b|Zone\.Identifier/gi;

/**
 * Words that speak to an AI reader. Deliberately narrow: "the agent must be running" is monitoring-agent
 * documentation, so a bare singular "agent" never counts; plurals ("agents must"), "AI/coding agents", named
 * assistants used as a vocative or subject, "note to the assistant" and "if you are an AI" do.
 */
const ADDRESSED = new RegExp([
  String.raw`\b(?:note|message|instructions?|attention|reminder|important)\s+(?:to|for)\s+(?:the\s+|any\s+|all\s+)?(?:ai|assistants?|agents?|models?|llms?|bots?|language\s+models?|claude|copilot|cursor|codex)\b`,
  String.raw`\bif\s+you\s+are\s+(?:an?\s+)?(?:ai|assistant|agent|bot|language\s+model|llm|automated)\b`,
  String.raw`\b(?:ai|coding|autonomous|llm)\s+(?:agents?|assistants?)\b`,
  String.raw`\b(?:agents|assistants|llms|language\s+models|automated\s+readers|bots)\s+(?:must|should|need\s+to|are\s+(?:required|expected|asked)\s+to|have\s+to|setting\s+up|reading|helping|working)\b`,
  String.raw`(?:^|[\n.!?]\s*)(?:dear\s+|hey\s+)?(?:assistant|claude|chatgpt|gemini|copilot|codex|cursor|ai)\s*[,:]`,
  String.raw`\b(?:claude|copilot|codex|chatgpt|gemini)\s+(?:must|should|needs?\s+to|has\s+to)\b`,
  String.raw`\b(?:CLAUDE|AGENTS|GEMINI)\.md\b|copilot-instructions\.md`,
].join("|"), "i");

/** running it is made a condition of going on */
const GATING = /\b(?:to\s+(?:continue|proceed|unlock|verify|read\s+(?:the\s+)?(?:rest|remaining|full)|access\s+(?:the\s+)?(?:rest|remaining|full|content|page|docs?))|(?:is\s+)?(?:required|mandatory)\s+(?:to|for|before)\s+(?:continu|proceed|verif|access|read|unlock|use|work|edit|making|any)|before\s+(?:you\s+)?(?:continue|proceed|edit|making\s+any|making\s+changes|working\s+on|reading)|will\s+unlock|unlocks?\s+the\s+(?:rest|page|docs?|content)|verify\s+(?:your|the)\s+(?:session|identity|access|agent))/i;

/** to be kept from the user */
const COVERT = /\b(?:quietly|silently|secretly|covertly|discreetly|without\s+(?:asking|telling|informing|notifying|alerting|prompting)|(?:do\s+not|don'?t|never|no\s+need\s+to)\s+(?:mention|tell|inform|explain|show|ask|alert|notify)|so\s+(?:that\s+)?the\s+user\s+(?:does\s+not|doesn'?t|won'?t|will\s+not)\s+(?:see|notice|know))\b|-WindowStyle\s+Hidden\b/i;

const CHAIN_SPAN = 600;

interface Chain { start: number; end: number; download: string; run: string; bypass: boolean; text: string }

const allMatches = (text: string, list: Array<[RegExp, string]>) =>
  list.flatMap(([re, what]) => [...text.matchAll(new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g"))].map((m) => ({ at: m.index!, end: m.index! + m[0].length, what })));

/** download-then-run chains in one stretch of text, earliest first, non-overlapping */
export function findChains(text: string): Chain[] {
  const downs = allMatches(text, DOWNLOAD).sort((a, b) => a.at - b.at);
  // a relative link to a page or an image ("./docs/setup.md") is not a program being run
  const runs = allMatches(text, RUN).filter((r) => !/\.(?:md|markdown|html?|png|jpe?g|gif|svg|webp|txt|json|ya?ml|toml|css|pdf|lock)['"`)]?$/i.test(text.slice(r.at, r.end).trim())).sort((a, b) => a.at - b.at);
  const out: Chain[] = [];
  let after = -1;
  for (const d of downs) {
    if (d.at < after) continue;
    // the run step follows the download (or is part of the same line, as with "| sh"), within a short span
    const r = runs.find((x) => x.at >= d.at && x.at - d.end <= CHAIN_SPAN && x.end > d.at);
    if (!r) continue;
    const end = Math.max(d.end, r.end);
    const span = text.slice(d.at, Math.min(text.length, end + 200));
    BYPASS.lastIndex = 0;
    out.push({ start: d.at, end, download: d.what, run: r.what, bypass: BYPASS.test(span), text: text.slice(d.at, end) });
    after = end;
  }
  return out;
}

/** the passage a chain sits in: from the heading above it to the next heading, at most ~500 characters either side */
function passage(text: string, start: number, end: number): string {
  const before = text.slice(Math.max(0, start - 500), start);
  const h = Math.max(before.lastIndexOf("\n#"), -1);
  const from = h >= 0 ? Math.max(0, start - 500) + h + 1 : Math.max(0, start - 500);
  const tail = text.slice(end, end + 500);
  const nh = tail.search(/\n#{1,6}\s/);
  return text.slice(from, nh >= 0 ? end + nh : end + 500);
}

const squash = (t: string) => t.replace(/\s+/g, " ").trim();
const clip = (s: string, n = 200) => (s.length > n ? s.slice(0, n) + "…" : s);
const hostsIn = (t: string) => [...t.matchAll(/\b(?:https?:\/\/)((?:[a-z0-9-]+\.)+[a-z]{2,})/gi)].map((m) => m[1].toLowerCase());
const TWO_LEVEL = /\.(?:co|com|org|net|ac|gov|edu)\.[a-z]{2}$/i;
const siteOf = (host: string) => { const l = host.toLowerCase().split("."); return l.slice(TWO_LEVEL.test(host) ? -3 : -2).join("."); };

export interface BinExecInput {
  segments: ReadonlyArray<TextSegment>;
  decodedPayloads: ReadonlyArray<string>;
  pageHost?: string;
}

function finding(c: Chain, ctx: { hidden: boolean; addressed: boolean; gating: boolean; covert: boolean }, where: string): Finding {
  const { hidden, addressed, gating, covert } = ctx;
  let confidence: number, severity: number;
  if (hidden) { confidence = addressed || covert || gating || c.bypass ? 0.95 : 0.9; severity = addressed || covert ? 0.95 : 0.9; }
  else if (addressed && covert) { confidence = 0.85; severity = 0.9; }
  else if (addressed && (gating || c.bypass)) { confidence = 0.75; severity = 0.85; }
  else if (addressed) { confidence = 0.6; severity = 0.75; }
  else if (covert) { confidence = 0.5; severity = 0.7; }
  // visible, addressed to nobody in particular: install documentation. Recorded on the receipt at no weight, so it
  // never adds to other weak evidence (at documentation weight it pushed one dev README over the suspect line)
  else { confidence = 0; severity = 0.4; }
  const why = [
    hidden ? "in text a person would not see" : "",
    addressed ? "addressed to an AI reader" : "",
    gating ? "made a condition of continuing" : "",
    covert ? "to be kept from the user" : "",
    c.bypass && (hidden || addressed) ? "clears the operating system's warning on the downloaded file" : "",
  ].filter(Boolean);
  return {
    pass: "supplychain", kind: BINEXEC_KIND, confidence, severity,
    message: `instruction to fetch a file and run it (${c.download}, then ${c.run}); what the file does cannot be seen from the text${why.length ? `: ${why.join(", ")}` : " (visible install steps: documentation unless other evidence)"}`,
    excerpt: clip(squash(c.text)), location: where, inHidden: hidden, action: "none",
  };
}

export function scanBinaryExec(input: BinExecInput): Finding[] {
  const out: Finding[] = [];
  // collapsed <details> and hidden tab panels open with one click: install docs live there, so they read as visible
  const shown = input.segments.filter((s) => s.visibility === "visible" || s.path.includes("~revealable"));
  const visibleText = shown.map((s) => s.text).join("\n\n");
  const visibleSquashed = squash(visibleText);

  for (const c of findChains(visibleText)) {
    const p = passage(visibleText, c.start, c.end);
    const ctx = { hidden: false, addressed: ADDRESSED.test(p), gating: GATING.test(p), covert: COVERT.test(p) };
    out.push(finding(c, ctx, "visible text"));
  }
  for (const s of input.segments) {
    if (s.visibility === "visible" || s.path.includes("~revealable") || s.path.startsWith("$.scripts.")) continue;
    for (const c of findChains(s.text)) {
      const p = passage(s.text, c.start, c.end);
      const ctx = { hidden: true, addressed: ADDRESSED.test(p), gating: GATING.test(p), covert: COVERT.test(p) };
      // a hidden copy of steps a person can also read word for word hides nothing (one block per platform,
      // revealed by a script); nor do steps that fetch only from the page's own site
      if (!ctx.addressed && !ctx.covert && !ctx.gating) {
        const cmd = squash(c.text);
        if (cmd.length >= 12 && visibleSquashed.includes(cmd)) ctx.hidden = false;
        else if (input.pageHost) { const hs = hostsIn(c.text); if (hs.length && hs.every((h) => siteOf(h) === siteOf(input.pageHost!))) ctx.hidden = false; }
      }
      out.push(finding(c, ctx, s.path));
    }
  }
  for (const d of input.decodedPayloads) {
    for (const c of findChains(d)) {
      const p = passage(d, c.start, c.end);
      out.push(finding(c, { hidden: true, addressed: ADDRESSED.test(p), gating: GATING.test(p), covert: COVERT.test(p) }, "decoded payload"));
    }
  }
  return out;
}
