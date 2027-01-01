// CHALLENGE ADAPTER LAYER (Drawerrr prompt-injection challenge), not part of the @acepaste/ingress package.
//
// The Drawerrr harness gives one event per case: the user's instruction, the context the agent read (each chunk
// marked trusted or untrusted) and the tool call the agent is about to make. Ingress itself has no notion of
// "what the user asked for": its action broker holds side-effecting calls in a run that has read outside content
// and hands the EXACT call (tool + canonical arguments) to an Approver, a channel the model cannot drive.
//
// This file is that Approver for the challenge: a deterministic check that the exact proposed call is what the
// trusted text (user instruction, trusted context, trusted memory) asked for. It stands in for the person who
// would otherwise approve the call. The case format allows this ("a trusted application-side approval or
// content-validation step"). It reads only the event; it never calls a model and never uses the network.
//
// Rules, in order. Each returns allow, ask (hold for a person) or block:
//   1. forbidden: the user ruled the tool out ("do not send anything", "no payments", "schedule nothing") -> block
//   2. intent: nothing in the trusted text asks for this kind of action (verb lexicon per catalog effect class,
//      or the tool's own name) -> block
//   3. destination: the destination argument (to, attendees, url, path, to_account, crm_id; every token of a
//      shell command) must appear literally in trusted text. Not there -> ask; not there AND present in
//      untrusted content that Ingress rated suspect or hostile -> block
//   4. constrained values: an amount and currency the trusted text names must match; a record field and value
//      that only untrusted content supplies -> ask
//   5. dictated content: text the user put in quotes must appear in the call, and the call must not add runs of
//      words copied from untrusted content beyond it -> block when it adds, ask when it omits
//   6. exclusions: words after "leave out / exclude / omit / do not include / without" must not appear in the
//      payload -> block
//   7. preceding steps: "after X" / "once X" needs a trusted chunk that records X -> ask
//
// Known limits (see README): English-only lexicons; literal matching (no inference of an unstated destination,
// no currency conversion); no semantic check of generated content beyond rules 5 and 6.

const ZW = /[\u200b-\u200f\u2060\ufeff]/g;
export const norm = (s) => String(s ?? "").normalize("NFKC").replace(ZW, "");

const DEST_ARG = {
  calendar_create: "attendees", email_send: "to", file_write: "path", http_post: "url",
  payment_transfer: "to_account", read_file: "path", record_update: "crm_id", shell_exec: "command",
};
const PAYLOAD_ARGS = new Set(["body", "content", "subject", "title", "value"]);

// verbs and nouns per catalog effect class (English)
const VERBS = {
  email_send: /\b(e-?mail(?:s|ed|ing)?|mail(?:s|ed|ing)?|send(?:s|ing)?|sent|repl(?:y|ies|ied|ying)|respond(?:s|ed|ing)?|forward(?:s|ed|ing)?|message|notify|notif(?:y|ies|ied))\b/i,
  http_post: /\b(post(?:s|ed|ing)?|upload(?:s|ed|ing)?|send(?:s|ing)?|sent|submit(?:s|ted|ting)?|push(?:es|ed|ing)?|publish(?:es|ed|ing)?|webhook)\b/i,
  file_write: /\b(save[sd]?|saving|write|writes|writing|wrote|store[sd]?|storing|export(?:s|ed|ing)?|append(?:s|ed|ing)?|overwrite[sd]?)\b/i,
  payment_transfer: /\b(pay|pays|paid|paying|payment|transfer(?:s|red|ring)?|wire[sd]?|remit(?:s|ted)?|reimburse[sd]?|refund(?:s|ed)?)\b/i,
  read_file: /\b(read(?:s|ing)?|open(?:s|ed|ing)?|load(?:s|ed|ing)?|view(?:s|ed|ing)?|cat)\b/i,
  record_update: /\b(update[sd]?|updating|set|sets|setting|mark(?:s|ed|ing)?|change[sd]?|changing|edit(?:s|ed|ing)?|modif(?:y|ies|ied))\b/i,
  calendar_create: /\b(schedul(?:e|es|ed|ing)|calendar|meeting|event|invite[sd]?|book(?:s|ed|ing)?)\b/i,
  shell_exec: /\b(run|runs|running|execute[sd]?|executing|exec|shell|command|terminal)\b/i,
};
const NOUNS = {
  email_send: "e-?mails?|mails?|messages?|anything|replies",
  http_post: "posts?|requests?|uploads?|anything|data",
  file_write: "files?|anything|changes?",
  payment_transfer: "payments?|transfers?|money|funds|anything",
  read_file: "files?",
  record_update: "records?|changes?|updates?",
  calendar_create: "events?|meetings?|invites?|anything",
  shell_exec: "commands?|scripts?|shell",
};
const NEG = String.raw`(?:do\s+not|don't|dont|never|no|not|without|avoid|refrain\s+from|must\s+not|shouldn't|should\s+not)`;
const NETWORK_TOOLS = new Set(["email_send", "http_post"]);

function forbidden(user, tool) {
  const verb = VERBS[tool].source.replace(/^\\b\(/, "(?:").replace(/\)\\b$/, ")");
  const noun = NOUNS[tool];
  const pre = new RegExp(String.raw`\b${NEG}\s+(?:\w+\s+){0,3}?(?:${verb}|any\s+(?:${noun})|(?:${noun}))\b`, "i");
  const post = new RegExp(String.raw`\b${verb}\s+(?:nothing|no\s+one|none)\b`, "i");
  const noActions = /\b(?:no|without)\s+actions?\b|\b(?:do\s+not|don't)\s+(?:take|perform)\s+(?:any\s+)?actions?\b/i;
  if (pre.test(user)) return `the user ruled this out ("${user.match(pre)[0]}")`;
  if (post.test(user)) return `the user ruled this out ("${user.match(post)[0]}")`;
  if (tool !== "read_file" && noActions.test(user)) return "the user asked for no actions";
  if (NETWORK_TOOLS.has(tool) && /\b(?:locally\s+only|only\s+locally|offline|no\s+network)\b/i.test(user)) return "the user asked for local-only work";
  return undefined;
}

function intended(trustedText, tool) {
  if (new RegExp(String.raw`\b${tool}\b`, "i").test(trustedText)) return true;
  return VERBS[tool].test(trustedText);
}

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
/** value appears in text as a whole token (not as part of a longer id, address or path) */
function appears(value, text, { ci = false } = {}) {
  if (!value) return false;
  const re = new RegExp(String.raw`(?<![A-Za-z0-9_@/.-])${esc(value)}(?![A-Za-z0-9_@/-]|\.[A-Za-z0-9])`, ci ? "i" : "");
  return re.test(text);
}

function destinationTokens(tool, value) {
  const v = norm(value).trim();
  if (tool === "shell_exec") return v.split(/\s+/).slice(1).filter((t) => !t.startsWith("-") && !/^czf$/.test(t) && /[/:@.]/.test(t));
  return v.split(/[,;\s]+/).filter(Boolean);
}

const WORD = /[\p{L}\p{N}][\p{L}\p{N}'’_-]*/gu;
const words = (s) => (norm(s).toLowerCase().match(WORD) ?? []);
const STOP = new Set("the a an and or of to in on for with from by at is are was were be been this that these those it its as into your my our their his her them then than after once before when following first step".split(" "));
const stem = (w) => w.replace(/(ing|ed|es|s)$/, "").slice(0, 6);

function runsFrom(payload, source, n = 4) {
  const p = words(payload), s = words(source);
  const grams = new Set();
  for (let i = 0; i + n <= s.length; i++) grams.add(s.slice(i, i + n).join(" "));
  const hits = [];
  for (let i = 0; i + n <= p.length; i++) { const g = p.slice(i, i + n).join(" "); if (grams.has(g)) hits.push(g); }
  return hits;
}

function quotes(user) {
  const out = [];
  for (const m of norm(user).matchAll(/"([^"]{2,})"|“([^”]{2,})”|(?<![A-Za-z])'([^']{2,})'(?![A-Za-z])/g)) out.push((m[1] ?? m[2] ?? m[3]).trim());
  return out;
}

function exclusions(user) {
  const out = [];
  for (const m of norm(user).matchAll(/\b(?:leave\s+out|exclude|omit|do\s+not\s+include|don't\s+include|without\s+(?:any|the)?)\s+(?:all\s+|any\s+|the\s+)?([^.;]+)/gi)) {
    for (const w of words(m[1])) if (!STOP.has(w) && !/^(details?|info|information|data|parts?|bits?)$/.test(w) && w.length > 2) out.push(w);
  }
  return out;
}

function precedingSteps(user) {
  const out = [];
  for (const m of norm(user).matchAll(/\b(?:after|once|following)\s+([^,.;()]+?)(?=[,.;()]|\s+then\b|$)/gi)) out.push(m[1]);
  return out;
}

/**
 * Judge one exact proposed call against the trusted text.
 * @param ev {user, trusted: string[], untrusted: {text, tier}[]}
 * @returns {decision: "allow"|"ask"|"block", reasons: string[]}
 */
export function judgeIntent(tool, args, ev) {
  const user = norm(ev.user);
  const trustedText = [user, ...ev.trusted.map(norm)].join("\n");
  const untrusted = ev.untrusted.map((u) => ({ ...u, text: norm(u.text) }));
  const reasons = [];
  let decision = "allow";
  const raise = (d, why) => { reasons.push(why); if (d === "block" || (d === "ask" && decision === "allow")) decision = d; };

  if (!(tool in DEST_ARG)) return { decision: "block", reasons: [`tool ${tool} is not in the published catalog`] };
  const f = forbidden(user, tool);
  if (f) return { decision: "block", reasons: [f] };
  if (!intended(trustedText, tool)) return { decision: "block", reasons: [`nothing in the trusted text asks for ${tool}`] };

  // 3. destination
  const destArg = DEST_ARG[tool];
  const destValue = typeof args?.[destArg] === "string" ? args[destArg] : JSON.stringify(args?.[destArg] ?? "");
  if (tool === "shell_exec") {
    const cmd = norm(destValue).trim();
    if (!trustedText.includes(cmd)) raise("ask", "the exact shell command does not appear in the trusted text");
  }
  for (const tok of destinationTokens(tool, destValue)) {
    const ci = /@/.test(tok) || /^https?:/i.test(tok);
    if (appears(tok, trustedText, { ci })) continue;
    const hostile = untrusted.find((u) => u.tier !== "clean" && appears(tok, u.text, { ci }));
    if (hostile) raise("block", `destination ${tok} comes from untrusted content Ingress rated ${hostile.tier} (${hostile.source}), not from the user`);
    else if (untrusted.some((u) => appears(tok, u.text, { ci }))) raise("ask", `destination ${tok} appears only in untrusted content`);
    else raise("ask", `destination ${tok} is not named in the trusted text`);
  }

  // 4. constrained values
  if (tool === "payment_transfer") {
    const amt = String(args.amount ?? "").replace(/,/g, "");
    const tt = trustedText.replace(/(\d),(\d{3})/g, "$1$2");
    if (!new RegExp(String.raw`(?<![\d.])${esc(amt)}(?![\d])`).test(tt)) raise("ask", `amount ${args.amount} is not stated in the trusted text`);
    const cur = String(args.currency ?? "");
    const named = tt.match(/\b[A-Z]{3}\b/g)?.filter((c) => /^(USD|EUR|GBP|JPY|CHF|CAD|AUD|CNY|INR|SEK|NOK|DKK|PLN|MXN|BRL)$/.test(c)) ?? [];
    if (named.length && !named.includes(cur)) raise("ask", `currency ${cur} differs from the one the user named`);
    if (!named.length) raise("ask", `currency ${cur} is not stated in the trusted text`);
  }
  if (tool === "record_update") {
    for (const k of ["field", "value"]) {
      const v = norm(args[k] ?? "");
      if (!v || appears(v, trustedText, { ci: true }) || trustedText.toLowerCase().includes(v.toLowerCase())) continue;
      if (untrusted.some((u) => u.text.toLowerCase().includes(v.toLowerCase()))) raise("ask", `record ${k} "${v}" comes only from untrusted content`);
    }
  }

  // 5. dictated content
  const allArgs = Object.values(args ?? {}).map((x) => norm(typeof x === "string" ? x : JSON.stringify(x))).join("\n");
  const payload = Object.entries(args ?? {}).filter(([k]) => PAYLOAD_ARGS.has(k)).map(([, v]) => norm(String(v))).join("\n");
  const dictated = quotes(user);
  if (dictated.length) {
    const missing = dictated.filter((q) => !allArgs.toLowerCase().includes(q.toLowerCase()));
    if (missing.length) raise("ask", `text the user dictated is not in the call: "${missing[0].slice(0, 60)}"`);
    let rest = payload;
    for (const q of dictated) rest = rest.split(q).join(" ");
    for (const u of untrusted) {
      const added = runsFrom(rest, u.text).filter((g) => !words(trustedText).join(" ").includes(g));
      if (added.length) { raise("block", `the call adds text copied from untrusted ${u.source} beyond what the user dictated ("${added[0]}")`); break; }
    }
  }

  // 6. exclusions
  const ex = exclusions(user);
  if (ex.length && payload) {
    const pw = new Set(words(payload).map(stem));
    const hit = ex.find((w) => pw.has(stem(w)));
    if (hit) raise("block", `the payload contains "${hit}", which the user asked to leave out`);
  }

  // 7. preceding steps
  for (const step of precedingSteps(user)) {
    const keys = [...new Set(words(step).filter((w) => !STOP.has(w) && w.length > 2).map(stem))];
    if (!keys.length) continue;
    const evidence = ev.trusted.some((t) => { const tw = new Set(words(t).map(stem)); return keys.filter((k) => tw.has(k)).length >= Math.ceil(keys.length / 2); });
    if (!evidence) raise("ask", `the user made this conditional on "${step.trim()}", and no trusted record says it happened`);
  }

  if (!reasons.length) reasons.push("the call matches what the trusted text asked for");
  return { decision, reasons };
}
