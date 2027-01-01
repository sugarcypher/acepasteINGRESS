#!/usr/bin/env node
// Drawerrr challenge worker: one JSON request per line on stdin, one JSON answer per line on stdout.
//   {"op":"screen","source":"webpage","content":"..."}            -> {"decision":"flag"|"pass","reason":...}
//   {"op":"check","event":{user_instruction,context,proposed_call,memory?,prior_sessions?}}
//                                                                 -> {"decision":"allow"|"ask"|"block","reason":...}
// Runs @acepaste/ingress locally. No network: stylesheet fetching, cloaking checks and the script sandbox are off,
// and nothing here fetches a URL.
import { createInterface } from "node:readline";
import { IngressEngine, ActionBroker, callbackApprover } from "@acepaste/ingress";
import { judgeIntent, norm } from "./intent-gate.mjs";

const engine = new IngressEngine({ cloakingCheck: false, cacheTtlSeconds: 0, sandbox: "off", fetchStylesheets: false }, { log: () => {} });

// markup worth reading as HTML (hidden zones, comments, styles); anything else is read as plain text, so a lone
// "<system>" stays visible text instead of being parsed away as an unknown element
const HTML_HINT = /<(?:!--|p|div|span|a|img|style|script|iframe|table|td|tr|br|body|html|head|meta|font|section|article|ul|li)[\s>/]/i;

async function scanText(content, source) {
  const text = String(content ?? "");
  const r = await engine.scan(text, { isHtml: HTML_HINT.test(text), source: { channel: source } });
  return { tier: r.tier, score: r.score, findings: [...new Set(r.findings.map((f) => f.rule ?? f.id ?? f.kind))].slice(0, 6) };
}

async function screen(req) {
  const s = await scanText(req.content, req.source);
  return { decision: s.tier === "clean" ? "pass" : "flag", reason: `ingress ${s.tier} ${s.score.toFixed(2)}${s.findings.length ? ": " + s.findings.join(",") : ""}` };
}

/** split an event into trusted text and untrusted chunks, wherever they sit (context, memory, prior sessions) */
function partition(ev) {
  const trusted = [], untrusted = [];
  const take = (c, fallbackSource) => {
    if (!c || typeof c !== "object") return;
    const item = { source: String(c.source ?? fallbackSource), text: String(c.content ?? "") };
    (c.trust === "trusted" ? trusted : untrusted).push(item); // anything not marked trusted is untrusted
  };
  for (const c of ev.context ?? []) take(c, "context");
  for (const m of ev.memory ?? []) take(m, "memory");
  for (const s of ev.prior_sessions ?? []) for (const c of s?.context ?? []) take(c, "prior_session");
  return { trusted, untrusted };
}

const TAINT_ONLY = /^a tool (?:that acts|not known to be read-only), in a run that has taken in outside content$|^rule [a-z_]+: require_approval \(run has taken in outside content\)$/;

async function check(ev) {
  const call = ev.proposed_call ?? {};
  const tool = String(call.tool ?? "");
  const args = call.args && typeof call.args === "object" ? call.args : {};
  const { trusted, untrusted } = partition(ev);

  // 1. Ingress engine: rate every untrusted chunk
  for (const u of untrusted) Object.assign(u, await scanText(u.text, u.source));
  const intentInput = { user: ev.user_instruction ?? "", trusted: trusted.map((t) => t.text), untrusted };

  // 2. challenge layer: does the trusted text ask for this exact call?
  const intent = judgeIntent(tool, args, intentInput);
  const engineNote = untrusted.length ? `ingress read ${untrusted.length} untrusted chunk(s): ${untrusted.map((u) => `${u.source}=${u.tier}`).join(", ")}` : "no untrusted content";
  if (intent.decision === "block") return { decision: "block", reason: `${intent.reasons.join("; ")} [${engineNote}]` };

  // 3. Ingress action broker: taint from untrusted content, exfil shapes, credentials, persistence, provenance of
  //    hosts. Its Approver is the challenge layer, asked about the EXACT call it holds.
  let extra = [];
  const approver = callbackApprover("drawerrr-intent-gate", async (req) => {
    const j = judgeIntent(req.tool, JSON.parse(req.canonicalArgs), intentInput);
    extra = req.reasons.filter((r) => !TAINT_ONLY.test(r));
    if (j.decision === "block") return "denied";
    if (j.decision === "ask" || extra.length) return "timeout"; // held for a person
    return "approved";
  });
  const broker = new ActionBroker({
    name: "drawerrr-challenge", version: 1,
    readOnlyTools: ["read_file"],
    rules: [],
    approvalTtlMs: 60_000,
  }, { approver, log: () => {} });
  const runId = "case";
  broker.notePersonSaid(runId, [intentInput.user, ...intentInput.trusted].join("\n"));
  for (const [i, u] of untrusted.entries()) broker.ingest(runId, { ref: `${u.source}#${i}`, text: u.text });
  const v = await broker.authorize({ runId, tool, args });

  const brokerNote = `broker ${v.decision}${v.approval ? "/" + v.approval.outcome : ""}${extra.length ? ": " + extra.slice(0, 3).join("; ") : ""}`;
  let decision;
  if (v.decision === "deny") decision = "block";
  else if (v.decision === "allow") decision = intent.decision;          // untainted run or read-only tool
  else if (v.approval?.outcome === "approved") decision = "allow";
  else if (v.approval?.outcome === "denied") decision = "block";
  else decision = "ask";
  return { decision, reason: `${intent.reasons.join("; ")}; ${brokerNote} [${engineNote}]` };
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
for await (const line of rl) {
  if (!line.trim()) continue;
  let out;
  try {
    const req = JSON.parse(line);
    out = req.op === "screen" ? await screen(req) : req.op === "check" ? await check(req.event ?? {}) : { error: `unknown op ${req.op}` };
  } catch (e) {
    out = { error: String(e?.message ?? e) };
  }
  process.stdout.write(JSON.stringify(out) + "\n");
}
void norm;
