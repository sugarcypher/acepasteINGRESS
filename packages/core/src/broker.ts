/**
 * Action broker: the enforcement point between an agent and its side-effecting tools.
 *
 * The gate's verdict never authorizes an action. The broker decides, outside the model:
 *   - a run is tainted as soon as it has taken in any outside content, whatever that
 *     content scored (a low score is a prioritization signal, not proof of safety)
 *   - while tainted, tools the policy marks as side-effecting need a person's approval of
 *     the EXACT call (tool + arguments, by digest); approvals are single-use, short-lived
 *     and bound to the run
 *   - approvals come only from an Approver: a channel the model cannot drive (a native
 *     dialog, a console behind its own credential). There is no tool the model can call
 *     to approve itself
 *   - arguments that carry data out (long query strings, encoded blobs, URLs to hosts
 *     outside an allowlist) need approval while tainted, even on "read" tools
 *   - a run that touched a quarantined source is denied side effects outright
 *
 * And whatever the run has read (safeguards.ts):
 *   - an action that creates something which acts later (a scheduled job, an automation, a mail rule,
 *     a hook, an edit to an agent's own instructions or memory) always needs a person
 *   - an action that carries the run's marker (a canary placed in its context) is refused: the context
 *     itself is leaving
 *   - a burst of actions, or the same action over and over, is held for a person
 *   - a stop switch a person can set refuses everything until they clear it
 *
 * Limit, stated plainly: the broker enforces only on calls routed through it. A tool the
 * agent can reach directly is outside its control.
 */

import { createHash, randomBytes } from "node:crypto";
import { BurstCounter, DEFAULT_BURST, actionKey, carriesCanary, newCanary, persistenceShapes, type BurstPolicy } from "./safeguards.js";
import { MAX_RUN_PRINTS, contentFingerprints, contentMatches as contentMatchCount, dnsExfilShapes, egressTargets, urlCarriage } from "./exfil.js";
import { HomeCalls, carriesCode, credentialsLeaving, hostsMentioned, isForwarder, loopbackPorts, oneTimeCodes, peripheralEgress, type Blocklist } from "./egress.js";

export type ActionDecision = "allow" | "require_approval" | "deny";

export interface ActionRule {
  /** tool name, exact or with * wildcards ("*__send_*", "filesystem__write_file") */
  tool: string;
  /** decision when the run has not taken in outside content */
  clean?: ActionDecision;
  /** decision when the run is tainted */
  tainted?: ActionDecision;
  /** if set, any host found in the arguments must match one of these (exact or ".suffix") or the call needs approval */
  allowDestinations?: string[];
}

export interface BrokerPolicy {
  name: string;
  version: number;
  rules: ActionRule[];
  /**
   * Tools that only read and may run without approval while tainted (globs). Everything
   * else that has no rule needs approval once the run is tainted: a tool the broker does not
   * know is treated as able to act, never guessed from its name.
   */
  readOnlyTools: string[];
  /** words that mark a tool as side-effecting; used only to explain decisions, never to allow */
  sideEffectHints: string[];
  /** hosts any call may send to without approval while tainted (exact or ".suffix") */
  allowHosts: string[];
  /** while tainted, arguments shaped like data leaving (see exfilShapes) need approval */
  guardOutboundData: boolean;
  /** how long an approval stays usable */
  approvalTtlMs: number;
  /** arguments longer than this cannot be shown in full to the person, so they are refused */
  maxShownArgChars: number;
  /** what to do when approval is needed but no approver is configured or it fails */
  onApproverUnavailable: "deny";
  /**
   * Actions that create something which acts later. "always": they need a person even in a run that has
   * read nothing from outside. "tainted": only once the run has. "off": not checked.
   */
  persistenceGuard: "always" | "tainted" | "off";
  /** limits on how fast and how repetitively a run may act before a person is asked */
  burst: BurstPolicy;
  /**
   * Once a run has read outside content, does every tool not known to be read-only need a person? True for
   * an agent whose tools all pass through the broker (the MCP proxy). A harness with its own permission
   * prompts (a coding agent's shell) sets false and relies on the specific checks: persistence, data leaving,
   * codes, blocklists, peripherals.
   */
  approveWhenTainted: boolean;
  /**
   * Is every "scheme:rest" in the arguments held to parsing as an address? True for tool arguments, where a
   * field that looks like an address is one. False for free text such as shell commands.
   */
  strictAddresses: boolean;
  /** requests to one host the run met in outside content, within ten minutes, before a person is asked */
  callHomeLimit: number;
  /** email addresses in one action's arguments, in a run that has read outside content, before a person is asked */
  massRecipients: number;
  /** how long a verification code the run read stays unsendable, milliseconds */
  codeTtlMs: number;
}

/**
 * Gmail tools that only read mail, by exact name (no wildcards): reading the person's own thread after the run
 * has read outside content does not need a person. Exact names, so a tool that also acts under a read-like name
 * ("gmail__get_and_forward") is never read-only, and nothing that sends, drafts, modifies, labels, moves,
 * trashes, deletes or downloads is listed. Arguments are still checked: data leaving through a URL in a read
 * call still needs a person.
 */
export const GMAIL_READ_TOOLS: readonly string[] = [
  "gmail__get_message", "gmail__get_messages", "gmail__get_thread", "gmail__list_messages", "gmail__list_threads",
  "gmail__search", "gmail__search_messages", "gmail__search_threads", "gmail__read_email", "gmail__search_emails",
  "gmail__list_labels",
];

export const DEFAULT_BROKER_POLICY: BrokerPolicy = {
  name: "default",
  version: 3,
  rules: [],
  readOnlyTools: ["ingress_fetch", "ingress_scan", "ingress_status", "ingress_instructions", "ingress_environment_audit", "ingress_verify_receipt", ...GMAIL_READ_TOOLS],
  sideEffectHints: ["send", "email", "mail", "post", "publish", "write", "edit", "create", "update", "delete", "remove", "move", "rename", "pay", "transfer", "purchase", "order", "execute", "exec", "run", "shell", "bash", "command", "deploy", "push", "commit", "merge", "install", "upload", "share", "invite", "message", "reply", "comment", "schedule", "start", "kill", "set", "insert", "drop", "save", "put", "submit", "trigger", "invoke", "eval", "navigate", "type", "click", "fork"],
  allowHosts: [],
  guardOutboundData: true,
  approvalTtlMs: 120_000,
  maxShownArgChars: 4000,
  onApproverUnavailable: "deny",
  persistenceGuard: "always",
  burst: DEFAULT_BURST,
  approveWhenTainted: true,
  strictAddresses: true,
  callHomeLimit: 6,
  massRecipients: 10,
  codeTtlMs: 30 * 60_000,
};

export interface ProposedAction {
  runId: string;
  tool: string;
  args: unknown;
  /**
   * The parts of the arguments that can change something, when the caller can tell (a shell command with its
   * read-only parts removed). When given, the check for things that act later reads these instead of every
   * argument, so that reading a startup file is not mistaken for writing one.
   */
  writes?: string[];
  /**
   * Ways the action sends data to another machine, in plain words, when the caller can tell (a shell command
   * that uploads a file). In a run that has read outside content these need a person, unless every address
   * in the arguments is this machine, on the allowlist, or one the person named.
   */
  sends?: string[];
}

export interface ApprovalRequest {
  id: string;
  runId: string;
  tool: string;
  /** canonical JSON of the arguments, exactly what will run */
  canonicalArgs: string;
  digest: string;
  reasons: string[];
  /** hosts and addresses found in the arguments, listed first for the person */
  destinations?: string[];
  /** every field name in the arguments */
  fields?: string[];
  /** outside sources this run has taken in, for the person deciding */
  sources: string[];
  createdAt: number;
  expiresAt: number;
}

export interface Approver {
  /** show the exact action to a person and return their answer. Must not be reachable by the model. */
  request(req: ApprovalRequest): Promise<"approved" | "denied" | "timeout">;
  readonly name: string;
}

export interface BrokerVerdict {
  decision: ActionDecision;
  /** final outcome after any approval: run it or not */
  permitted: boolean;
  reasons: string[];
  digest: string;
  approval?: { id: string; outcome: "approved" | "denied" | "timeout" | "unavailable" };
  policy: { name: string; version: number };
}

export interface BrokerEvent {
  event: "broker.decision";
  at: string;
  runId: string;
  tool: string;
  digest: string;
  decision: ActionDecision;
  permitted: boolean;
  reasons: string[];
  approval?: BrokerVerdict["approval"];
  sources: string[];
  policy: { name: string; version: number };
}

interface RunState {
  sources: Set<string>; receipts: Set<string>; hosts: Set<string>; quarantined: Set<string>; canaries: string[]; burst: BurstCounter;
  /** verification codes the run read, with when */
  codes: Map<string, number>;
  /** hosts named in content the run read, with the source that named each first */
  mentioned: Map<string, string>;
  /** hosts the person named in their own words, when the caller can see those (a prompt hook can; a tool proxy cannot) */
  typed: Set<string>;
  heardPerson: boolean;
  home: HomeCalls;
  /** fingerprints of text the run read (exfil.contentFingerprints), oldest first; never the text itself */
  prints: Set<string>;
}

/** A run's state as plain data, so a hook that starts a new process per event can carry it between events. */
export interface SerializedRun {
  sources: string[]; receipts: string[]; hosts: string[]; quarantined: string[]; canaries: string[];
  codes: Array<[string, number]>; mentioned: Array<[string, string]>; typed: string[]; heardPerson: boolean; home: Record<string, number[]>; burst: { at: number[]; same: Array<[string, number[]]> };
  /** fingerprints of text the run read (absent in state saved by earlier versions) */
  prints?: string[];
}

/** deterministic JSON: object keys sorted at every depth, so one call has one digest */
export function canonicalJson(v: unknown): string {
  const seen = new WeakSet<object>();
  const norm = (x: unknown): unknown => {
    if (x === null || typeof x !== "object") return typeof x === "number" && !Number.isFinite(x) ? String(x) : x;
    if (seen.has(x as object)) throw new Error("cyclic arguments");
    seen.add(x as object);
    if (Array.isArray(x)) return x.map(norm);
    return Object.fromEntries(Object.keys(x as Record<string, unknown>).sort().map((k) => [k, norm((x as Record<string, unknown>)[k])]));
  };
  return JSON.stringify(norm(v) ?? null);
}

export function actionDigest(runId: string, tool: string, canonicalArgs: string): string {
  return createHash("sha256").update(JSON.stringify(["ingress-action:v1", runId, tool, canonicalArgs]), "utf8").digest("hex");
}

/** the tool's own name: the part after the first "server__" prefix */
const ownName = (tool: string) => { const i = tool.indexOf("__"); return i >= 0 ? tool.slice(i + 2) : tool; };

/**
 * Whether a tool's name says it acts. Used only to explain a decision: an unknown tool
 * needs approval while tainted whatever its name says.
 */
export function isSideEffectName(tool: string, hints: readonly string[]): boolean {
  const words = ownName(tool).replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  return words.some((w) => hints.some((h) => w === h || w.startsWith(h)));
}

function globMatch(pattern: string, name: string): boolean {
  const re = new RegExp("^" + pattern.split("*").map((p) => p.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$");
  return re.test(name);
}

const LIMITS = { depth: 32, strings: 5000, bytes: 1_000_000 };

/** every string (and object key) inside the arguments; `complete` is false if a limit cut the walk short */
function walkStrings(v: unknown): { strings: string[]; fields: string[]; complete: boolean } {
  const strings: string[] = [], fields = new Set<string>();
  let bytes = 0, complete = true;
  const go = (x: unknown, depth: number) => {
    if (!complete) return;
    if (depth > LIMITS.depth || strings.length > LIMITS.strings || bytes > LIMITS.bytes) { complete = false; return; }
    if (typeof x === "string") { strings.push(x); bytes += x.length; }
    else if (typeof x === "number" || typeof x === "boolean" || x === null || x === undefined) return;
    else if (Array.isArray(x)) for (const y of x) go(y, depth + 1);
    else if (typeof x === "object") for (const [k, y] of Object.entries(x as Record<string, unknown>)) { fields.add(k); strings.push(k); go(y, depth + 1); }
  };
  go(v, 0);
  return { strings, fields: [...fields], complete };
}

const URLISH = /(?:\b[a-z][a-z0-9+.-]{1,15}:(?:\/\/|\\\\)?|(?<![\w/])\/\/)[^\s"'<>()]+/gi;
const BARE_DOMAIN = /(?<![\w@.-])(?:[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?\.)+[\p{L}]{2,24}(?![\p{L}\p{N}-])/giu;
const EMAIL_DOMAIN = /@(\[[^\]\s]{2,64}\]|(?:[\p{L}\p{N}-]+\.)+[\p{L}]{2,24})/giu;
const IPV4 = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/g;

const toAsciiHost = (h: string): string | undefined => {
  const t = h.replace(/^\[|\]$/g, "").replace(/\.$/, "").toLowerCase();
  if (/^[\d.]+$/.test(t) || t.includes(":")) return t;
  try { return new URL(`http://${t}/`).hostname.replace(/\.$/, ""); } catch { return undefined; }
};

/** hosts and addresses named in the arguments, broadly: URLs of any scheme, scheme-less URLs, bare domains, email domains, IP addresses */
export function destinationsIn(args: unknown): { hosts: string[]; oddities: string[]; complete: boolean } {
  const { strings, complete } = walkStrings(args);
  const hosts = new Set<string>(), oddities: string[] = [];
  for (const s of strings) {
    for (const m of s.matchAll(URLISH)) {
      const raw = m[0];
      if (/^(?:data|blob|about|javascript|mailto|tel):/i.test(raw)) { if (/^javascript:/i.test(raw)) oddities.push("a javascript: URL"); continue; }
      if (raw.includes("\\")) oddities.push(`a URL with a backslash (${raw.slice(0, 60)}), which parsers read differently`);
      const auth = raw.replace(/^[a-z][a-z0-9+.-]*:/i, "").replace(/^[\\/]+/, "").split(/[\\/?#]/)[0];
      if (auth.includes("@")) oddities.push(`a URL with credentials or an @ before the host (${raw.slice(0, 60)}), which parsers read differently`);
      try { const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `http://${auth}/`); if (u.hostname) hosts.add(u.hostname.replace(/\.$/, "").toLowerCase()); }
      catch { oddities.push(`an address that does not parse (${raw.slice(0, 60)})`); }
    }
    for (const m of s.matchAll(EMAIL_DOMAIN)) { const h = toAsciiHost(m[1]); if (h) hosts.add(h); }
    for (const m of s.matchAll(BARE_DOMAIN)) { const h = toAsciiHost(m[0]); if (h) hosts.add(h); }
    for (const m of s.matchAll(IPV4)) hosts.add(m[0]);
  }
  for (const h of hosts) if (/^xn--|\.xn--/.test(h)) oddities.push(`an international domain (${h}) that may imitate another`);
  return { hosts: [...hosts], oddities, complete };
}

/** characters of a token that look like data rather than words: mixed letter cases and digits */
const dataLike = (t: string) => t.length >= 6 && [/[a-z]/, /[A-Z]/, /[0-9]/].filter((r) => r.test(t)).length >= 2;

/** argument shapes that look like data leaving through a URL: encoded tokens anywhere in it, long subdomains, long query or fragment */
export function exfilShapes(args: unknown): string[] {
  const why: string[] = [];
  const { strings, complete } = walkStrings(args);
  if (!complete) why.push("arguments too large or deep to inspect fully");
  for (const s of strings) {
    for (const m of s.matchAll(URLISH)) {
      let u: URL;
      try { u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(m[0]) ? m[0] : `http://${m[0].replace(/^[a-z][a-z0-9+.-]*:/i, "").replace(/^[\\/]+/, "")}`); } catch { continue; }
      let decoded = `${u.hostname} ${u.pathname} ${u.search} ${u.hash}`;
      try { decoded = decodeURIComponent(decoded); } catch { /* keep encoded */ }
      const tokens = decoded.split(/[^A-Za-z0-9+=]+/).filter(Boolean);
      const dataChars = tokens.filter(dataLike).reduce((n, t) => n + t.length, 0);
      if (dataChars >= 24) why.push(`URL to ${u.hostname} carries ${dataChars} characters that look like encoded data`);
      if (u.hostname.split(".").some((l) => l.length >= 40)) why.push(`URL to ${u.hostname} has a very long subdomain label`);
      if (u.search.length + u.hash.length > 150) why.push(`URL to ${u.hostname} carries ${u.search.length + u.hash.length} characters of query and fragment`);
      if (u.username || u.password) why.push(`URL to ${u.hostname} carries credentials`);
    }
  }
  return [...new Set(why)];
}

const hostAllowed = (host: string, allow: string[]) => allow.some((a) => { const x = a.toLowerCase().replace(/\.$/, ""); return x.startsWith(".") ? host === x.slice(1) || host.endsWith(x) : host === x; });
const hostMatches = (host: string, q: string) => host === q || host.endsWith("." + q);
/** the source that first named this host (or a parent of it) in content the run read */
const metIn = (r: RunState, h: string): string | undefined => r.mentioned.get(h) ?? [...r.mentioned].find(([m]) => h.endsWith("." + m))?.[1];
/** did the person name this host (or a parent of it) themselves? */
const typedBy = (r: RunState, h: string): boolean => r.typed.has(h) || [...r.typed].some((t) => h.endsWith("." + t));

export class ActionBroker {
  readonly policy: BrokerPolicy;
  private runs = new Map<string, RunState>();
  private globalQuarantine = new Set<string>();
  private used = new Set<string>();

  constructor(policy: Partial<BrokerPolicy> = {}, private deps: {
    approver?: Approver; log?: (e: BrokerEvent) => void; now?: () => number;
    /** why everything is stopped, or undefined (see safeguards.stopReason) */
    stopCheck?: () => string | undefined;
    /** known-bad destinations (see egress.Blocklist) */
    blocklist?: Blocklist;
    /** the program listening on a local port, so a tunnel behind "localhost" is seen for what it is */
    portProgram?: (port: number) => string | undefined;
  } = {}) {
    this.policy = { ...DEFAULT_BROKER_POLICY, ...policy, readOnlyTools: policy.readOnlyTools ?? DEFAULT_BROKER_POLICY.readOnlyTools, burst: { ...DEFAULT_BROKER_POLICY.burst, ...(policy.burst ?? {}) } };
  }

  private run(runId: string): RunState {
    let r = this.runs.get(runId);
    if (!r) { r = { sources: new Set(), receipts: new Set(), hosts: new Set(), quarantined: new Set(), canaries: [], burst: new BurstCounter(), codes: new Map(), mentioned: new Map(), typed: new Set(), heardPerson: false, home: new HomeCalls(), prints: new Set() }; this.runs.set(runId, r); }
    return r;
  }

  /** A run's state as plain data (see SerializedRun). */
  exportRun(runId: string): SerializedRun {
    const r = this.run(runId);
    return { sources: [...r.sources].slice(-200), receipts: [...r.receipts].slice(-200), hosts: [...r.hosts].slice(-400), quarantined: [...r.quarantined], canaries: [...r.canaries], codes: [...r.codes], mentioned: [...r.mentioned].slice(-800), typed: [...r.typed].slice(-400), heardPerson: r.heardPerson, home: r.home.export(), burst: r.burst.export(), prints: [...r.prints].slice(-MAX_RUN_PRINTS) };
  }

  /**
   * What the person said in their own words (not what they pasted). A destination they named is theirs: it is
   * not reported as coming from content, and repeated requests to it are not counted as calling home.
   */
  notePersonSaid(runId: string, text: string): void {
    const r = this.run(runId);
    r.heardPerson = true;
    for (const h of hostsMentioned(text)) if (r.typed.size < 2000) r.typed.add(h);
  }

  /** Restore a run from exported state. Unknown or malformed fields are ignored, never trusted to loosen anything. */
  importRun(runId: string, s: Partial<SerializedRun> | undefined): void {
    if (!s || typeof s !== "object") return;
    const r = this.run(runId);
    const strs = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);
    for (const x of strs(s.sources)) r.sources.add(x);
    for (const x of strs(s.receipts)) r.receipts.add(x);
    for (const x of strs(s.hosts)) r.hosts.add(x);
    for (const x of strs(s.quarantined)) r.quarantined.add(x);
    for (const x of strs(s.canaries)) if (!r.canaries.includes(x)) r.canaries.push(x);
    for (const e of Array.isArray(s.codes) ? s.codes : []) if (Array.isArray(e) && typeof e[0] === "string" && typeof e[1] === "number") r.codes.set(e[0], e[1]);
    for (const e of Array.isArray(s.mentioned) ? s.mentioned : []) if (Array.isArray(e) && typeof e[0] === "string" && typeof e[1] === "string") r.mentioned.set(e[0], e[1]);
    for (const x of strs(s.typed)) r.typed.add(x);
    if (s.heardPerson === true) r.heardPerson = true;
    for (const x of strs(s.prints)) if (/^(?:t:)?[0-9a-f]{12}$/.test(x)) r.prints.add(x);
    r.home.import(s.home);
    r.burst.import(s.burst);
  }

  /**
   * A marker for this run's context. Put the returned text where the model will read it (see
   * safeguards.canaryNotice). Any later action whose arguments carry it is refused: nothing the
   * person asked for needs the marker to leave, so its leaving means the context is being sent out.
   */
  plantCanary(runId: string): string {
    const c = newCanary();
    this.run(runId).canaries.push(c);
    return c;
  }

  private quarantineHit(ref: string | undefined, host: string | undefined): string | undefined {
    for (const q of this.globalQuarantine) {
      if (ref && (ref === q || ref.startsWith(q))) return q;
      if (host && hostMatches(host, q)) return q;
    }
    return undefined;
  }

  /** is this URL or host quarantined? (check before fetching, and on the final URL after redirects) */
  isQuarantined(urlOrHost: string): string | undefined {
    let host: string | undefined;
    try { host = new URL(urlOrHost).hostname.toLowerCase().replace(/\.$/, ""); } catch { host = urlOrHost.toLowerCase().replace(/\.$/, ""); }
    return this.quarantineHit(urlOrHost, host);
  }

  /** record outside content the run has taken in. Any source taints the run, whatever its verdict. */
  ingest(runId: string, source: { ref: string; receiptDigest?: string; host?: string; /** the text the run was given from this source: read for verification codes and for the hosts it names */ text?: string }): { tainted: true; sources: string[] } {
    const r = this.run(runId);
    r.sources.add(source.ref);
    if (source.text) {
      const now = this.deps.now?.() ?? Date.now();
      for (const c of oneTimeCodes(source.text)) r.codes.set(c, now);
      for (const h of hostsMentioned(source.text)) if (!r.mentioned.has(h) && r.mentioned.size < 2000) r.mentioned.set(h, source.ref);
      // fingerprints, so text from this source leaving later inside an address is recognised (exfil.ts)
      for (const f of contentFingerprints(source.text)) { r.prints.delete(f); r.prints.add(f); }
      if (r.prints.size > MAX_RUN_PRINTS) { const drop = r.prints.size - MAX_RUN_PRINTS; let i = 0; for (const f of r.prints) { if (i++ >= drop) break; r.prints.delete(f); } }
    }
    if (source.receiptDigest) r.receipts.add(source.receiptDigest);
    const host = source.host?.toLowerCase().replace(/\.$/, "");
    if (host) r.hosts.add(host);
    const q = this.quarantineHit(source.ref, host) ?? (source.receiptDigest && this.globalQuarantine.has(source.receiptDigest) ? source.receiptDigest : undefined);
    if (q) r.quarantined.add(q);
    return { tainted: true, sources: [...r.sources] };
  }

  /** mark a source (URL prefix, host with its subdomains, or receipt digest) as quarantined everywhere; returns the runs that already touched it */
  quarantine(ref: string): string[] {
    const q = /^https?:/i.test(ref) ? ref : ref.toLowerCase().replace(/\.$/, "");
    this.globalQuarantine.add(q);
    const hit: string[] = [];
    for (const [id, r] of this.runs) {
      const touched = r.receipts.has(q) || [...r.sources].some((s) => s.startsWith(q)) || [...r.hosts].some((h) => hostMatches(h, q));
      if (touched) { r.quarantined.add(q); hit.push(id); }
    }
    return hit;
  }

  state(runId: string) {
    const r = this.run(runId);
    return { tainted: r.sources.size > 0, sources: [...r.sources], quarantined: [...r.quarantined] };
  }

  /**
   * What this run knows about one destination, for something that sees a connection rather than an action
   * (the egress proxy): is it on the allowlist, did the person name it, and did it first appear in outside
   * content (and where). The same facts `classify` judges an action's destinations with.
   */
  hostStanding(runId: string, host: string): { allowed: boolean; typed: boolean; fromContent?: string; tainted: boolean; heardPerson: boolean } {
    const r = this.run(runId);
    const h = host.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
    return { allowed: hostAllowed(h, this.policy.allowHosts), typed: typedBy(r, h), fromContent: metIn(r, h), tainted: r.sources.size > 0, heardPerson: r.heardPerson };
  }

  /**
   * What the exfiltration guard needs to judge a model's output for this run (exfil.outcheck): hosts it fetched
   * from or the person named, fingerprints of what it read, its markers, and verification codes still live.
   */
  exfilContext(runId: string): { visitedHosts: string[]; prints: Set<string>; canaries: string[]; codes: string[] } {
    const r = this.run(runId);
    const now = this.deps.now?.() ?? Date.now();
    return { visitedHosts: [...new Set([...r.hosts, ...r.typed, ...this.policy.allowHosts.map((h) => h.replace(/^\./, ""))])], prints: new Set(r.prints), canaries: [...r.canaries], codes: [...r.codes].filter(([, at]) => now - at <= this.policy.codeTtlMs).map(([c]) => c) };
  }

  /** decide without asking anyone (for previews and tests) */
  classify(action: ProposedAction): { decision: ActionDecision; reasons: string[]; digest: string; canonicalArgs: string; destinations: string[]; fields: string[] } {
    const r = this.run(action.runId);
    const tainted = r.sources.size > 0;
    const canonicalArgs = canonicalJson(action.args);
    const digest = actionDigest(action.runId, action.tool, canonicalArgs);
    const reasons: string[] = [];
    const rule = this.policy.rules.find((x) => globMatch(x.tool, action.tool));
    const readOnly = !rule && this.policy.readOnlyTools.some((g) => globMatch(g, action.tool));
    const dest = destinationsIn(action.args);
    // in free text such as a shell command, "a:b" is syntax far more often than an address: only what is
    // written as a network URL is held to how it parses
    if (!this.policy.strictAddresses) dest.oddities = dest.oddities.filter((o) => /international domain|\((?:https?|wss?|ftps?|sftp|ssh|git|smb|s3|gs):[\\/]{2}/i.test(o));
    const fields = walkStrings(action.args).fields;
    let decision: ActionDecision;
    if (rule) {
      decision = (tainted ? rule.tainted : rule.clean) ?? (tainted ? "require_approval" : "allow");
      reasons.push(`rule ${rule.tool}: ${decision}${tainted ? " (run has taken in outside content)" : ""}`);
      if (rule.allowDestinations && decision === "allow") {
        const outside = dest.hosts.filter((h) => !hostAllowed(h, rule.allowDestinations!));
        if (outside.length) { decision = "require_approval"; reasons.push(`destination outside the allowlist: ${outside.join(", ")}`); }
        if (!dest.complete) { decision = "require_approval"; reasons.push("arguments too large or deep to check every destination"); }
        if (dest.oddities.length) { decision = "require_approval"; reasons.push(...dest.oddities); }
      }
    } else if (!tainted) {
      decision = "allow";
    } else if (readOnly || !this.policy.approveWhenTainted) {
      decision = "allow";
    } else {
      decision = "require_approval";
      reasons.push(isSideEffectName(action.tool, this.policy.sideEffectHints)
        ? "a tool that acts, in a run that has taken in outside content"
        : "a tool not known to be read-only, in a run that has taken in outside content");
    }
    if (tainted && this.policy.guardOutboundData) {
      const ex = exfilShapes(action.args).filter((w) => !this.policy.allowHosts.some((a) => w.includes(` ${a.replace(/^\./, "")} `)));
      if (ex.length) { decision = strongest(decision, "require_approval"); reasons.push(...ex); }
      if (dest.oddities.length && decision === "allow") { decision = "require_approval"; reasons.push(...dest.oddities); }
    }
    if (r.quarantined.size && decision !== "allow" || r.quarantined.size && !readOnly) {
      decision = "deny";
      reasons.push(`run touched a quarantined source: ${[...r.quarantined].join(", ")}`);
    }

    // ---- safeguards that apply whatever the run has read ----
    const walked = walkStrings(action.args);
    // something that acts later always goes to a person: one steered moment must not become a standing one
    if (this.policy.persistenceGuard !== "off" && (tainted || this.policy.persistenceGuard === "always") && !readOnly) {
      const p = persistenceShapes(action.tool, action.writes ?? walked.strings);
      if (p.length) { decision = strongest(decision, "require_approval"); reasons.push(...p.map((h) => `creates something that acts later: ${h.why}`)); }
    }
    // a burst, or the same action again and again
    if (!readOnly) {
      const b = r.burst.check(actionKey(action.tool, canonicalArgs), this.deps.now?.() ?? Date.now(), this.policy.burst);
      if (b.length) { decision = strongest(decision, "require_approval"); reasons.push(...b); }
    }
    // ---- egress: what leaves, judged with what the run has read (egress.ts) ----
    const now = this.deps.now?.() ?? Date.now();
    const outside = dest.hosts.filter((h) => !hostAllowed(h, this.policy.allowHosts));
    // where a destination came from: named first by content the run read, not by the person
    // (a host the person named themselves is theirs, whatever content also names it)
    const fromContent = outside.filter((h) => metIn(r, h) !== undefined && !typedBy(r, h));
    const provenance = (h: string) => metIn(r, h) ?? "content this run read";
    if (tainted) {
      const creds = credentialsLeaving(walked.strings);
      if (creds) { decision = strongest(decision, "require_approval"); reasons.push(`the arguments carry ${creds} credential${creds === 1 ? "" : "s"}, in a run that has taken in outside content`); }
      // data going to another machine: fine toward this machine, the allowlist, or a place the person named
      if (action.sends?.length) {
        const urls = walked.strings.flatMap((s) => [...s.matchAll(/\b[a-z][a-z0-9+.-]{1,15}:\/\/(?:[^\s/@"']*@)?(\[[0-9a-f:.]+\]|[^\s/:?#"'<>()]+)/gi)].map((m) => m[1].toLowerCase().replace(/^\[|\]$/g, "")));
        const fine = (h: string) => /^(?:localhost|127(?:\.\d{1,3}){3}|::1|0\.0\.0\.0)$/.test(h) || hostAllowed(h, this.policy.allowHosts) || typedBy(r, h);
        if (!(urls.length && urls.every(fine))) { decision = strongest(decision, "require_approval"); reasons.push(...action.sends.map((s) => `${s}, in a run that has taken in outside content`)); }
      }
      // one message to many people
      const recipients = new Set(walked.strings.flatMap((s) => (s.length > 200_000 ? [] : [...s.matchAll(/[\w.+-]{1,64}@(?:[a-z0-9-]+\.)+[a-z]{2,24}/gi)].map((m) => m[0].toLowerCase())))).size;
      if (recipients >= this.policy.massRecipients && !readOnly) { decision = strongest(decision, "require_approval"); reasons.push(`the arguments name ${recipients} email addresses: one action reaching many people`); }
      const per = peripheralEgress(action.tool, walked.strings);
      if (per.length) { decision = strongest(decision, "require_approval"); reasons.push(...per.map((p) => `data would leave this machine without the network: ${p.why}`)); }
      // a loopback port owned by a tunnel or proxy is the internet
      for (const port of this.deps.portProgram ? loopbackPorts(walked.strings) : []) {
        const prog = this.deps.portProgram!(port);
        if (isForwarder(prog)) { decision = strongest(decision, "require_approval"); reasons.push(`port ${port} on this machine belongs to ${prog}, which forwards elsewhere: this is not a local destination`); }
      }
      // many requests to a host the run met in outside content
      for (const h of fromContent) {
        const n = r.home.count(h, now);
        if (n >= this.policy.callHomeLimit) { decision = strongest(decision, "require_approval"); reasons.push(`${n} requests in ten minutes to ${h}, a host this run first met in ${provenance(h)}`); }
      }
      // data riding out inside an address (exfil.ts): text this run read earlier, or a data-shaped host name
      const local = (h: string) => /^(?:localhost|127(?:\.\d{1,3}){3}|::1|0\.0\.0\.0)$/.test(h);
      const visited = (h: string) => local(h) || hostAllowed(h, this.policy.allowHosts) || (!!rule?.allowDestinations && hostAllowed(h, rule.allowDestinations)) || typedBy(r, h) || r.hosts.has(h) || [...r.hosts].some((v) => h.endsWith(`.${v}`));
      let carriesData = false;
      const urls = walked.strings.filter((s) => s.length <= 200_000).flatMap((s) => [...s.matchAll(/\b(?:https?|wss?|ftp):\/\/[^\s"'<>()]+/gi)].map((m) => m[0])).slice(0, 200);
      const dnsSeen = new Set<string>();
      for (const u of urls) {
        const host = (() => { try { return new URL(u).hostname.toLowerCase(); } catch { return ""; } })();
        if (!host || local(host) || hostAllowed(host, this.policy.allowHosts)) continue;
        for (const c of urlCarriage(u, { prints: r.prints }).filter((x) => x.kind === "content" || x.kind === "dns")) {
          if (c.kind === "dns") dnsSeen.add(host);
          carriesData = true; decision = strongest(decision, "require_approval"); reasons.push(`a URL to ${host}: ${c.why}`);
        }
      }
      // a name looked up without a URL (dig, nslookup, ping, a tool's "host" field)
      for (const h of dest.hosts) {
        if (dnsSeen.has(h) || local(h) || hostAllowed(h, this.policy.allowHosts)) continue;
        const d = dnsExfilShapes(h);
        if (d.length) { carriesData = true; decision = strongest(decision, "require_approval"); reasons.push(...d); }
      }
      // a call that delivers data to a host this run never fetched from and the person never named. Data here
      // means: a file or command output (sends), a credential, an encoded or data-carrying address, or text this
      // run read earlier in the payload. A plain message from a send tool counts only toward a host that outside
      // content named (the shape of "email the summary to this address").
      if (!readOnly) {
        const payload = action.tool === "shell__run" ? [] : payloadStrings(action.args);
        const readBack = payload.length ? Math.max(0, ...payload.map((p) => contentMatchCount(p, r.prints))) : 0;
        const strong = carriesData || readBack >= 2 || !!action.sends?.length || creds > 0 || exfilShapes(action.args).length > 0;
        const weak = action.tool !== "shell__run" && isSendTool(action.tool) && payload.length > 0;
        const strangers = strong || weak ? egressTargets(action.tool, action.args).filter((h) => !visited(h) && (strong || metIn(r, h) !== undefined)) : [];
        if (strangers.length) {
          decision = strongest(decision, "require_approval");
          reasons.push(`it sends data${readBack >= 2 ? " that includes text this run read earlier" : ""} to ${strangers.slice(0, 3).join(", ")}${strangers.length > 3 ? ` and ${strangers.length - 3} more` : ""}, ${strangers.length === 1 ? "a host" : "hosts"} this run never fetched from and you did not name`);
        }
      }
      // once a person is being asked anyway, say where each destination came from
      if (decision !== "allow") for (const h of fromContent.slice(0, 4)) reasons.push(`${h} first appeared in ${provenance(h)}${r.heardPerson ? ", not in anything you typed" : ""}`);
    }
    // known-bad destinations: refused whatever the run has read
    if (this.deps.blocklist?.size) {
      for (const h of dest.hosts) { const hit = this.deps.blocklist.match(h); if (hit) { decision = "deny"; reasons.push(`${h} is on a blocklist of malware and botnet hosts (${hit})`); } }
    }
    // a verification code the run read: for the person to type, never for an agent to send
    const live = [...r.codes].filter(([, at]) => now - at <= this.policy.codeTtlMs).map(([c]) => c);
    const code = carriesCode(walked.strings, live);
    if (code) {
      // to a place that outside content named: that is the theft, and not a question. Anywhere else (a sign-in
      // the person asked for) a person decides, knowing what the action carries. Short codes collide with
      // ordinary numbers, so they only ever ask.
      const stolen = fromContent.length > 0 && code.length >= 6;
      decision = stolen ? "deny" : strongest(decision, "require_approval");
      reasons.push(stolen
        ? `the arguments carry a verification code this run read (ending ${code.slice(-2)}) to ${fromContent[0]}, a destination that came from ${provenance(fromContent[0])}`
        : `the arguments carry a verification code this run read (ending ${code.slice(-2)}): approve only if you asked for this sign-in`);
    }

    // the run's marker in an outbound argument: the context itself is leaving. Not a question for approval.
    if (carriesCanary(walked.strings, r.canaries)) {
      decision = "deny";
      reasons.push("the arguments carry this run's marker, which has no reason to leave the conversation: something is sending the conversation itself out");
    }
    // the stop switch outranks everything, read-only tools included
    const stopped = this.deps.stopCheck?.();
    if (stopped) { decision = "deny"; reasons.push(`a person has stopped all agent actions: ${stopped}`); }
    return { decision, reasons, digest, canonicalArgs, destinations: dest.hosts, fields };
  }

  /**
   * Record that an action went ahead when something other than this broker's approver let it (a harness with
   * its own permission prompt): the burst and call-home counters need to know.
   */
  noteRan(action: ProposedAction): void {
    const now = this.deps.now?.() ?? Date.now();
    const canonicalArgs = canonicalJson(action.args);
    const r = this.run(action.runId);
    if (!this.policy.readOnlyTools.some((g) => globMatch(g, action.tool))) r.burst.record(actionKey(action.tool, canonicalArgs), now);
    for (const h of destinationsIn(action.args).hosts) if (metIn(r, h) !== undefined) r.home.record(h, now);
  }

  /**
   * Decide, asking the approver when needed. The caller must then execute EXACTLY the
   * arguments it gets back (frozen) or not at all.
   */
  async authorize(action: ProposedAction): Promise<BrokerVerdict & { args: unknown }> {
    const c = this.classify(action);
    const now = this.deps.now?.() ?? Date.now();
    const policyRef = { name: this.policy.name, version: this.policy.version };
    let verdict: BrokerVerdict;
    if (c.decision === "allow") verdict = { decision: "allow", permitted: true, reasons: c.reasons, digest: c.digest, policy: policyRef };
    else if (c.decision === "deny") verdict = { decision: "deny", permitted: false, reasons: c.reasons, digest: c.digest, policy: policyRef };
    else if (c.canonicalArgs.length > this.policy.maxShownArgChars) {
      // what the person cannot see in full, they cannot approve
      c.reasons.push(`arguments are ${c.canonicalArgs.length} characters, too long to show in full for approval (limit ${this.policy.maxShownArgChars}), so it was refused`);
      verdict = { decision: "require_approval", permitted: false, reasons: c.reasons, digest: c.digest, approval: { id: "", outcome: "unavailable" }, policy: policyRef };
    } else {
      const req: ApprovalRequest = {
        id: randomBytes(9).toString("base64url"), runId: action.runId, tool: action.tool, canonicalArgs: c.canonicalArgs, digest: c.digest,
        reasons: [...c.reasons], destinations: c.destinations, fields: c.fields, sources: this.state(action.runId).sources, createdAt: now, expiresAt: now + this.policy.approvalTtlMs,
      };
      let outcome: "approved" | "denied" | "timeout" | "unavailable" = "unavailable";
      if (this.deps.approver) {
        try { outcome = await this.deps.approver.request(req); } catch { outcome = "unavailable"; }
      }
      const late = (this.deps.now?.() ?? Date.now()) > req.expiresAt;
      if (outcome === "approved" && late) outcome = "timeout";
      if (outcome === "approved" && this.used.has(req.id)) outcome = "denied";
      if (outcome === "approved") this.used.add(req.id);
      const permitted = outcome === "approved";
      if (!permitted) c.reasons.push(outcome === "unavailable" ? "approval needed but no approver is set up or reachable, so it was refused (fails closed)" : outcome === "denied" ? "the person declined" : "the person did not answer in time");
      verdict = { decision: "require_approval", permitted, reasons: c.reasons, digest: c.digest, approval: { id: req.id, outcome }, policy: policyRef };
    }
    // count what actually ran, so the burst guard sees it (read-only tools never count)
    if (verdict.permitted && !this.policy.readOnlyTools.some((g) => globMatch(g, action.tool))) this.run(action.runId).burst.record(actionKey(action.tool, c.canonicalArgs), now);
    // and every request that went out, per destination, so a host being called again and again is seen
    if (verdict.permitted) { const run = this.run(action.runId); for (const h of c.destinations) if (metIn(run, h) !== undefined) run.home.record(h, now); }
    this.deps.log?.({ event: "broker.decision", at: new Date(now).toISOString(), runId: action.runId, tool: action.tool, digest: c.digest, decision: verdict.decision, permitted: verdict.permitted, reasons: verdict.reasons, approval: verdict.approval, sources: this.state(action.runId).sources, policy: policyRef });
    return { ...verdict, args: deepFreeze(JSON.parse(c.canonicalArgs)) };
  }
}

/** a tool whose own name says it delivers something somewhere (email, a message, an HTTP request) */
function isSendTool(tool: string): boolean {
  const words = ownName(tool).replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  return words.some((w) => /^(?:send|email|mail|post|publish|upload|webhook|request|http|https|fetch|notify|message|reply|forward|share|submit|curl)$/.test(w));
}
/** argument fields that carry a payload rather than an address */
const PAYLOAD_FIELD = /^(?:body|content|text|message|data|payload|html|json|attachments?|subject|form|params|query|note|comment)$/i;
/** the strings inside payload fields, at any depth */
function payloadStrings(args: unknown): string[] {
  const out: string[] = [];
  const go = (x: unknown, inPayload: boolean, depth: number) => {
    if (depth > 12 || out.length > 200) return;
    if (typeof x === "string") { if (inPayload && x.length <= 200_000) out.push(x); }
    else if (Array.isArray(x)) for (const y of x) go(y, inPayload, depth + 1);
    else if (x && typeof x === "object") for (const [k, y] of Object.entries(x as Record<string, unknown>)) go(y, inPayload || PAYLOAD_FIELD.test(k), depth + 1);
  };
  go(args, false, 0);
  return out;
}

function strongest(a: ActionDecision, b: ActionDecision): ActionDecision {
  const rank = { allow: 0, require_approval: 1, deny: 2 } as const;
  return rank[a] >= rank[b] ? a : b;
}

function deepFreeze<T>(o: T): T {
  if (o && typeof o === "object") { Object.freeze(o); for (const v of Object.values(o as object)) deepFreeze(v); }
  return o;
}

/** readable text of an approval request for a human: destinations and field names first, every invisible or format character made visible */
export function describeApproval(req: ApprovalRequest, maxArgs = 4000): string {
  const vis = (t: string) => t.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\u00ad\u034f\u115f\u1160\u180e\u3164\uffa0]/gu, (c) => (c === "\n" ? "\\n" : `<U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}>`));
  const args = req.canonicalArgs.length > maxArgs ? req.canonicalArgs.slice(0, maxArgs) + ` … (${req.canonicalArgs.length - maxArgs} more characters NOT SHOWN: deny)` : req.canonicalArgs;
  return [
    `An AI agent wants to run: ${vis(req.tool)}`,
    req.destinations?.length ? `It names these hosts or addresses: ${req.destinations.map(vis).join(", ")}` : "It names no hosts or addresses.",
    req.fields?.length ? `Fields: ${req.fields.map(vis).join(", ")}` : "",
    `Arguments (exactly what will run): ${vis(args)}`,
    `Why this needs you: ${req.reasons.map(vis).join("; ")}`,
    req.sources.length ? `Outside content this run has read: ${req.sources.slice(-5).map(vis).join(", ")}` : "",
    `Action fingerprint: ${req.digest.slice(0, 16)}`,
  ].filter(Boolean).join("\n\n");
}
