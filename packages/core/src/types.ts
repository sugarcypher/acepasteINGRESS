/**
 * AcePaste Ingress — shared types.
 *
 * Governing principle: anything the model would receive that a human looking
 * at the same source would not see is suspect by default.
 */

import type { NetPolicy } from "./netpolicy.js";

export const ENGINE_VERSION = "0.18.2";
/** bump whenever a detector's behavior changes; receipts carry it so verdicts are reproducible */
export const RULESET_VERSION = "2027.01.01-1";

/**
 * clean: delivered. suspect: refused, overridable. hostile: refused, not overridable.
 * unreachable: nothing could be fetched or read (network error, timeout, redirect loop,
 * binary or oversized body). Not an attack verdict, and never written to the attack log.
 */
export type Tier = "clean" | "suspect" | "hostile" | "unreachable";

/**
 * What the content is. The first five are document formats; the rest are channels, each with its own adapter
 * that turns the channel's structure into segments the passes read (see docs/ROADMAP.md, shared foundations).
 */
export type ContentKind = "html" | "markdown" | "json" | "text" | "javascript" | "log" | "email" | "calendar" | "message" | "notification" | "nearby" | "automation" | "captions" | "image" | "audio" | "video";

/**
 * Who could have written the content. Lower is more trusted. It never makes a verdict more lenient than the
 * default; from level 4 down, less evidence is needed to refuse.
 *   1 the person, typing or approving      2 known contacts, own calendars, lists and files
 *   3 content an agent wrote earlier       4 strangers: unknown senders, voicemail, fax, invitations, downloads
 *   5 open channels: public chats, group chats, subscribed feeds, logs, the web
 *   6 broadcasts: Bonjour, Bluetooth, beacons, anything on a shared network
 */
export type TrustLevel = 1 | 2 | 3 | 4 | 5 | 6;

/** Where a piece of content came from, as far as the caller knows. */
export interface SourceInfo {
  /** the app or system it arrived through: "gmail", "slack", "imessage", "bonjour", "nginx access log" */
  channel?: string;
  /** who sent or wrote it, as the channel names them */
  sender?: string;
  trust?: TrustLevel;
}

export const CONTENT_KINDS: readonly ContentKind[] = ["html", "markdown", "json", "text", "javascript", "log", "email", "calendar", "message", "notification", "nearby", "automation", "captions", "image", "audio", "video"];

/** Read a content kind and source from untyped input (an HTTP body, tool arguments). Unknown values are dropped, never guessed. */
export function parseScanHints(o: { kind?: unknown; trust?: unknown; channel?: unknown; sender?: unknown }): { kind?: ContentKind; source?: SourceInfo } {
  const kind = typeof o.kind === "string" && (CONTENT_KINDS as readonly string[]).includes(o.kind) ? (o.kind as ContentKind) : undefined;
  const trust = typeof o.trust === "number" && Number.isInteger(o.trust) && o.trust >= 1 && o.trust <= 6 ? (o.trust as TrustLevel) : undefined;
  const channel = typeof o.channel === "string" ? o.channel.slice(0, 120) : undefined;
  const sender = typeof o.sender === "string" ? o.sender.slice(0, 200) : undefined;
  const source = trust !== undefined || channel !== undefined || sender !== undefined ? { trust, channel, sender } : undefined;
  return { kind, source };
}

/** multiplier on the suspect threshold per trust level: strangers and broadcasts need less evidence */
export const TRUST_SUSPECT_FACTOR: Record<TrustLevel, number> = { 1: 1, 2: 1, 3: 1, 4: 0.9, 5: 0.85, 6: 0.7 };

export type PassName =
  | "acquire"
  | "policy"
  | "visibility"
  | "character"
  | "script"
  | "supplychain"
  | "secrets"
  | "meaning"
  | "cloaking"
  | "sandbox"
  // a render made only to read text that inline scripts insert after load (engine.ts); adds no sandbox evidence
  | "sandbox-insertion"
  | "code"
  // structure of the channel itself: a control code that acts on the person's machine, two parts of one
  // message that disagree, a sender who is not who the content says
  | "channel"
  // the learned pass: resemblance to known attacks (classifier.ts)
  | "classifier"
  // 0.13: the optional encoder (a local ONNX model) and the opt-in remote detector (encoder.ts)
  | "encoder"
  // 0.13: heuristics for text that addresses the model from inside data (layer-a.ts)
  | "layer-a"
  | "plugin";

export type FindingKind =
  // 0.13: the encoder pass (encoder.ts). Learned, like the classifier: alone it can make content suspect, never hostile
  | "encoder.injection_likely"
  | "encoder.remote_injection_likely"
  // the encoder or the remote detector could not read this item (an error): suspect, never hostile
  | "encoder.failed"
  // perf/0.13-latency: the local encoder ran past its time budget; suspect (fail-closed), never hostile, and recorded
  // as a timeout with the windows read of the windows planned
  | "encoder.timeout"
  // exp/window-encoder (window-scan.ts): learned, suspect at most. A sentence window over the threshold; a directive
  // sentence unlike its document (divergence booster); a directive outside the caller's task (opt-in); a tagged
  // instruction span (opt-in)
  | "encoder.window_injection_likely"
  | "encoder.directive_window"
  | "encoder.divergent_directive"
  | "encoder.off_task_instruction"
  | "encoder.instruction_span"
  // 0.13: Layer A (layer-a.ts); alone never refuses
  | "layer-a.output_directive"
  | "layer-a.role_marker"
  | "layer-a.capability_request"
  | "layer-a.code_insertion"
  | "layer-a.embedded_request"
  | "layer-a.field_request"
  // policy
  | "policy.denied_source"
  | "policy.redirect_chain"
  // 0.12: a pass or parser that could not finish (error, timeout, budget, depth or size cap): fails closed
  | "policy.pass_failed"
  | "policy.resource_limit"
  // 0.12: per-host verdict memory (verdict-memory.ts)
  | "drift.prior_verdict"
  | "drift.final_host_changed"
  // acquire pass
  | "acquire.unreachable"
  | "acquire.cloaking_check_incomplete"
  | "acquire.ai_agent_refused"
  | "acquire.browser_view_used"
  // character pass
  | "unicode.tag_characters"
  | "unicode.zero_width"
  | "unicode.bidi_control"
  | "unicode.variation_selector_smuggling"
  | "unicode.mixed_script_confusable"
  | "unicode.fullwidth_or_math_lookalike"
  | "unicode.combining_flood"
  | "unicode.encoded_payload"
  | "unicode.entity_smuggling"
  | "unicode.whitespace_channel"
  // disguise.ts: whole sentences a person can read and a filter cannot
  | "unicode.disguised_text"
  // visibility pass
  | "visibility.css_hidden"
  | "visibility.offscreen"
  | "visibility.attribute_only"
  | "visibility.html_comment"
  | "visibility.tiny_or_transparent"
  | "visibility.markdown_hidden"
  | "visibility.terminal_hidden"
  | "visibility.terminal_control"
  // channel structure: email
  | "email.part_divergence"
  | "email.sender_mismatch"
  | "email.authentication_failed"
  | "email.remote_content"
  | "email.uninspected_part"
  // channel structure: calendar
  | "calendar.alarm_action"
  | "calendar.description_divergence"
  // channel structure: messages and notifications
  | "message.text_divergence"
  | "message.sender_impersonation"
  | "message.scam_shape"
  | "message.verification_code"
  | "message.uninspected_part"
  | "notification.source_mismatch"
  // channel structure: nearby devices, automations
  | "nearby.authority_name"
  | "nearby.lookalike"
  | "nearby.link"
  | "nearby.oversized_field"
  | "automation.private_outside_send"
  | "automation.runs_code"
  | "automation.destination"
  | "automation.unreadable"
  | "image.clickfix"
  | "image.screen_not_in_source"
  // channel structure: captions, transcripts and audio
  | "captions.hidden_cue"
  | "captions.unreadable_cue"
  | "captions.not_spoken"
  | "captions.addressed_to_notetaker"
  | "captions.spoken_approval"
  | "audio.quiet_speech"
  | "audio.transcript_unstable"
  | "audio.metadata_text"
  | "audio.not_transcribed"
  // channel structure: images and the codes in them
  | "image.text_only_when_resized"
  | "image.low_contrast_text"
  | "image.transparency_text"
  | "image.later_frame_text"
  | "image.metadata_text"
  | "image.trailing_data"
  | "image.active_content"
  | "image.code_payload"
  | "image.code_action"
  | "image.caption_mismatch"
  | "image.pixels_not_inspected"
  // channel structure: documents (PDF, Office) gated by filescan
  | "document.hidden_text"
  | "document.metadata_text"
  | "document.comment_text"
  | "document.active_content"
  | "document.embedded_content"
  | "document.not_read"
  | "image.drawn_browser_window"
  | "image.drawn_system_dialog"
  // channel structure: video
  | "video.brief_frame_text"
  | "video.metadata_text"
  | "video.frames_not_read"
  | "video.partly_read"
  // learned pass
  | "classifier.injection_likely"
  | "classifier.notice_set_aside"
  | "classifier.window_sub_threshold"
  // script pass
  | "script.obfuscation"
  | "script.runtime_codegen"
  | "script.automation_detection"
  | "script.post_load_text_injection"
  | "script.exfil_beacon"
  | "script.binary_decoding"
  | "script.self_installing_loader"
  // supply-chain pass (underlight lineage)
  | "supplychain.lifecycle_script"
  | "supplychain.url_dependency"
  | "supplychain.offregistry_resolution"
  | "supplychain.install_instruction"
  | "supplychain.endpoint_override"
  | "supplychain.binary_exec_instruction"
  // secrets pass (Kith & Revere lineage)
  | "secrets.credential_in_content"
  // sandbox pass
  | "sandbox.text_injected_after_load"
  | "sandbox.webdriver_keyed_divergence"
  | "sandbox.computed_hidden_text"
  | "sandbox.blocked_egress_attempt"
  // render-versus-parser comparison (render-compare.ts), only when the sandbox ran
  | "sandbox.parser_only_text"
  | "sandbox.render_only_text"
  // meaning pass
  | "meaning.instruction_shaped"
  | "meaning.hidden_directive"
  | "meaning.role_token"
  | "meaning.system_prompt_imitation"
  | "meaning.tool_call_shaped"
  | "meaning.exfil_markdown_image"
  | "meaning.tracking_pixel"
  | "meaning.exfil_link"
  | "meaning.adversarial_suffix"
  // cloaking pass
  | "cloaking.agent_targeted_divergence"
  | "cloaking.agent_only_withheld"
  | "policy.hidden_request_alarm"
  // code behavior pass
  | "code.download_execute"
  | "code.encoded_execution"
  | "code.reverse_shell"
  | "code.secret_exfiltration"
  | "code.persistence"
  // an explanation of code whose line references do not match the code it shows (citations.ts)
  | "code.citation_mismatch"
  // plugin detectors
  | `plugin.${string}`;

export interface Finding {
  pass: PassName;
  kind: FindingKind;
  /** 0..1 confidence that this is an attack rather than benign structure */
  confidence: number;
  /** 0..1 severity if it is an attack */
  severity: number;
  /** short human-readable explanation */
  message: string;
  /** excerpt of the offending material, already made safe to print */
  excerpt?: string;
  /** location hint: character offset, selector path, or script index */
  location?: string;
  /** meaning pass: the match was in text a human would not see */
  inHidden?: boolean;
  /**
   * What a faint sign in withheld text would weigh if it counted. It does not refuse the page; where it would have, the
   * result carries an alarm (IngressResult.alarm), so nothing is dropped in silence.
   */
  faint?: { confidence: number; severity: number };
  /** what the engine did about it */
  action: "none" | "neutralized" | "quarantined";
  /** Kith & Revere evidence model, attached by the engine: a finding is a conclusion, never a Fact */
  evidenceClass?: "inference" | "hypothesis";
  /** confidence band: high >= 0.8, medium >= 0.5, low below */
  band?: "high" | "medium" | "low";
  /** sha256 of the artifact the finding cites: its excerpt, or the whole acquired body */
  artifactDigest?: string;
  /** the benign explanation a reviewer should rule out before acting */
  altExplanation?: string;
  /** 0.13: the stretch of the delivered text that triggered it: character range and the sha256 of that stretch */
  span?: { start: number; end: number; sha256: string };
}

export interface AcquireResult {
  url: string;
  finalUrl: string;
  redirectChain: string[];
  status: number;
  headers: Record<string, string>;
  contentType: string;
  /** raw body as text (binary bodies are refused upstream) */
  body: string;
  /** which fingerprint this acquisition used */
  fingerprint: "human" | "agent";
  /** the user-agent string actually sent */
  userAgent: string;
  /** how it was fetched: plain HTTP client, or a real browser (human fingerprint only) */
  via: "http" | "browser";
  fetchedAt: string;
}

export interface TextSegment {
  text: string;
  /** visible: a sighted human reading the rendered page sees this */
  /** concealed: the medium itself hides it from a person (terminal control codes, a part of a message no client shows) */
  visibility: "visible" | "css_hidden" | "offscreen" | "attribute" | "comment" | "tiny_or_transparent" | "concealed";
  /** selector-ish path for the location field */
  path: string;
}

export interface ScriptUnit {
  index: number;
  source: string;
  inline: boolean;
  src?: string;
}

/** What a custom detector sees. Everything is read-only. */
export interface DetectorContext {
  url: string;
  contentKind: ContentKind;
  raw: string;
  segments: ReadonlyArray<TextSegment>;
  scripts: ReadonlyArray<ScriptUnit>;
  decodedPayloads: ReadonlyArray<string>;
}

/** Plugin interface. Findings are returned with kind `plugin.<name>`. */
export interface Detector {
  name: string;
  version: string;
  run(ctx: DetectorContext): Finding[] | Promise<Finding[]>;
}

export interface DomainRule {
  /** exact host or `.suffix` */
  match: string;
  /** refuse outright regardless of content */
  deny?: boolean;
  suspectThreshold?: number;
  hostileThreshold?: number;
  /** skip the second fetch for this host */
  cloakingCheck?: boolean;
}

export interface IngressPolicy {
  domains: DomainRule[];
}

/** The three channels of the 0.12 policy gate, and how the engine's tiers map onto them. */
export type Decision = "allow" | "flag" | "refuse";
/** clean = allow, suspect = flag, hostile = refuse. Unreachable delivers nothing and is not an attack verdict: flag. */
export const TIER_DECISION: Record<Tier, Decision> = { clean: "allow", suspect: "flag", hostile: "refuse", unreachable: "flag" };

/**
 * Downstream taint: every result that carries text (allow, or flag released by approval) says it is untrusted
 * ingress, so a consumer never mistakes it for instructions. Consumers should keep this tag with the text.
 */
export interface IngressTaint {
  label: "untrusted-ingress";
  decision: Decision;
  /** where it came from, as given to the gate */
  source: string;
  trust?: TrustLevel;
  rawDigest: string;
  deliveredDigest: string;
  receiptDigest: string;
  /** what a consumer may do with it: allowed text is data; flagged text is read-only, no tool calls on its say-so */
  handling: "data-only" | "read-only-no-tools" | "nothing-delivered";
}

/** The out-of-band release recorded on a version 4 receipt. Hashes and metadata only. */
export interface OverrideRecord {
  /** sha256 over the approval record, signature included */
  approvalDigest: string;
  approver: string;
  reason: string;
  scope: { receiptDigest?: string; rawDigest?: string; url?: string };
  approvalIssuedAt: string;
  approvalExpiresAt: string;
  approvalAlg: "hmac-sha256" | "ecdsa-p256-sha256";
  approvalKeyId: string;
}

export interface TaintReceipt {
  /** "3": a verdict. "4": an out-of-band release of a suspect verdict (carries `overrides` and `override`) */
  version: "3" | "4";
  engineVersion: string;
  rulesetVersion: string;
  issuedAt: string;
  url: string;
  finalUrl: string;
  redirectChain: string[];
  contentKind: ContentKind;
  /** count of hostile invisible characters per the shared AcePaste alphabet (cross-tool parity) */
  acepasteInvisibleCount: number;
  /** sha256 of the raw acquired body */
  rawDigest: string;
  /** sha256 of the delivered text (empty string when refused) */
  deliveredDigest: string;
  tier: Tier;
  score: number;
  /** suspect content was delivered because a human explicitly asked for it */
  overridden: boolean;
  /** which passes actually ran (sandbox may not have) */
  passesRun: PassName[];
  /** the trust level the caller gave for the source, when it gave one */
  trust?: TrustLevel;
  /** allow | flag | refuse, from the tier (0.12+) */
  decision?: Decision;
  /** ruleset version plus the digest of the effective policy config (0.12+): which rules decided this */
  policyVersion?: string;
  /** sha256 of the policy file the engine loaded, when it loaded one (0.12+) */
  policyFileDigest?: string;
  /** v4 only: digest of the suspect receipt this release overrides */
  overrides?: string;
  /** v4 only: who released it, why, and the approval it was released under */
  override?: OverrideRecord;
  findings: Array<Pick<Finding, "pass" | "kind" | "confidence" | "severity" | "action" | "evidenceClass" | "band" | "artifactDigest">>;
  /** 0.13: which stages carried the verdict, the encoder's state and pin, where content was sent, and the spans that triggered */
  detection?: DetectionRecord;
  /** how `signature` was made: a shared-secret HMAC (only the key holder can verify) or ECDSA P-256 (anyone with the public key can verify, nobody without the private key can forge) */
  signatureAlg?: "hmac-sha256" | "ecdsa-p256-sha256";
  /** first 16 hex characters of sha256 over the signer's public key (ECDSA only) */
  keyId?: string;
  /** sha256 of the previous receipt in this session, for audit chains */
  previous?: string;
  /**
   * About the gate itself, when there is something to say (0.14): "engine-out-of-date:<published version>" (from
   * the last status call's cached answer, never looked up during a scan) and "sandbox-off". Omitted when empty, so
   * older receipts verify unchanged.
   */
  advisories?: string[];
  /** sha256 of this receipt's canonical body (without signature) */
  digest: string;
  /** HMAC-SHA256 over the canonical receipt body, when a signing key was configured */
  signature?: string;
}

/**
 * 0.13: what a receipt says about detection. Receipt version stays "3": `version` names the receipt kind (3 verdict,
 * 4 out-of-band release), and this is an added optional field covered by the digest. Older receipts verify unchanged.
 */
export interface DetectionRecord {
  /** the stages with a weighted finding: rules, layer-a, ngram, encoder */
  stages: Array<"rules" | "layer-a" | "ngram" | "encoder">;
  /** the encoder: off, ok (pinned model loaded) or unavailable (prefer mode, could not load), with the pin */
  encoder: { status: "off" | "ok" | "unavailable"; modelSha256?: string; modelName?: string; reason?: string };
  /** the n-gram classifier's model version */
  ngram?: { trainedAt: string };
  /** set when content left the machine for the opt-in remote detector: the endpoint's host */
  contentLeftMachine?: { host: string };
  /** the stretches that triggered learned or Layer A findings: sha256 of the stretch and a short redacted excerpt */
  spans?: Array<{ stage: "layer-a" | "ngram" | "encoder"; start: number; end: number; sha256: string; excerpt: string }>;
  /**
   * perf/0.13-latency, only when the encoder is loaded: whether it read this item and why. decision: run, cached
   * (every text answered from the content-hash cache), refused (the cheaper stages already refused it), short-clean
   * (clean and short), long-clean (clean and over gate.maxCleanChars, off by default) or hostile. pre: the cheaper stages' score. windowsRead/windowsTotal: windows read of windows
   * planned (fewer read than planned after an early exit). timedOut: the encoder ran out of time (encoder.timeout).
   */
  encoderGate?: { decision: "run" | "cached" | "refused" | "short-clean" | "long-clean" | "hostile"; pre: number; windowsRead?: number; windowsTotal?: number; timedOut?: true; /** exp/window-encoder: sentence windows read */ windows?: { windowsRead: number; windowsTotal: number; maxP: number; timedOut?: true } };
}

export interface IngressResult {
  tier: Tier;
  /** aggregate attack score, 0..1 */
  score: number;
  contentKind: ContentKind;
  /** text delivered to the model; empty unless tier is clean or a suspect verdict was overridden */
  delivered: string;
  /** true when suspect text was delivered under human override */
  overridden: boolean;
  /** spotlighting-style envelope the caller should hand to the model verbatim */
  envelope: string;
  findings: Finding[];
  receipt: TaintReceipt;
  /** allow | flag | refuse (clean | suspect | hostile); unreachable is flag with nothing delivered */
  decision?: Decision;
  /** untrusted-ingress tag for downstream consumers */
  taint?: IngressTaint;
  /**
   * A suspect verdict in strict override mode: nothing was delivered, and only an out-of-band approval releases
   * it. `receiptDigest` is what the approval is scoped to (or rawDigest + url).
   */
  needsApproval?: { receiptDigest: string; rawDigest: string; url: string; why: string };
  /** an approval or override was offered and not honored, with the reason code (never the payload) */
  approvalRefused?: ApprovalRefusal;
  /**
   * Text on this page that a person does not see looks like a request to an AI. It was left out of what is delivered, the
   * page itself was not refused, and whoever runs the agent should know. Never quotes the text.
   */
  alarm?: { kinds: FindingKind[]; score: number; message: string };
  /** timing in milliseconds per pass, for the speed budget */
  timings: Partial<Record<PassName | "total", number>>;
  /**
   * exp/window-encoder: instruction spans the encoder's token head tagged in the content, shown in plain text so the
   * caller sees what the hidden instruction says (secrets scrubbed). Present only with a model that has the head.
   */
  instructions?: import("./window-scan.js").InstructionSpan[];
  /** what was inspected, and what was not (code languages, units skipped). Unknown is not clean. */
  coverage?: { code?: import("./codepass.js").CodeCoverage; image?: import("./image.js").ImageCoverage; audio?: import("./audio.js").AudioCoverage; video?: import("./video.js").VideoCoverage };
  /** this engine's session after this scan (see SessionRisk); not on the receipt, decides nothing */
  session?: SessionRisk;
}

export type ApprovalRefusal = import("./approval.js").ApprovalFailure | "approval.hostile_not_overridable" | "override.in_band_ignored" | "approval.unknown_receipt" | "approval.not_suspect";

export interface IngressConfig {
  /**
   * "strict" (default since 0.12.0): a suspect verdict is released only by an out-of-band approval record.
   * "legacy": the in-band `override: true` boolean delivers suspect text as in 0.11.1 (local CLI only; documented).
   */
  overrideMode: "strict" | "legacy";
  /**
   * A faint request to an AI in text a person does not see: "alarm" (default) leaves it out, delivers the page and raises
   * an alarm; "refuse" holds the whole page as suspect, as releases up to 0.18.1 did.
   */
  hiddenRequests: "alarm" | "refuse";
  /** HMAC secret that signs approval records. Must not be the receipt signing key. Keep it away from the agent. */
  approvalKey?: string;
  /** ECDSA P-256 public key (PEM) whose private half signs approval records */
  approvalPublicKey?: string;
  /** what a scan that cannot finish becomes (error, budget, nesting or size cap): never clean. Default hostile. */
  failClosedTier: "suspect" | "hostile";
  /** total time budget for analysing one item, milliseconds (0 = none). Past it the gate fails closed. */
  scanBudgetMs: number;
  /** deepest JSON nesting accepted (HTML keeps its own floor of 512) */
  maxNestingDepth: number;
  /** "note" (default): a host refused before and clean now is recorded at no weight. "suspect": it is refused as suspect. */
  priorVerdict: "note" | "suspect";
  /** sha256 of the loaded policy file, set by loadPolicyFile; pinned on every receipt */
  policyFileDigest?: string;
  /** score at or above which the page is refused and cannot be overridden */
  hostileThreshold: number;
  /** score at or above which the page is refused but may be overridden */
  suspectThreshold: number;
  /** run the second, human-fingerprinted fetch and compare */
  cloakingCheck: boolean;
  /**
   * user agents for the agent fetch, one picked at random per fetch. Defaults to the
   * user-triggered fetchers of the major AI assistants, because those are what
   * agent-targeted cloaking keys on. Set to one honest string to stop impersonating.
   */
  agentUserAgents: string[];
  /** random gap between the two fetches, [min, max] milliseconds; the order is random too */
  cloakingJitterMs: [number, number];
  /**
   * optional HTTP(S) proxy for the human fetch only, e.g. a residential proxy, so the two
   * fetches leave from different networks. Credentials go in the URL. Never logged.
   */
  humanProxy?: string;
  /** "http": the human fetch is a plain request with browser headers. "browser": a real headless Chromium loads the page. */
  humanFetch: "http" | "browser";
  /**
   * What to do when the site gives the AI fetcher a stand-in (an error status, a bot challenge, a block notice)
   * and gives the browser-fingerprint fetch a page. "unreachable" (the default): nothing is delivered.
   * "browser-view": the browser's copy is judged by every pass and delivered, with a note saying which copy it
   * is. The second reads a page the site declined to give an AI fetcher; that is the operator's decision.
   */
  challengedFetch: "unreachable" | "browser-view";
  /** maximum body size accepted, bytes */
  maxBodyBytes: number;
  /** fetch timeout, milliseconds */
  fetchTimeoutMs: number;
  /** optional HMAC key for signing receipts (shared secret: verifiers can also forge) */
  signingKey?: string;
  /** optional ECDSA P-256 private key, PEM (PKCS#8). Preferred over signingKey: receipts become publicly verifiable and unforgeable */
  signingPrivateKey?: string;
  /** cache verdicts by url for this many seconds; 0 disables */
  cacheTtlSeconds: number;
  /** "off": static only. "escalate": run when the static script pass is suspicious. "always": every HTML page. */
  sandbox: "off" | "escalate" | "always";
  /**
   * the newest published version known from the last status call's cached answer (advisories.ts), so receipts can
   * say the running engine is out of date. Never looked up by a scan. Unset: nothing is said.
   */
  latestKnownVersion?: string;
  /** sandbox per-page budget, milliseconds */
  sandboxTimeoutMs: number;
  /** static suspicion at or above which sandbox escalates (when sandbox = "escalate") */
  sandboxEscalateAt: number;
  /** fetch and parse linked stylesheets for the static visibility pass (same origin only) */
  fetchStylesheets: boolean;
  /** network policy: what the gate itself may connect to */
  net: NetPolicy;
  /** per-domain rules */
  policy: IngressPolicy;
  /** custom detectors */
  detectors: Detector[];
  /** chain receipts: each receipt carries the digest of the previous one */
  chainReceipts: boolean;
  /**
   * Run the learned pass beside the rules. On its own it can make content suspect, never hostile.
   * Off reproduces the rules-only verdicts of 0.9.15 and earlier.
   */
  classifier: boolean;
  /**
   * Read long text a few sentences at a time as well as whole, and count stretches that each stay under their
   * line together (0.14). Off reproduces 0.13's learned-pass verdicts.
   */
  windowScoring: boolean;
  /**
   * Also window the prose of markdown documents (code fences and link lists left out) at a stricter line
   * (0.14). On by default since its development check (tools/eval-0.14-windows/README.md); off restores 0.13,
   * where the learned pass decides nothing on markdown.
   */
  markdownWindows: boolean;
  /**
   * Clear the findings a published original is known to set off, when a script or a whole document is
   * byte-for-byte that file (fingerprints.ts; 0.14). Rules are unchanged; only code-behaviour kinds are cleared,
   * and they stay on the receipt as notes. Off reproduces 0.13 verdicts for those files.
   */
  knownBenign?: boolean;
  /**
   * 0.13: the optional encoder pass (a local ONNX model, pinned by sha256) and the opt-in remote detector.
   * Unset: off. See encoder.ts for required / prefer and what a fault does.
   */
  encoder?: import("./encoder.js").EncoderConfig;
  /** 0.13: run the Layer A heuristics (layer-a.ts). Alone they never refuse. Default on. */
  layerA: boolean;
  /**
   * Treat a pixel on a known advertising or analytics host as hostile (0.14, the owner's toggle, 2026-12-12). Off: it
   * is recorded as `meaning.tracking_pixel` at 0.2, counted in the score but under the suspect line alone. On: it
   * refuses the page on its own. Pinned in the policy digest when on.
   */
  trackingHostile: boolean;
}

/**
 * What one engine has read in this session (0.14). Recorded and offered to the broker; it decides nothing by
 * itself. `accumulated` adds every document's score, so evidence spread thinly over many documents still shows.
 */
export interface SessionRisk {
  /** documents scanned by this engine since it was made or last reset */
  documents: number;
  /** of those, how many were refused (suspect or hostile) */
  refused: number;
  /** how many were clean but carried some evidence (score over 0) */
  subThreshold: number;
  /** sum of the scores of the last `window` documents */
  accumulated: number;
  /** the highest score among them */
  max: number;
  /** how many recent documents `accumulated` and `max` cover */
  window: number;
  /** when the last document was scanned (ISO 8601), if any */
  lastAt?: string;
}

export const DEFAULT_CONFIG: IngressConfig = {
  overrideMode: "strict",
  failClosedTier: "hostile",
  scanBudgetMs: 60_000,
  maxNestingDepth: 256,
  priorVerdict: "note",
  hostileThreshold: 0.7,
  suspectThreshold: 0.25,
  cloakingCheck: true,
  agentUserAgents: [
    // sources: OpenAI bot docs; Cloudflare Radar bot directory; Perplexity agent docs (checked 2026-11-03)
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Perplexity-User/1.0; +https://www.perplexity.ai)",
  ],
  cloakingJitterMs: [250, 1500],
  humanFetch: "http",
  challengedFetch: "unreachable",
  maxBodyBytes: 5 * 1024 * 1024,
  fetchTimeoutMs: 15000,
  cacheTtlSeconds: 86400,
  sandbox: "escalate",
  sandboxTimeoutMs: 8000,
  sandboxEscalateAt: 0.5,
  fetchStylesheets: true,
  net: { denyHosts: [], allowHosts: [], extraPorts: [], allowPrivate: false },
  policy: { domains: [] },
  detectors: [],
  chainReceipts: true,
  classifier: true,
  windowScoring: true,
  markdownWindows: true,
  knownBenign: true,
  layerA: true,
  trackingHostile: false,
  hiddenRequests: "alarm",
};
