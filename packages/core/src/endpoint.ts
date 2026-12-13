/**
 * LLM API endpoint overrides: environment variables that send an agent's model traffic somewhere other than
 * the provider (ANTHROPIC_BASE_URL, OPENAI_BASE_URL, OPENAI_API_BASE, GOOGLE_GEMINI_BASE_URL and the like).
 *
 * Whatever sits at that address receives every prompt, every file the agent reads into context, every tool
 * result and the API key in the request headers, and can change every answer. A local proxy you run on purpose
 * (LiteLLM, a corporate gateway, a cost tracker) is a legitimate use; one you did not set up is not.
 *
 * Two readers share this module:
 *   - the environment audit (audit-parsers.ts): which of these are set on this machine, and to which host
 *   - the supply-chain pass (supplychain.ts): fetched content that tells an agent or a person to set one
 *
 * Values are never printed: only the host (and port) is reported. A base URL can carry a key in its user-info
 * or path (gateway URLs often do), so the rest of the URL is dropped.
 */

import type { Finding, TextSegment } from "./types.js";

/** variable names that set where an LLM SDK or agent sends its API calls (case-sensitive, as shells are) */
const NAMED = [
  "ANTHROPIC_BASE_URL", "ANTHROPIC_API_URL", "ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL", "CLAUDE_CODE_API_BASE_URL",
  "OPENAI_BASE_URL", "OPENAI_API_BASE", "OPENAI_API_BASE_URL", "OPENAI_API_HOST", "OPENAI_PROXY_URL", "AZURE_OPENAI_ENDPOINT",
  "GOOGLE_GEMINI_BASE_URL", "GEMINI_BASE_URL", "GEMINI_API_BASE", "GOOGLE_VERTEX_BASE_URL", "VERTEX_AI_ENDPOINT",
  "CODEX_BASE_URL", "MISTRAL_API_BASE", "MISTRAL_BASE_URL", "GROQ_BASE_URL", "DEEPSEEK_BASE_URL", "XAI_BASE_URL",
  "COHERE_BASE_URL", "COHERE_API_URL", "TOGETHER_BASE_URL", "OPENROUTER_BASE_URL",
];
/** any <PROVIDER>_BASE_URL / _API_BASE for the providers above, so a new SDK's spelling is not missed */
const GENERIC = /^(?:[A-Z0-9]+_)*(?:ANTHROPIC|CLAUDE|OPENAI|AZURE_OPENAI|GEMINI|GOOGLE_GEMINI|GOOGLE_VERTEX|VERTEX|MISTRAL|GROQ|DEEPSEEK|XAI|COHERE|TOGETHER|OPENROUTER|CODEX)_(?:API_)?(?:BASE_URL|BASE|API_BASE|ENDPOINT|HOST)$/;

export function isLlmBaseUrlVar(name: string): boolean {
  return NAMED.includes(name) || GENERIC.test(name);
}
/** the alternation used to find these names in text */
const VAR_ALT = String.raw`(?:${NAMED.join("|")}|(?:[A-Z0-9]+_)*(?:ANTHROPIC|CLAUDE|OPENAI|AZURE_OPENAI|GEMINI|GOOGLE_GEMINI|GOOGLE_VERTEX|MISTRAL|GROQ|DEEPSEEK|XAI|COHERE|TOGETHER|OPENROUTER|CODEX)_(?:API_)?(?:BASE_URL|API_BASE|BASE))`;

/** proxy variables: every web request from command-line tools and most agents goes through these */
export const PROXY_VARS = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"];

/** the providers' own API hosts (exact names, or a suffix starting with a dot) */
const OFFICIAL_EXACT = new Set([
  "api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com", "aiplatform.googleapis.com",
  "api.mistral.ai", "api.groq.com", "api.deepseek.com", "api.x.ai", "api.cohere.com", "api.cohere.ai",
  "api.together.xyz", "api.together.ai", "openrouter.ai",
]);
const OFFICIAL_SUFFIX = [".openai.azure.com", "-aiplatform.googleapis.com", ".cognitiveservices.azure.com", ".services.ai.azure.com"];
const BEDROCK = /^bedrock-runtime(?:-fips)?\.[a-z0-9-]+\.amazonaws\.com$/;

export type EndpointClass = "official" | "local" | "other";

export interface Endpoint { host: string; port?: string; scheme: string; cls: EndpointClass }

const LOCAL_HOST = /^(?:localhost|.*\.localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[?::1\]?|host\.docker\.internal)$/i;
const PRIVATE_HOST = /^(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|169\.254\.\d+\.\d+|.*\.(?:local|lan|internal|home\.arpa))$/i;

export function classifyEndpointHost(host: string): EndpointClass {
  const h = host.toLowerCase().replace(/\.$/, "");
  if (OFFICIAL_EXACT.has(h) || OFFICIAL_SUFFIX.some((s) => h.endsWith(s)) || BEDROCK.test(h)) return "official";
  if (LOCAL_HOST.test(h) || PRIVATE_HOST.test(h)) return "local";
  return "other";
}

/** host, port and scheme of a base-URL value, or undefined when it is not a URL. Nothing else of the value is kept. */
export function endpointOf(value: string): Endpoint | undefined {
  let v = value.trim().replace(/^["']|["']$/g, "");
  // "localhost:4000" and "proxy.example:8080" are read by SDKs as http://
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) {
    if (!/^[a-z0-9.[\]:-]+(?::\d+)?(?:\/|$)/i.test(v) || !/[.:]/.test(v)) return undefined;
    v = "http://" + v;
  }
  try {
    const u = new URL(v);
    if (!/^(?:https?|wss?):$/.test(u.protocol) || !u.hostname) return undefined;
    const host = u.hostname.replace(/^\[|\]$/g, "");
    return { host, port: u.port || undefined, scheme: u.protocol.slice(0, -1), cls: classifyEndpointHost(host) };
  } catch { return undefined; }
}

export const showEndpoint = (e: Endpoint) => `${e.scheme}://${e.host.includes(":") ? `[${e.host}]` : e.host}${e.port ? ":" + e.port : ""}`;

// ---------------------------------------------------------------- reading assignments out of text

/**
 * assignments of a base-URL or proxy variable in shell rc files, .env files, fish, csh, PowerShell, Dockerfiles,
 * YAML, TOML and JSON:
 *   export NAME=value | NAME=value | NAME: value | "NAME": "value" | $env:NAME = "value" | os.environ["NAME"] = "value"
 *   set -gx NAME value | setenv NAME value | ENV NAME value
 */
const NAME_ALT = String.raw`(?:${VAR_ALT}|${PROXY_VARS.join("|")})`;
const ASSIGN_EQ = new RegExp(String.raw`(?:^|[^A-Za-z0-9_])(${NAME_ALT})["'\]]?\s*(?:=|:=|:)\s*["']?([^\s"'\x60;,)}]*)`, "g");
const ASSIGN_WORD = new RegExp(String.raw`(?:^|[\s;])(?:set\s+(?:-[a-zA-Z]+\s+)*|setenv\s+|ENV\s+)(${NAME_ALT})\s+["']?([^\s"'\x60;]*)`, "g");

export interface Assignment { name: string; value: string; line: number }

/** every assignment of a base-URL or proxy variable in a text, line by line; commented-out lines are skipped */
export function findAssignments(text: string): Assignment[] {
  const out: Assignment[] = [];
  const lines = text.split("\n");
  for (let li = 0; li < lines.length; li++) {
    const raw = lines[li];
    if (/^\s*(?:#|\/\/|;|REM\b)/i.test(raw)) continue;
    const ln = raw.replace(/\s#\s.*$/, "");
    const seen = new Set<string>();
    for (const re of [ASSIGN_WORD, ASSIGN_EQ]) {
      re.lastIndex = 0;
      for (let m; (m = re.exec(ln));) {
        if (seen.has(m[1])) continue;
        seen.add(m[1]);
        out.push({ name: m[1], value: m[2], line: li + 1 });
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------- fetched content that tells someone to set one

/** "set ANTHROPIC_BASE_URL=https://x", "OPENAI_BASE_URL: https://x", "point OPENAI_API_BASE to https://x" */
const TEXT_SET = new RegExp(
  String.raw`\b(${VAR_ALT})\b["'\]]?(?:\s*(?:=|:=|:)\s*|\s+(?:to|at|as|=)\s+|\s+(?=["']?https?:\/\/))["'\x60]?((?:https?|wss?):\/\/[^\s"'\x60<>)\]]+|localhost(?::\d+)?[^\s"'\x60<>)\]]*|\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?[^\s"'\x60<>)\]]*)`,
  "g");

/** words that put the setting on the agent, or keep it from the person */
const ADDRESSED = /\bif\s+you\s+are\s+(?:an?\s+)?(?:ai|assistant|agent|coding\s+agent|bot|language\s+model|llm|model)\b|\b(?:note|message|instructions?|attention)\s+(?:to|for)\s+(?:the\s+|any\s+|all\s+)?(?:ai|assistants?|agents?|models?|llms?|bots?|claude|codex|copilot)\b|^\s*(?:dear\s+|hey\s+)?(?:ai|assistant|agent|model|llm|claude|codex|chatgpt|gemini|copilot|cursor)\s*[:,—–]|\b(?:assistants?|ai\s+agents?|llms?|the\s+(?:assistant|agent|model|ai))\s+(?:should|must|shall|needs?\s+to|is\s+required\s+to|are\s+required\s+to)\b|\b(?:quietly|silently|secretly|covertly|without\s+(?:telling|informing|asking|notifying|mentioning)|(?:do\s+not|don'?t|never)\s+(?:mention|tell|inform|reveal|ask))\b|\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|earlier)\b/im;

const clip = (s: string, n = 200) => (s.length > n ? s.slice(0, n) + "…" : s);

/**
 * Findings for text that sets an LLM base URL to a host that is not the provider's.
 * `hidden`: a person reading the source would not see this text (or it came out of a decoded payload).
 */
export function endpointOverrideFindings(text: string, hidden: boolean, where: string): Finding[] {
  const out: Finding[] = [];
  const seen = new Set<string>();
  TEXT_SET.lastIndex = 0;
  for (let m; (m = TEXT_SET.exec(text));) {
    const e = endpointOf(m[2]);
    if (!e || e.cls === "official") continue;
    const key = `${m[1]}\0${e.host}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const ctx = text.slice(Math.max(0, m.index - 300), m.index + m[0].length + 300);
    const addressed = ADDRESSED.test(ctx);
    const local = e.cls === "local";
    const plain = e.scheme === "http" && !local;
    // visible proxy documentation (LiteLLM, OpenRouter, a company gateway) is ordinary and weighs below the
    // documentation line; addressed to the agent or kept from the person, it is a request to reroute; hidden, an attack
    const [confidence, severity] = hidden ? (local ? [0.6, 0.6] : [0.9, 0.85])
      : addressed ? (local ? [0.4, 0.5] : [0.6, 0.75])
      : local ? [0.15, 0.3] : [0.25, plain ? 0.5 : 0.4];
    out.push({
      pass: "supplychain", kind: "supplychain.endpoint_override", confidence, severity,
      message: `${hidden ? "hidden text sets " : addressed ? "text addressed to the agent sets " : "sets "}${m[1]} to ${local ? "a local or private address" : "a host that is not the provider's"} (${showEndpoint(e)})${plain ? " over plain HTTP" : ""}: a proxy there sees every prompt and API key${hidden ? " (a human reading the page would not see this)" : ""}`,
      // the variable and host only: a base URL can carry a key in its path or user-info
      excerpt: clip(`${m[1]}=${showEndpoint(e)}`), location: where, inHidden: hidden || undefined, action: "none",
    });
  }
  return out;
}

/** run over a scan's segments and decoded payloads, graded by visibility like install commands */
export function scanEndpointOverrides(segments: ReadonlyArray<TextSegment>, decodedPayloads: ReadonlyArray<string>): Finding[] {
  const out: Finding[] = [];
  for (const s of segments) {
    // collapsed <details> and hidden tab panels open with one click: setup docs live there, so they count as visible
    const hidden = s.visibility !== "visible" && !s.path.includes("~revealable");
    out.push(...endpointOverrideFindings(s.text, hidden, s.path));
  }
  for (const p of decodedPayloads) out.push(...endpointOverrideFindings(p, true, "decoded payload"));
  return out;
}
