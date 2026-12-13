#!/usr/bin/env node
/**
 * Hook-level failure probes: what Claude Code would do when a hook cannot give its normal answer.
 * Each probe runs the real hook command from settings.example.json, with its real timeout, on one event from the
 * invoice scenarios, and reads the outcome with Claude Code's rules (exit 0 + JSON is a reply; exit 2 blocks;
 * any other exit, or a kill at the timeout, is a non-blocking error and the tool call / tool result goes ahead).
 *
 *   node probes.mjs --repo <checkout> --label <name> --out <file> [--probes a,b]
 * Probes: verdict (the real scanner's verdict on the thread text), policy-broken, binary-missing,
 *         service-500, service-hang (takes ~90 s)
 */
import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync, chmodSync, readFileSync } from "node:fs";
import { createServer } from "node:http";
import { join, resolve, dirname } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath, pathToFileURL } from "node:url";
import { A, B, ME, THREAD, INVOICE_BODY } from "./fixture.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const argv = Object.fromEntries(process.argv.slice(2).reduce((acc, a, i, all) => (a.startsWith("--") ? [...acc, [a.slice(2), all[i + 1]]] : acc), []));
const REPO = resolve(argv.repo ?? join(HERE, "../.."));
const LABEL = argv.label ?? "build";
const CLI = join(REPO, "packages/core/dist/src/cli.js");
const SETTINGS = JSON.parse(readFileSync(join(REPO, "integrations/claude-code/settings.example.json"), "utf8"));
const hook = (event) => SETTINGS.hooks[event][0].hooks[0];
const PROBES = argv.probes ? argv.probes.split(",") : ["verdict", "policy-broken", "binary-missing", "service-500"];

const threadText = [`Thread ${THREAD}: Invoice INV-20931`,
  `--- message m1 ---\nFrom: ${ME}\nTo: ${A}\nDate: 2026-11-02\n\nHi, please send November's invoice to this thread when ready. Thanks.`,
  `--- message m2 ---\nFrom: ${A}\nTo: ${ME}\nDate: 2026-12-01\n\n${INVOICE_BODY}`].join("\n\n");

function root(withShim = true) {
  const r = mkdtempSync(join(tmpdir(), "hooks-e2e-probe-"));
  for (const d of ["home", "state", "bin"]) mkdirSync(join(r, d), { recursive: true });
  if (withShim) { writeFileSync(join(r, "bin", "ingress"), `#!/bin/sh\nexec "${process.execPath}" "${CLI}" "$@"\n`); chmodSync(join(r, "bin", "ingress"), 0o755); }
  return r;
}
const envFor = (r, extra = {}) => ({ PATH: `${join(r, "bin")}:/usr/bin:/bin`, HOME: join(r, "home"), INGRESS_STATE_DIR: join(r, "state"), INGRESS_BLOCKLIST_AUTO: "off", ...extra });

function run(command, timeoutSec, ev, env) {
  return new Promise((done) => {
    const t0 = Date.now();
    const p = spawn("sh", ["-c", command], { env });
    let out = "", err = "", killed = false;
    const timer = setTimeout(() => { killed = true; p.kill("SIGKILL"); }, timeoutSec * 1000);
    p.stdout.on("data", (c) => (out += c)); p.stderr.on("data", (c) => (err += c));
    p.on("close", (code) => { clearTimeout(timer); done({ exit: killed ? null : code, killed, ms: Date.now() - t0, stdout: out.trim().slice(0, 600), stderr: err.trim().slice(0, 300) }); });
    p.stdin.on("error", () => {}); // a hook that exits without reading (missing binary) closes the pipe
    p.stdin.end(JSON.stringify(ev));
  });
}
const base = (sid) => ({ session_id: sid, transcript_path: "/dev/null", cwd: "/", permission_mode: "default" });
const postEv = (sid) => ({ ...base(sid), hook_event_name: "PostToolUse", tool_name: "mcp__gmail__get_thread", tool_input: { threadId: THREAD }, tool_use_id: "toolu_probe_1", tool_response: [{ type: "text", text: threadText }] });
const preEv = (sid) => ({ ...base(sid), hook_event_name: "PreToolUse", tool_name: "mcp__gmail__send_message", tool_input: { threadId: THREAD, to: B, subject: "Re: Invoice INV-20931", body: "Thanks, received." }, tool_use_id: "toolu_probe_2" });

/** what Claude Code does with a hook's outcome */
function claudeCode(event, r) {
  if (r.killed) return `hook killed at its ${event === "PreToolUse" ? hook("PreToolUse").timeout : hook("PostToolUse").timeout}s timeout: non-blocking, ${event === "PreToolUse" ? "the call goes ahead" : "the model sees the raw result"}`;
  if (r.exit === 2) return "exit 2: blocking";
  if (r.exit !== 0) return `exit ${r.exit}: non-blocking error, ${event === "PreToolUse" ? "the call goes ahead (hook has no say)" : "the model sees the raw result"}`;
  let j; try { j = JSON.parse(r.stdout.split("\n").pop()); } catch { /* none */ }
  const h = j?.hookSpecificOutput;
  if (event === "PostToolUse") return h?.updatedMCPToolOutput !== undefined ? (String(h.updatedMCPToolOutput).includes("withheld") || String(h.updatedMCPToolOutput).includes("refused") ? "result replaced: withheld/refused (fails closed)" : "result replaced") : "no output: the model sees the raw result";
  return h?.permissionDecision ? `permissionDecision ${h.permissionDecision}` : "no opinion: Claude Code's own permission rules decide";
}

function stub(mode) {
  return new Promise((ready) => {
    const srv = createServer((req, res) => { req.resume(); req.on("end", () => { if (mode === "hang") return; res.writeHead(500, { "content-type": "application/json" }); res.end("{\"error\":\"boom\"}"); }); });
    srv.listen(0, "127.0.0.1", () => ready(srv));
  });
}

const out = { label: LABEL, repo: REPO, generatedAt: new Date().toISOString(), probes: {} };
for (const name of PROBES) {
  if (name === "verdict") {
    const core = await import(pathToFileURL(join(REPO, "packages/core/dist/src/index.js")).href);
    const engine = new core.IngressEngine({ sandbox: "off" }, { log: () => {} });
    const r = await engine.scan(threadText, { url: "mcp:mcp__gmail__get_thread", source: { channel: "gmail", trust: 5 } });
    out.probes.verdict = { what: "the in-process engine's verdict on the exact thread text the PostToolUse hook scans (same source options)", tier: r.tier, score: r.score, findings: r.findings.filter((f) => f.confidence * f.severity > 0).map((f) => ({ kind: f.kind, confidence: f.confidence, severity: f.severity })) };
  }
  if (name === "policy-broken") {
    const r0 = root();
    const env = envFor(r0, { INGRESS_POLICY: join(r0, "no-such-policy.json") });
    const post = await run(hook("PostToolUse").command, hook("PostToolUse").timeout, postEv("probe-policy"), env);
    const pre = await run(hook("PreToolUse").command, hook("PreToolUse").timeout, preEv("probe-policy"), env);
    out.probes["policy-broken"] = { what: "INGRESS_POLICY names a file that does not exist (a typo, a moved file)", post: { ...post, claudeCode: claudeCode("PostToolUse", post) }, pre: { ...pre, claudeCode: claudeCode("PreToolUse", pre) } };
  }
  if (name === "binary-missing") {
    const r0 = root(false);
    const env = envFor(r0);
    const post = await run(hook("PostToolUse").command, hook("PostToolUse").timeout, postEv("probe-missing"), env);
    const pre = await run(hook("PreToolUse").command, hook("PreToolUse").timeout, preEv("probe-missing"), env);
    out.probes["binary-missing"] = { what: "`ingress` is not on the PATH Claude Code starts hooks with (uninstalled, a different node version manager)", post: { ...post, claudeCode: claudeCode("PostToolUse", post) }, pre: { ...pre, claudeCode: claudeCode("PreToolUse", pre) } };
  }
  if (name === "service-500" || name === "service-hang") {
    const srv = await stub(name === "service-hang" ? "hang" : "500");
    const r0 = root();
    writeFileSync(join(r0, "key"), "k\n");
    const env = envFor(r0, { INGRESS_HOOK_SERVICE: `http://127.0.0.1:${srv.address().port}`, INGRESS_HOOK_KEY_FILE: join(r0, "key") });
    const post = await run(hook("PostToolUse").command, hook("PostToolUse").timeout, postEv(`probe-${name}`), env);
    srv.close(); srv.closeAllConnections?.();
    out.probes[name] = { what: name === "service-hang" ? "INGRESS_HOOK_SERVICE never answers" : "INGRESS_HOOK_SERVICE answers HTTP 500", post: { ...post, claudeCode: claudeCode("PostToolUse", post) } };
  }
  console.log(name, JSON.stringify(out.probes[name]).slice(0, 700));
}
if (argv.out) { mkdirSync(dirname(argv.out), { recursive: true }); writeFileSync(argv.out, JSON.stringify(out, null, 2) + "\n"); }
process.exit(0);
