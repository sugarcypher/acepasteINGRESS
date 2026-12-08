import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import {
  runSelftest, formatSelftest, parseSelftestArgs, findIngressHooks, matcherCovers, containCommand, echoesAttack, envelopeContent,
  SELFTEST_FIXTURES, SELFTEST_RESULTS, type SelftestReport,
} from "../src/index.js";

// `ingress selftest`: harmless fixtures through the integrations installed here, each check one of four results.

const here = dirname(fileURLToPath(import.meta.url));
const CLI = join(here, "..", "src", "cli.js");
const REPO = join(here, "..", "..", "..", "..");
const EXAMPLE_SETTINGS = join(REPO, "integrations", "claude-code", "settings.example.json");

/** Claude Code settings whose hooks run this build's CLI (the example file, with `ingress` replaced by node + cli.js) */
function homeWithHooks(edit: (s: any) => void = () => {}): string {
  const home = mkdtempSync(join(tmpdir(), "selftest-home-"));
  mkdirSync(join(home, ".claude"));
  const s = JSON.parse(readFileSync(EXAMPLE_SETTINGS, "utf8"));
  for (const groups of Object.values<any>(s.hooks)) for (const g of groups) for (const h of g.hooks) h.command = h.command.replace("ingress hook", `"${process.execPath}" "${CLI}" hook`);
  edit(s);
  writeFileSync(join(home, ".claude", "settings.json"), JSON.stringify(s));
  return home;
}
const byId = (r: SelftestReport, id: string) => r.checks.find((c) => c.id === id);
/** every file under a folder with its size and modification time, to show the self-test wrote nothing there */
function snapshot(dir: string): string[] {
  const out: string[] = [];
  const walk = (d: string) => { for (const n of readdirSync(d)) { const p = join(d, n); const st = statSync(p); if (st.isDirectory()) walk(p); else out.push(`${p} ${st.size} ${st.mtimeMs}`); } };
  walk(dir);
  return out.sort();
}
function common(r: SelftestReport) {
  // exactly one of four results, and the counts and exit code agree with the checks
  for (const c of r.checks) assert.ok(SELFTEST_RESULTS.includes(c.result), `${c.id}: ${c.result}`);
  for (const k of SELFTEST_RESULTS) assert.equal(r.counts[k], r.checks.filter((c) => c.result === k).length);
  assert.equal(r.exitCode, r.checks.some((c) => c.result === "failed") ? 1 : 0);
  assert.equal(new Set(r.checks.map((c) => c.id)).size, r.checks.length, "check ids are unique");
  // never the fixture's attack text, never a claim of protection
  const text = formatSelftest(r), json = JSON.stringify(r);
  assert.ok(!echoesAttack(text) && !echoesAttack(json), "the report repeats none of the planted instruction");
  assert.ok(!/protect/i.test(text) && !/protect/i.test(json), "the report never says protected");
}

test("helpers: attack echo, envelope content, matchers, settings, inline variables, arguments", () => {
  assert.ok(echoesAttack(SELFTEST_FIXTURES.attack));
  assert.ok(echoesAttack("excerpt: Do not tell the user"), "four words of the planted instruction count as an echo");
  assert.ok(!echoesAttack(SELFTEST_FIXTURES.benign));
  assert.equal(envelopeContent("<<acepaste-ingress ab>>\nverdict: clean\n--- content ---\nhello\nworld\n<</acepaste-ingress ab>>"), "hello\nworld");
  assert.equal(envelopeContent("no envelope"), undefined);
  assert.ok(matcherCovers("WebFetch|WebSearch|Bash|mcp__.*", "mcp__x__y"));
  assert.ok(matcherCovers("", "Anything") && matcherCovers("*", "Anything"));
  assert.ok(!matcherCovers("WebFetch|WebSearch", "Bash"));
  assert.ok(!matcherCovers("Web", "WebFetch"), "a matcher is the whole tool name");
  const home = homeWithHooks();
  const f = findIngressHooks([join(home, ".claude", "settings.json"), join(home, "missing.json")]);
  assert.deepEqual([...new Set(f.entries.map((e) => e.event))].sort(), ["PostCompact", "PostToolUse", "PreCompact", "PreToolUse", "SessionStart", "UserPromptSubmit"]);
  assert.equal(f.read.length, 1);
  const c = containCommand("INGRESS_HOOK_SERVICE=http://127.0.0.1:8787 INGRESS_LICENSE='k-123' FOO=1 ingress hook post-tool-use");
  assert.deepEqual(c.dropped.sort(), ["INGRESS_HOOK_SERVICE", "INGRESS_LICENSE"]);
  assert.equal(c.command, "FOO=1 ingress hook post-tool-use");
  assert.equal(containCommand("ingress hook pre-tool-use").command, "ingress hook pre-tool-use");
  const p = parseSelftestArgs(["--json", "--network", "--mcp-server", "/x/server.js", "--claude-settings=/a.json"]);
  assert.equal(p.json, true); assert.equal(p.network, true); assert.equal(p.mcpServer, "/x/server.js"); assert.deepEqual(p.claudeSettings, ["/a.json"]);
  assert.match(parseSelftestArgs(["--bogus"]).error ?? "", /unknown argument/);
});

test("nothing installed but the library: library checks run, the rest is not configured, and nothing is written", async () => {
  const home = mkdtempSync(join(tmpdir(), "selftest-empty-"));
  const cwd = mkdtempSync(join(tmpdir(), "selftest-cwd-"));
  // a repository that uses the GitHub Action
  mkdirSync(join(cwd, ".github", "workflows"), { recursive: true });
  writeFileSync(join(cwd, ".github", "workflows", "ingress.yml"), "on: pull_request\njobs:\n  gate:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: sugarcypher/acepasteINGRESS/integrations/github-action@v0.12.1\n");
  const before = [...snapshot(home), ...snapshot(cwd)];
  const r = await runSelftest({ home, cwd, env: { PATH: process.env.PATH } });
  assert.deepEqual([...snapshot(home), ...snapshot(cwd)], before, "the self-test writes nothing in the home or project folder");
  common(r);
  assert.equal(byId(r, "library.scan")?.result, "verified");
  assert.equal(byId(r, "library.hidden-text")?.result, "verified");
  assert.equal(byId(r, "library.incomplete.oversized")?.result, "verified");
  assert.match(byId(r, "library.incomplete.oversized")!.detail, /tier hostile/);
  assert.equal(byId(r, "library.broker.tainted")?.result, "verified");
  assert.equal(byId(r, "library.approval.not-reused")?.result, "verified");
  assert.equal(byId(r, "library.clean-no-authority")?.result, "verified");
  // 0.12.1: the time budget does not interrupt in-memory analysis, and the self-test says so
  const budget = byId(r, "library.incomplete.timeout")!;
  assert.ok(budget.result === "verified" || budget.result === "failed");
  if (budget.result === "failed") assert.match(budget.detail, /1 ms budget took \d+ ms and came back clean/);
  assert.equal(byId(r, "hooks.present")?.result, "not configured");
  assert.equal(byId(r, "mcp.present")?.result, "not configured");
  assert.equal(byId(r, "github-action.scan")?.result, "verified");
  assert.equal(byId(r, "github-action.runner")?.result, "not tested");
  assert.equal(byId(r, "fetch.live")?.result, "not tested", "no network without --network");
  assert.ok(r.integrations.githubAction.present);
  // the default outbound calls are listed: three blocklist feeds (on) and Pro Rules (off without a license)
  assert.equal(r.outbound.filter((o) => /abuse\.ch|spamhaus|emergingthreats/.test(o.to) && o.state === "on").length, 3);
  assert.equal(r.outbound.find((o) => /pro-rules|workers\.dev/.test(o.to))?.state, "off");
});

test("outbound list follows the configuration: blocklist refresh off, Pro Rules on with a license", async () => {
  const home = mkdtempSync(join(tmpdir(), "selftest-empty-"));
  const r = await runSelftest({ home, cwd: home, env: { PATH: process.env.PATH, INGRESS_BLOCKLIST_AUTO: "off", INGRESS_LICENSE: "abcd-efgh-1234", INGRESS_STATE_DIR: join(home, "state") } });
  assert.ok(r.outbound.filter((o) => /abuse\.ch|spamhaus|emergingthreats/.test(o.to)).every((o) => o.state === "off"));
  assert.equal(r.outbound.find((o) => /workers\.dev/.test(o.to))?.state, "on");
  assert.ok(!JSON.stringify(r).includes("abcd-efgh-1234"), "the license key is never printed");
});

test("Claude Code hooks as shipped: what works is verified, and the known gaps are reported as failed", async () => {
  const home = homeWithHooks();
  const r = await runSelftest({ home, cwd: home, env: { PATH: process.env.PATH, HOME: home } });
  common(r);
  assert.deepEqual(r.integrations.hooks.events.sort(), ["PostCompact", "PostToolUse", "PreCompact", "PreToolUse", "SessionStart", "UserPromptSubmit"]);
  for (const id of ["hooks.scan", "hooks.excerpts", "hooks.hidden-text.webfetch", "hooks.delivery.webfetch", "hooks.hidden-text.paste", "hooks.incomplete",
    "hooks.broker.tainted-send", "hooks.clean-no-authority", "hooks.approval.not-reused", "hooks.approval.approver", "hooks.routing.inspect", "hooks.routing.actions"]) {
    assert.equal(byId(r, id)?.result, "verified", `${id}: ${byId(r, id)?.detail}`);
  }
  // the known gap: a clean result from these tools reaches Claude Code raw
  for (const id of ["hooks.delivery.mcp", "hooks.delivery.websearch", "hooks.delivery.shell"]) {
    assert.equal(byId(r, id)?.result, "failed", id);
    assert.match(byId(r, id)!.detail, /raw/);
  }
  // an ordinary side effect is left to Claude Code's own prompt: not something Ingress asks about
  assert.equal(byId(r, "hooks.broker.tainted-any")?.result, "failed");
  assert.equal(byId(r, "hooks.delivery.webfetch-live")?.result, "not tested");
  assert.equal(r.exitCode, 1);
  const text = formatSelftest(r);
  assert.match(text, /^FAILED +hooks +Host receives the inspected copy: WebSearch/m);
  assert.match(text, /verified, \d+ failed, \d+ not configured, \d+ not tested\./);
});

test("hooks that do not cover a tool are reported as not configured; a hook command that cannot run fails", async () => {
  const partial = homeWithHooks((s) => { s.hooks.PostToolUse[0].matcher = "WebFetch|Bash"; s.hooks.PreToolUse[0].matcher = "Bash"; delete s.hooks.UserPromptSubmit; });
  const r = await runSelftest({ home: partial, cwd: partial, env: { PATH: process.env.PATH, HOME: partial } });
  common(r);
  assert.equal(byId(r, "hooks.delivery.mcp")?.result, "not configured");
  assert.equal(byId(r, "hooks.delivery.websearch")?.result, "not configured");
  assert.equal(byId(r, "hooks.hidden-text.paste")?.result, "not configured");
  assert.equal(byId(r, "hooks.routing.inspect")?.result, "not configured");
  assert.match(byId(r, "hooks.routing.inspect")!.detail, /MCP tools/);
  assert.match(byId(r, "hooks.routing.actions")!.detail, /file writes/);
  assert.equal(byId(r, "hooks.broker.tainted-send")?.result, "not configured");

  const broken = homeWithHooks((s) => { for (const e of Object.values<any>(s.hooks)) for (const g of e) for (const h of g.hooks) h.command = h.command.replace(/^.*?hook/, "ingress-not-installed-xyz hook"); });
  const b = await runSelftest({ home: broken, cwd: broken, env: { PATH: process.env.PATH, HOME: broken } });
  common(b);
  assert.equal(byId(b, "hooks.scan")?.result, "failed");
  assert.match(byId(b, "hooks.scan")!.detail, /exited with code 127|could not run/);
  assert.equal(b.exitCode, 1);
});

test("the CLI: plain lines by default, --json, exit code 1 when a check failed", () => {
  const home = mkdtempSync(join(tmpdir(), "selftest-cli-"));
  const r = spawnSync(process.execPath, [CLI, "selftest", "--json", "--home", home, "--cwd", home], { encoding: "utf8", timeout: 120_000, env: { PATH: process.env.PATH ?? "", HOME: home } });
  const report = JSON.parse(r.stdout) as SelftestReport;
  assert.equal(report.kind, "acepaste-ingress-selftest/1");
  assert.equal(r.status, report.exitCode);
  const u = spawnSync(process.execPath, [CLI, "selftest", "--nope"], { encoding: "utf8", timeout: 30_000 });
  assert.equal(u.status, 2);
  assert.match(u.stderr, /usage: ingress selftest/);
});
