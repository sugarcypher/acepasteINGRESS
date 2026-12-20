// `ingress setup` keeps a working install when something goes wrong: an add that fails puts the old entry back,
// symlinked settings files stay symlinks, Codex settings are read as TOML, stale npx paths are repaired, and values
// cmd.exe would change are refused on Windows before anything is touched.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { runSetup, planFile, applyFile, knownApps, codexTomlEntry, tomlValueToJson, upgradeEntry, staleNpx, defaultRunner, windowsUnsafe, writeDurably, type SetupEnv, type SetupIo, type FileApp } from "../src/setup.js";
import { ENGINE_VERSION } from "../src/types.js";

const PKG = `@acepaste/ingress-mcp@${ENGINE_VERSION}`;
const OLD = "@acepaste/ingress-mcp@0.15.0";

function sandbox(o: { platform?: NodeJS.Platform; bins?: string[]; npx?: string; exists?: (p: string) => boolean } = {}): SetupEnv {
  const home = mkdtempSync(join(tmpdir(), "ingress-safety-"));
  return { home, platform: o.platform ?? "linux", env: { INGRESS_KEY_DIR: join(home, "keys") }, which: (b) => (o.bins ?? []).includes(b), npx: o.npx, exists: o.exists ?? (() => true) };
}
function put(path: string, text: string) { mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, text); }
function io(run: SetupIo["run"]) {
  const lines: string[] = [], runs: string[][] = [];
  const x: SetupIo & { lines: string[]; runs: string[][] } = {
    log: (l) => lines.push(l), run: (b, a) => { runs.push(a); return run(b, a); },
    existingKey: () => undefined, makeKey: () => "/k/new.key", now: () => new Date("2026-12-20T09:00:00Z"), lines, runs,
  };
  return x;
}
const claudeOld = { type: "stdio", command: "/opt/homebrew/bin/npx", args: ["-y", OLD], env: { INGRESS_SIGNING_PRIVATE_KEY_FILE: "/Users/a/private.pem", INGRESS_LOG: "/Users/a/attacks.jsonl" } };

test("Claude Code: when the new entry can't be added, the old one is put back, and ~/.claude.json is backed up first", async () => {
  const e = sandbox({ bins: ["claude"], npx: "/opt/homebrew/bin/npx" });
  put(join(e.home, ".claude.json"), JSON.stringify({ mcpServers: { "acepaste-ingress": claudeOld } }));
  const x = io((_b, a) => ({ status: a[1] === "add" && a.includes(`${PKG}`) ? 1 : 0, stderr: a[1] === "add" ? "boom\nmore" : "" }));
  const r = await runSetup({ yes: true, only: ["claude-code"] }, e, x);
  assert.deepEqual(x.runs.map((a) => a[1]), ["remove", "add", "add"]);
  const putBack = x.runs[2];
  assert.ok(putBack.includes(OLD) && putBack.includes("INGRESS_LOG=/Users/a/attacks.jsonl") && putBack.includes("INGRESS_SIGNING_PRIVATE_KEY_FILE=/Users/a/private.pem"));
  assert.equal(r.results[0].outcome, "failed");
  assert.match(r.results[0].detail!, /^boom; your old entry was put back$/);
  assert.ok(r.results[0].backup && existsSync(r.results[0].backup));
  assert.equal(r.exitCode, 1);
});

test("Claude Code: if even putting the old entry back fails, the result says the backup holds it", async () => {
  const e = sandbox({ bins: ["claude"], npx: "/opt/homebrew/bin/npx" });
  put(join(e.home, ".claude.json"), JSON.stringify({ mcpServers: { "acepaste-ingress": claudeOld } }));
  const x = io((_b, a) => ({ status: a[1] === "add" ? 1 : 0, stderr: "nope" }));
  const r = await runSetup({ yes: true, only: ["claude-code"] }, e, x);
  assert.match(r.results[0].detail!, /couldn't be put back either \(nope\) — it is in the backup/);
  assert.deepEqual(JSON.parse(readFileSync(r.results[0].backup!, "utf8")).mcpServers["acepaste-ingress"], claudeOld);
});

test("Claude Code: if the old entry can't be removed, nothing is added and nothing changes", async () => {
  const e = sandbox({ bins: ["claude"], npx: "/opt/homebrew/bin/npx" });
  put(join(e.home, ".claude.json"), JSON.stringify({ mcpServers: { "acepaste-ingress": claudeOld } }));
  const x = io((_b, a) => ({ status: a[1] === "remove" ? 1 : 0, stderr: "locked" }));
  const r = await runSetup({ yes: true, only: ["claude-code"] }, e, x);
  assert.deepEqual(x.runs.map((a) => a[1]), ["remove"]);
  assert.match(r.results[0].detail!, /couldn't remove the old entry \(locked\); nothing was changed/);
});

test("a symlinked settings file stays a symlink; its target gets the change and the backup holds the old text", () => {
  const e = sandbox();
  const real = join(e.home, "dotfiles", "cursor-mcp.json");
  put(real, JSON.stringify({ mcpServers: { other: { command: "x" } } }));
  const a = knownApps(e).find((x) => x.id === "cursor") as FileApp;
  mkdirSync(dirname(a.path), { recursive: true });
  symlinkSync(real, a.path);
  const backup = applyFile(planFile(a, { command: "npx", args: ["-y", PKG], env: {} }), new Date("2026-12-20T09:00:00Z"));
  assert.ok(lstatSync(a.path).isSymbolicLink());
  const now = JSON.parse(readFileSync(real, "utf8"));
  assert.ok(now.mcpServers.other && now.mcpServers["acepaste-ingress"]);
  assert.deepEqual(JSON.parse(readFileSync(backup!, "utf8")), { mcpServers: { other: { command: "x" } } });
  assert.deepEqual(readdirSync(dirname(real)).filter((f) => f.endsWith(".tmp")), []);
});

test("writeDurably keeps the file's mode and leaves no temp file", () => {
  const d = mkdtempSync(join(tmpdir(), "ingress-dur-"));
  const f = join(d, "s.json");
  writeDurably(f, "{}\n", 0o600);
  if (process.platform !== "win32") assert.equal(statSync(f).mode & 0o777, 0o600);
  assert.deepEqual(readdirSync(d), ["s.json"]);
});

test("Codex TOML: = inside strings, arrays over several lines, literal strings, comments with quotes, dotted env keys", () => {
  const t = [
    `[mcp_servers.acepaste-ingress] # ours`,
    `command = '/opt/homebrew/bin/npx'`,
    `args = [`,
    `  "-y",   # the package comes next`,
    `  "${OLD}",`,
    `]`,
    `env = { INGRESS_NOTE = "a=b # not a comment", X = 'it''s' }`,
    `env.INGRESS_LOG = "/l/a.jsonl" # "quoted" comment`,
    `startup_timeout_sec = 1_000`,
    `[mcp_servers.other]`,
    `command = "y"`,
  ].join("\n").replace(`X = 'it''s'`, `X = 'its'`);
  assert.deepEqual(codexTomlEntry(t), {
    command: "/opt/homebrew/bin/npx", args: ["-y", OLD], startup_timeout_sec: 1000,
    env: { INGRESS_NOTE: "a=b # not a comment", X: "its", INGRESS_LOG: "/l/a.jsonl" },
  });
  assert.equal(tomlValueToJson(`{ a = [1, 2,], b = true }`).replace(/\s/g, ""), `{"a":[1,2],"b":true}`);
  assert.throws(() => codexTomlEntry(`[mcp_servers.acepaste-ingress]\ncommand = """x"""\n`), /multi-line strings/);
  assert.throws(() => codexTomlEntry(`[mcp_servers.acepaste-ingress]\nargs = [\n "a",\n`), /isn't closed/);
});

test("an npx path that no longer exists is repaired on upgrade; one that exists is kept", () => {
  const fresh = { command: "/usr/local/bin/npx", args: ["-y", PKG], env: { PATH: "/usr/local/bin:/usr/bin:/bin", INGRESS_SANDBOX: "off" } };
  const had = { command: "/Users/a/.nvm/versions/node/v20.1.0/bin/npx", args: ["-y", OLD], env: { PATH: "/Users/a/.nvm/versions/node/v20.1.0/bin:/usr/bin:/bin", INGRESS_LOG: "/l" } };
  assert.equal(staleNpx(had, () => false), true);
  assert.equal(staleNpx({ command: "npx" }, () => false), false);
  const u = upgradeEntry(had, fresh, () => false) as Record<string, any>;
  assert.equal(u.command, "/usr/local/bin/npx");
  assert.equal(u.env.PATH, "/usr/local/bin:/usr/bin:/bin");
  assert.equal(u.env.INGRESS_LOG, "/l");
  const kept = upgradeEntry(had, fresh, () => true) as Record<string, any>;
  assert.equal(kept.command, had.command);
  assert.equal(kept.env.PATH, had.env.PATH);
});

test("the plan says when a stale npx path is being repaired", async () => {
  const e = sandbox({ npx: "/usr/local/bin/npx", exists: () => false });
  const a = knownApps(e).find((x) => x.id === "cursor") as FileApp;
  put(a.path, JSON.stringify({ mcpServers: { "acepaste-ingress": { command: "/gone/bin/npx", args: ["-y", OLD], env: {} } } }));
  const x = io(() => ({ status: 0, stderr: "" }));
  await runSetup({ dryRun: true, only: ["cursor"] }, e, x);
  assert.ok(x.lines.some((l) => /npx path no longer exists/.test(l)), x.lines.join("\n"));
});

test("Windows: values cmd.exe would change are refused before the old entry is removed", async () => {
  assert.equal(windowsUnsafe(["-e", "INGRESS_LOG=C:\\Users\\a%b\\x.jsonl"]), "INGRESS_LOG=C:\\Users\\a%b\\x.jsonl");
  assert.equal(windowsUnsafe(["-e", "INGRESS_LOG=C:\\Users\\a&b\\x.jsonl"]), undefined);
  assert.match(defaultRunner("win32")("claude", ["mcp", "add", "x", "-e", "A=50%"]).stderr, /cmd\.exe would change/);
  const e = sandbox({ platform: "win32", bins: ["claude"] });
  e.home = e.home + "%TEMP%";
  mkdirSync(e.home, { recursive: true });
  put(join(e.home, ".claude.json"), JSON.stringify({ mcpServers: { "acepaste-ingress": { command: "cmd", args: ["/c", "npx", "-y", OLD], env: {} } } }));
  const x = io(() => ({ status: 0, stderr: "" }));
  const r = await runSetup({ yes: true, only: ["claude-code"], noKey: true }, e, x);
  assert.deepEqual(x.runs, []);
  assert.match(r.results[0].detail!, /nothing was changed, add Ingress by hand/);
});
