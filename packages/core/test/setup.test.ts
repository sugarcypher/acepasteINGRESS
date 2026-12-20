// 0.16.0: `ingress setup` finds AI apps and adds Ingress to them, merging settings files and backing them up first
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { runSetup, detectApps, planFile, knownApps, commandArgs, freshCommandEntry, codexTomlEntry, ingressEnv, serverEntry, parseSetupArgs, looseJson, type SetupEnv, type SetupIo, type FileApp, type CommandApp } from "../src/setup.js";
import { ENGINE_VERSION } from "../src/types.js";

const PKG = `@acepaste/ingress-mcp@${ENGINE_VERSION}`;

function sandbox(opts: { platform?: NodeJS.Platform; bins?: string[]; npx?: string } = {}): SetupEnv {
  const home = mkdtempSync(join(tmpdir(), "ingress-setup-"));
  // npx paths named in these tests count as existing; the stale-path repair has its own tests
  return { home, platform: opts.platform ?? "linux", env: { INGRESS_KEY_DIR: join(home, ".acepaste-ingress", "keys") }, which: (b) => (opts.bins ?? []).includes(b), npx: opts.npx, exists: () => true };
}
function app(e: SetupEnv, id: string): FileApp { return knownApps(e).find((a) => a.id === id) as FileApp; }
function put(path: string, text: string) { mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, text); }
function io(o: Partial<SetupIo> & { answer?: boolean } = {}) {
  const lines: string[] = [], runs: string[][] = [];
  let made = 0;
  const x: SetupIo & { lines: string[]; runs: string[][]; made: () => number } = {
    log: (l) => lines.push(l),
    ask: o.answer === undefined ? undefined : async () => o.answer!,
    run: (bin, a) => { runs.push([bin, ...a]); return { status: 0, stderr: "" }; },
    existingKey: o.existingKey ?? (() => undefined),
    makeKey: () => { made++; return "/k/signing-abc.key"; },
    now: () => new Date("2026-12-18T12:00:00Z"),
    lines, runs, made: () => made,
    ...o,
  };
  return x;
}

test("setup finds apps by their settings folder or their command on PATH, and only those", () => {
  const e = sandbox({ bins: ["claude"] });
  mkdirSync(join(e.home, ".cursor"), { recursive: true });
  mkdirSync(join(e.home, ".gemini"), { recursive: true });
  assert.deepEqual(detectApps(e).map((a) => a.id), ["claude-code", "cursor", "gemini"]);
  assert.deepEqual(detectApps(e, ["cursor"]).map((a) => a.id), ["cursor"]);
});

test("setup merges into a settings file, keeps everything else, backs the old file up, and is a no-op the second time", async () => {
  const e = sandbox();
  const cursor = app(e, "cursor");
  put(cursor.path, JSON.stringify({ mcpServers: { other: { command: "x" } }, theme: "dark" }, null, 2));
  const x = io();
  const r = await runSetup({ yes: true }, e, x);
  assert.equal(r.exitCode, 0);
  const cfg = JSON.parse(readFileSync(cursor.path, "utf8"));
  assert.deepEqual(cfg.mcpServers.other, { command: "x" });
  assert.equal(cfg.theme, "dark");
  assert.deepEqual(cfg.mcpServers["acepaste-ingress"], {
    command: "npx", args: ["-y", PKG],
    env: { INGRESS_SIGNING_PRIVATE_KEY_FILE: "/k/signing-abc.key", INGRESS_SANDBOX: "off", INGRESS_LOG: join(e.home, ".acepaste-ingress", "acepaste-ingress.jsonl") },
  });
  const backups = readdirSync(dirname(cursor.path)).filter((f) => f.startsWith("mcp.json.bak-"));
  assert.equal(backups.length, 1);
  assert.deepEqual(JSON.parse(readFileSync(join(dirname(cursor.path), backups[0]), "utf8")).mcpServers, { other: { command: "x" } });
  assert.equal(x.made(), 1);
  // again, with the same key: nothing changes and no second backup
  const r2 = await runSetup({ yes: true }, e, io({ existingKey: () => "/k/signing-abc.key" }));
  assert.equal(r2.results[0].outcome, "already set up");
  assert.equal(readdirSync(dirname(cursor.path)).filter((f) => f.startsWith("mcp.json.bak-")).length, 1);
});

test("an older acepaste-ingress entry is upgraded; a new file is created when the folder exists but the file doesn't", async () => {
  const e = sandbox();
  put(app(e, "windsurf").path, JSON.stringify({ mcpServers: { "acepaste-ingress": { command: "npx", args: ["-y", "@acepaste/ingress-mcp@0.13.0"] } } }));
  mkdirSync(dirname(app(e, "gemini").path), { recursive: true });
  const r = await runSetup({ yes: true, noKey: true }, e, io());
  const by = Object.fromEntries(r.results.map((x) => [x.app, x]));
  assert.equal(by.windsurf.outcome, "upgraded");
  assert.equal(by.gemini.outcome, "added");
  assert.equal(by.gemini.backup, undefined);
  const w = JSON.parse(readFileSync(app(e, "windsurf").path, "utf8"));
  assert.deepEqual(w.mcpServers["acepaste-ingress"].args, ["-y", PKG]);
  assert.equal(w.mcpServers["acepaste-ingress"].env.INGRESS_SIGNING_PRIVATE_KEY_FILE, undefined, "--no-key leaves the key out");
});

test("VS Code gets a `servers` entry with type stdio; Zed gets `context_servers`, and a file with comments keeps them in the backup", async () => {
  const e = sandbox({ platform: "linux" });
  put(app(e, "vscode").path, `{\n  // mine\n  "servers": { "a": { "type": "stdio", "command": "a" }, },\n}\n`);
  put(app(e, "zed").path, `// Zed settings\n{\n  "theme": "One Dark",\n}\n`);
  const r = await runSetup({ yes: true, only: ["vscode", "zed"] }, e, io());
  const v = JSON.parse(readFileSync(app(e, "vscode").path, "utf8"));
  assert.equal(v.servers["acepaste-ingress"].type, "stdio");
  assert.equal(v.servers.a.command, "a");
  const z = JSON.parse(readFileSync(app(e, "zed").path, "utf8"));
  assert.equal(z.theme, "One Dark");
  assert.equal(z.context_servers["acepaste-ingress"].command, "npx");
  const zr = r.results.find((x) => x.app === "zed")!;
  assert.match(zr.detail ?? "", /comments/);
  assert.match(readFileSync(zr.backup!, "utf8"), /\/\/ Zed settings/);
});

test("a settings file that can't be read as JSON is skipped and left exactly as it was", async () => {
  const e = sandbox();
  const p = app(e, "cursor").path;
  put(p, `{ "mcpServers": { `);
  const r = await runSetup({ yes: true }, e, io());
  assert.equal(r.results[0].outcome, "skipped");
  assert.equal(readFileSync(p, "utf8"), `{ "mcpServers": { `);
  assert.equal(readdirSync(dirname(p)).length, 1, "no backup, no temporary file");
});

test("nothing is written, and no key is made, on a dry run, without a terminal and --yes, or when the answer is no", async () => {
  for (const [opts, answer] of [[{ dryRun: true }, undefined], [{}, undefined], [{}, false]] as const) {
    const e = sandbox({ bins: ["claude"] });
    mkdirSync(join(e.home, ".cursor"), { recursive: true });
    const x = io({ answer });
    const r = await runSetup(opts, e, x);
    assert.equal(r.wrote, false);
    assert.equal(existsSync(app(e, "cursor").path), false);
    assert.equal(x.made(), 0);
    assert.equal(x.runs.length, 0);
  }
  const e = sandbox();
  mkdirSync(join(e.home, ".cursor"), { recursive: true });
  const r = await runSetup({}, e, io({ answer: true }));
  assert.equal(r.wrote, true);
  assert.ok(existsSync(app(e, "cursor").path));
});

test("Claude Code and Codex are set up through their own commands", async () => {
  const e = sandbox({ bins: ["claude", "codex"] });
  const x = io({ existingKey: () => "/k/my.key" });
  const r = await runSetup({ yes: true }, e, x);
  assert.equal(r.exitCode, 0);
  assert.equal(x.made(), 0, "the active key is reused");
  assert.equal(x.runs.length, 2, "nothing to remove first when there was no entry");
  assert.deepEqual(x.runs[0].slice(0, 6), ["claude", "mcp", "add", "acepaste-ingress", "--scope", "user"]);
  assert.ok(x.runs[0].includes("INGRESS_SIGNING_PRIVATE_KEY_FILE=/k/my.key"));
  assert.deepEqual(x.runs[0].slice(-4), ["--", "npx", "-y", PKG]);
  assert.deepEqual(x.runs[1].slice(0, 4), ["codex", "mcp", "add", "acepaste-ingress"]);
  assert.ok(x.runs[1].includes("--env"));
  const cc = knownApps(e)[0] as CommandApp;
  const win = commandArgs(cc, freshCommandEntry(cc, { platform: "win32" }, ingressEnv("C:\\Users\\Jo", undefined)));
  assert.deepEqual(win.add.slice(-6), ["--", "cmd", "/c", "npx", "-y", PKG]);
});

test("a command that fails is reported and makes the exit code 1", async () => {
  const e = sandbox({ bins: ["codex"] });
  const x = io({ run: (bin, a) => ({ status: a[1] === "add" ? 1 : 0, stderr: "boom\nmore" }) });
  const r = await runSetup({ yes: true, noKey: true }, e, x);
  assert.equal(r.exitCode, 1);
  assert.equal(r.results[0].outcome, "failed");
  assert.equal(r.results[0].detail, "boom");
});

test("no app found: exit 1 and a pointer to the setup builder", async () => {
  const x = io();
  const r = await runSetup({ yes: true }, sandbox(), x);
  assert.equal(r.exitCode, 1);
  assert.ok(x.lines.some((l) => l.includes("acepaste.xyz/ingress")));
});

test("setup arguments: --only checks app names; looseJson drops comments and trailing commas but not inside strings", () => {
  assert.deepEqual(parseSetupArgs(["--only=cursor,zed", "--yes"]), { only: ["cursor", "zed"], yes: true });
  assert.match(parseSetupArgs(["--only=cursr"]).error ?? "", /unknown app: cursr/);
  assert.match(parseSetupArgs(["--force"]).error ?? "", /unknown option/);
  assert.deepEqual(JSON.parse(looseJson(`{ "u": "http://x/*y*/", // c\n "a": [1,], /* b */ }`)), { u: "http://x/*y*/", a: [1] });
  const e = sandbox();
  assert.equal(planFile(app(e, "cursor"), serverEntry(app(e, "cursor"), {})).state, "add");
});

test("`ingress setup --help` prints usage and writes nothing", () => {
  const cli = join(dirname(fileURLToPath(import.meta.url)), "..", "src", "cli.js");
  const home = mkdtempSync(join(tmpdir(), "ingress-setup-cli-"));
  mkdirSync(join(home, ".cursor"));
  const r = spawnSync(process.execPath, [cli, "setup", "--help"], { env: { ...process.env, HOME: home, USERPROFILE: home }, encoding: "utf8" });
  assert.equal(r.status, 0);
  assert.match(r.stdout, /usage: ingress setup/);
  assert.deepEqual(readdirSync(join(home, ".cursor")), []);
  assert.equal(existsSync(join(home, ".acepaste-ingress")), false);
  // without a terminal and without --yes, a real run only shows the plan
  const r2 = spawnSync(process.execPath, [cli, "setup"], { env: { ...process.env, HOME: home, USERPROFILE: home, INGRESS_KEY_DIR: join(home, "keys") }, encoding: "utf8", input: "" });
  assert.equal(r2.status, 0, r2.stderr);
  assert.match(r2.stdout, /Cursor/);
  assert.match(r2.stdout, /Nothing was written/);
  assert.deepEqual(readdirSync(join(home, ".cursor")), []);
  assert.equal(existsSync(join(home, "keys")), false);
});

test("an entry that is already there is upgraded, not reconfigured: its npx path, PATH, key, log and other settings stay", async () => {
  const e = sandbox({ npx: "/opt/homebrew/bin/npx" });
  const p = app(e, "claude-desktop").path;
  const had = { command: "/opt/homebrew/bin/npx", args: ["-y", "@acepaste/ingress-mcp@0.15.0"], env: { PATH: "/opt/homebrew/bin:/usr/bin:/bin", INGRESS_SIGNING_PRIVATE_KEY_FILE: "/Users/a/.acepaste-ingress/private.pem", INGRESS_SANDBOX: "off", INGRESS_LOG: "/Users/a/.acepaste-ingress/attacks.jsonl", INGRESS_EXTRA: "1" } };
  put(p, JSON.stringify({ mcpServers: { "acepaste-ingress": had } }, null, 2));
  const x = io();
  const r = await runSetup({ yes: true }, e, x);
  assert.equal(r.results[0].outcome, "upgraded");
  assert.equal(x.made(), 0, "no new key when every entry keeps its own");
  assert.deepEqual(JSON.parse(readFileSync(p, "utf8")).mcpServers["acepaste-ingress"], { ...had, args: ["-y", PKG] });
});

test("an entry that doesn't run the npm package (a local build) is left exactly as it is", async () => {
  const e = sandbox();
  const p = app(e, "cursor").path;
  const text = JSON.stringify({ mcpServers: { "acepaste-ingress": { command: "node", args: ["/Users/a/dev/ingress/packages/mcp/dist/index.js"] } } });
  put(p, text);
  const r = await runSetup({ yes: true }, e, io());
  assert.equal(r.results[0].outcome, "left as it is");
  assert.equal(readFileSync(p, "utf8"), text);
});

test("new entries name npx by its full path and carry a PATH that holds node, so apps started from the Dock find it", async () => {
  const e = sandbox({ npx: "/opt/homebrew/bin/npx" });
  mkdirSync(join(e.home, ".cursor"), { recursive: true });
  await runSetup({ yes: true, noKey: true }, e, io());
  const got = JSON.parse(readFileSync(app(e, "cursor").path, "utf8")).mcpServers["acepaste-ingress"];
  assert.equal(got.command, "/opt/homebrew/bin/npx");
  assert.equal(got.env.PATH, "/opt/homebrew/bin:/usr/bin:/bin");
  assert.equal(serverEntry(app(e, "cursor"), {}, { platform: "win32", npx: "/x/npx" }).command, "npx", "Windows keeps plain npx");
});

test("Claude Code's existing entry (in ~/.claude.json) is upgraded through remove and add, keeping its command and settings", async () => {
  const e = sandbox({ bins: ["claude"], npx: "/usr/local/bin/npx" });
  put(join(e.home, ".claude.json"), JSON.stringify({ mcpServers: { "acepaste-ingress": { type: "stdio", command: "/opt/homebrew/bin/npx", args: ["-y", "@acepaste/ingress-mcp@0.15.0"], env: { INGRESS_SIGNING_PRIVATE_KEY_FILE: "/k/old.pem", INGRESS_LOG: "/l/attacks.jsonl" } } } }));
  const x = io();
  const r = await runSetup({ yes: true }, e, x);
  assert.equal(r.results[0].outcome, "upgraded");
  assert.equal(x.made(), 0);
  assert.deepEqual(x.runs[0], ["claude", "mcp", "remove", "acepaste-ingress", "--scope", "user"]);
  const add = x.runs[1];
  assert.ok(add.includes("INGRESS_SIGNING_PRIVATE_KEY_FILE=/k/old.pem"));
  assert.ok(add.includes("INGRESS_LOG=/l/attacks.jsonl"));
  assert.deepEqual(add.slice(-4), ["--", "/opt/homebrew/bin/npx", "-y", PKG]);
  // already current: nothing runs
  put(join(e.home, ".claude.json"), JSON.stringify({ mcpServers: { "acepaste-ingress": { type: "stdio", command: "/opt/homebrew/bin/npx", args: ["-y", PKG], env: { PATH: "/usr/local/bin:/usr/bin:/bin", INGRESS_SIGNING_PRIVATE_KEY_FILE: "/k/old.pem", INGRESS_SANDBOX: "off", INGRESS_LOG: "/l/attacks.jsonl" } } } }));
  const y = io();
  const r2 = await runSetup({ yes: true }, e, y);
  assert.equal(r2.results[0].outcome, "already set up");
  assert.equal(y.runs.length, 0);
});

test("Codex's config.toml entry is read, inline env or an env table", () => {
  assert.deepEqual(codexTomlEntry(`model = "x"\n[mcp_servers.acepaste-ingress]\ncommand = "npx"\nargs = ["-y", "@acepaste/ingress-mcp@0.15.0"]\nenv = { INGRESS_LOG = "/l/a.jsonl", INGRESS_SANDBOX = "off" }\n\n[mcp_servers.other]\ncommand = "y"\n`),
    { command: "npx", args: ["-y", "@acepaste/ingress-mcp@0.15.0"], env: { INGRESS_LOG: "/l/a.jsonl", INGRESS_SANDBOX: "off" } });
  assert.deepEqual(codexTomlEntry(`[mcp_servers."acepaste-ingress"]\ncommand = "npx" # comment\nargs = ["-y", "@acepaste/ingress-mcp@0.15.0"]\n[mcp_servers."acepaste-ingress".env]\nINGRESS_LOG = "/l/a.jsonl"\n`),
    { command: "npx", args: ["-y", "@acepaste/ingress-mcp@0.15.0"], env: { INGRESS_LOG: "/l/a.jsonl" } });
  assert.equal(codexTomlEntry(`[mcp_servers.other]\ncommand = "y"\n`), undefined);
});
