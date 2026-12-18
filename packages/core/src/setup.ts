/**
 * `ingress setup`: one command that makes a signing key (or reuses the active one), finds the AI apps on this machine
 * that can run MCP servers, and adds Ingress to each of them.
 *
 * Settings files are merged, never replaced: every other key and server is kept, the file as it was is copied to
 * <file>.bak-<time> first, and the new file is written beside it and renamed into place. Claude Code and Codex are set up
 * through their own `mcp add` commands. Nothing is written before the person says yes (or passes --yes); without a
 * terminal to ask in, setup only shows the plan.
 */
import { copyFileSync, existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { spawnSync } from "node:child_process";
import { defaultKeyDir, generateKeyFiles, readKeyring } from "./keys.js";
import { ENGINE_VERSION } from "./types.js";

export const SETUP_USAGE = `usage: ingress setup [--yes] [--dry-run] [--only=app,app] [--no-key] [--json]
  makes a signing key (or reuses your active one), finds the AI apps on this machine that can run MCP servers, and
  adds Ingress to each: Claude Code, Codex, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Zed, Cline.
  Settings files are merged (everything else in them is kept) and backed up to <file>.bak-<time> first.
  --yes        write without asking      --dry-run   show the plan, write nothing
  --only=...   only these apps (claude-code, codex, claude-desktop, cursor, vscode, windsurf, gemini, zed, cline)
  --no-key     leave receipts unsigned (chained only)`;

export type SetupAppId = "claude-code" | "codex" | "claude-desktop" | "cursor" | "vscode" | "windsurf" | "gemini" | "zed" | "cline";
export const SETUP_APP_IDS: SetupAppId[] = ["claude-code", "codex", "claude-desktop", "cursor", "vscode", "windsurf", "gemini", "zed", "cline"];

interface AppBase { id: SetupAppId; name: string; restart: string }
export interface FileApp extends AppBase { kind: "file"; path: string; key: "mcpServers" | "servers" | "context_servers"; stdioType?: boolean }
export interface CommandApp extends AppBase { kind: "command"; bin: "claude" | "codex" }
export type SetupApp = FileApp | CommandApp;

export interface SetupEnv {
  home: string;
  platform: NodeJS.Platform;
  env: NodeJS.ProcessEnv;
  /** is this program on PATH? */
  which: (bin: string) => boolean;
}

export function defaultSetupEnv(): SetupEnv {
  const platform = process.platform;
  return {
    home: homedir(),
    platform,
    env: process.env,
    which: (bin) => spawnSync(platform === "win32" ? "where" : "which", [bin], { stdio: "ignore" }).status === 0,
  };
}

/** where each app keeps its MCP settings on this platform */
function appdata(e: SetupEnv): string { return e.env.APPDATA || join(e.home, "AppData", "Roaming"); }
function vscodeUser(e: SetupEnv): string {
  if (e.platform === "darwin") return join(e.home, "Library", "Application Support", "Code", "User");
  if (e.platform === "win32") return join(appdata(e), "Code", "User");
  return join(e.home, ".config", "Code", "User");
}

export function knownApps(e: SetupEnv): SetupApp[] {
  const claudeDesktopDir = e.platform === "darwin" ? join(e.home, "Library", "Application Support", "Claude")
    : e.platform === "win32" ? join(appdata(e), "Claude") : join(e.home, ".config", "Claude");
  const zedDir = e.platform === "win32" ? join(appdata(e), "Zed") : join(e.home, ".config", "zed");
  return [
    { id: "claude-code", name: "Claude Code", kind: "command", bin: "claude", restart: "start a new Claude Code session" },
    { id: "codex", name: "Codex", kind: "command", bin: "codex", restart: "start a new Codex session" },
    { id: "claude-desktop", name: "Claude Desktop", kind: "file", path: join(claudeDesktopDir, "claude_desktop_config.json"), key: "mcpServers", restart: "quit Claude Desktop fully and reopen it" },
    { id: "cursor", name: "Cursor", kind: "file", path: join(e.home, ".cursor", "mcp.json"), key: "mcpServers", restart: "quit Cursor fully and reopen it" },
    { id: "vscode", name: "VS Code", kind: "file", path: join(vscodeUser(e), "mcp.json"), key: "servers", stdioType: true, restart: "reload the VS Code window" },
    { id: "windsurf", name: "Windsurf", kind: "file", path: join(e.home, ".codeium", "windsurf", "mcp_config.json"), key: "mcpServers", restart: "restart Windsurf" },
    { id: "gemini", name: "Gemini CLI", kind: "file", path: join(e.home, ".gemini", "settings.json"), key: "mcpServers", restart: "start a new Gemini CLI session" },
    { id: "zed", name: "Zed", kind: "file", path: join(zedDir, "settings.json"), key: "context_servers", restart: "restart Zed" },
    { id: "cline", name: "Cline", kind: "file", path: join(vscodeUser(e), "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"), key: "mcpServers", restart: "reload the VS Code window" },
  ];
}

/** an app counts as installed when its command is on PATH, or the folder its settings file lives in exists */
export function detectApps(e: SetupEnv, only?: SetupAppId[]): SetupApp[] {
  return knownApps(e).filter((a) => (!only || only.includes(a.id)) && (a.kind === "command" ? e.which(a.bin) : existsSync(dirname(a.path))));
}

export function ingressEnv(home: string, keyPath: string | undefined): Record<string, string> {
  const env: Record<string, string> = {};
  if (keyPath) env.INGRESS_SIGNING_PRIVATE_KEY_FILE = keyPath;
  env.INGRESS_SANDBOX = "off";
  env.INGRESS_LOG = join(home, ".acepaste-ingress", "acepaste-ingress.jsonl");
  return env;
}

export function mcpPackage(version = ENGINE_VERSION): string { return `@acepaste/ingress-mcp@${version}`; }

export function serverEntry(app: FileApp, env: Record<string, string>, version = ENGINE_VERSION): Record<string, unknown> {
  const base = { command: "npx", args: ["-y", mcpPackage(version)], env };
  return app.stdioType ? { type: "stdio", ...base } : base;
}

/** Drop // and /* *\/ comments and trailing commas outside strings (VS Code, Zed and Gemini settings allow them). */
export function looseJson(s: string): string {
  // one pass over the text, outside strings: `drop` says what to drop (comments first, then trailing commas)
  const pass = (t: string, drop: (t: string, i: number) => number): string => {
    let o = "", i = 0, inStr = false;
    while (i < t.length) {
      const c = t[i];
      if (inStr) {
        o += c;
        if (c === "\\" && i + 1 < t.length) { o += t[i + 1]; i += 2; continue; }
        if (c === '"') inStr = false;
        i++; continue;
      }
      if (c === '"') { inStr = true; o += c; i++; continue; }
      const skip = drop(t, i);
      if (skip > i) { i = skip; continue; }
      o += c; i++;
    }
    return o;
  };
  const noComments = pass(s, (t, i) => {
    if (t[i] === "/" && t[i + 1] === "/") { const e = t.indexOf("\n", i); return e < 0 ? t.length : e; }
    if (t[i] === "/" && t[i + 1] === "*") { const e = t.indexOf("*/", i + 2); return e < 0 ? t.length : e + 2; }
    return i;
  });
  return pass(noComments, (t, i) => {
    if (t[i] !== ",") return i;
    let j = i + 1;
    while (j < t.length && /\s/.test(t[j])) j++;
    return t[j] === "}" || t[j] === "]" ? i + 1 : i;
  });
}

export type FileState = "add" | "replace" | "unchanged" | "unreadable";
export interface FilePlan { app: FileApp; state: FileState; next?: string; commentsDropped?: boolean; reason?: string }

/** What adding Ingress to this settings file would do, and the file's new text. Reads only. */
export function planFile(app: FileApp, entry: Record<string, unknown>): FilePlan {
  let text = "";
  try { text = existsSync(app.path) ? readFileSync(app.path, "utf8") : ""; } catch (e) { return { app, state: "unreadable", reason: `can't read it (${(e as Error).message})` }; }
  let cfg: any = {}, commentsDropped = false;
  if (text.trim()) {
    try { cfg = JSON.parse(text); } catch {
      try { cfg = JSON.parse(looseJson(text)); commentsDropped = true; } catch (e) { return { app, state: "unreadable", reason: `it isn't valid JSON (${(e as Error).message}); add Ingress by hand` }; }
    }
  }
  if (!cfg || typeof cfg !== "object" || Array.isArray(cfg)) return { app, state: "unreadable", reason: "it isn't one { … } block; add Ingress by hand" };
  const block = cfg[app.key];
  if (block !== undefined && (!block || typeof block !== "object" || Array.isArray(block))) return { app, state: "unreadable", reason: `its "${app.key}" isn't a { … } block; add Ingress by hand` };
  const had = block && Object.prototype.hasOwnProperty.call(block, "acepaste-ingress") ? block["acepaste-ingress"] : undefined;
  if (had !== undefined && JSON.stringify(had) === JSON.stringify(entry)) return { app, state: "unchanged" };
  cfg[app.key] = { ...(block ?? {}), "acepaste-ingress": entry };
  return { app, state: had === undefined ? "add" : "replace", next: JSON.stringify(cfg, null, 2) + "\n", commentsDropped };
}

function stamp(d: Date): string { return d.toISOString().replace(/[-:]/g, "").replace("T", "-").slice(0, 15); }

/** Write a planned file: back up the old one, write the new one beside it, rename into place. Returns the backup path. */
export function applyFile(p: FilePlan, now = new Date()): string | undefined {
  if (!p.next) return undefined;
  const path = p.app.path;
  mkdirSync(dirname(path), { recursive: true });
  let backup: string | undefined, mode: number | undefined;
  if (existsSync(path)) {
    backup = `${path}.bak-${stamp(now)}`;
    let n = 1;
    while (existsSync(backup)) backup = `${path}.bak-${stamp(now)}-${n++}`;
    copyFileSync(path, backup);
    try { mode = statSync(path).mode & 0o777; } catch { /* keep the default */ }
  }
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, p.next, mode !== undefined ? { mode } : undefined);
  renameSync(tmp, path);
  return backup;
}

/** Arguments for `claude mcp add` / `codex mcp add`, and for removing an older entry first. */
export function commandArgs(app: CommandApp, env: Record<string, string>, platform: NodeJS.Platform, version = ENGINE_VERSION): { add: string[]; remove: string[] } {
  const pairs = Object.entries(env).map(([k, v]) => `${k}=${v}`);
  if (app.bin === "claude") {
    return {
      add: ["mcp", "add", "acepaste-ingress", "--scope", "user", ...pairs.flatMap((p) => ["-e", p]), "--", ...(platform === "win32" ? ["cmd", "/c"] : []), "npx", "-y", mcpPackage(version)],
      remove: ["mcp", "remove", "acepaste-ingress", "--scope", "user"],
    };
  }
  return {
    add: ["mcp", "add", "acepaste-ingress", ...pairs.flatMap((p) => ["--env", p]), "--", "npx", "-y", mcpPackage(version)],
    remove: ["mcp", "remove", "acepaste-ingress"],
  };
}

export type Runner = (bin: string, args: string[]) => { status: number | null; stderr: string };
export function defaultRunner(platform: NodeJS.Platform = process.platform): Runner {
  // .cmd shims on Windows need a shell; quote each argument for it
  const q = (a: string) => /[\s"&|<>^]/.test(a) ? `"${a.replace(/"/g, '""')}"` : a;
  return (bin, a) => {
    const r = platform === "win32"
      ? spawnSync([bin, ...a.map(q)].join(" "), { shell: true, encoding: "utf8" })
      : spawnSync(bin, a, { encoding: "utf8" });
    return { status: r.status, stderr: (r.stderr || (r.error ? String(r.error.message) : "")).toString() };
  };
}

/** the active signing key's private file in the default key folder, if there is one */
export function activeKeyPath(env: NodeJS.ProcessEnv = process.env): string | undefined {
  const dir = defaultKeyDir(env);
  const ring = join(dir, "keyring.json");
  if (!existsSync(ring)) return undefined;
  try {
    const kid = readKeyring(ring).active;
    const p = kid ? join(dir, `signing-${kid}.key`) : undefined;
    return p && existsSync(p) ? p : undefined;
  } catch { return undefined; }
}

export interface SetupOptions { yes?: boolean; dryRun?: boolean; only?: SetupAppId[]; noKey?: boolean; json?: boolean }

export function parseSetupArgs(a: string[]): SetupOptions & { help?: boolean; error?: string } {
  const o: SetupOptions & { help?: boolean; error?: string } = {};
  for (const x of a) {
    if (x === "--yes" || x === "-y") o.yes = true;
    else if (x === "--dry-run") o.dryRun = true;
    else if (x === "--no-key") o.noKey = true;
    else if (x === "--json") o.json = true;
    else if (x === "--help" || x === "-h") o.help = true;
    else if (x.startsWith("--only=")) {
      const ids = x.slice(7).split(",").map((s) => s.trim()).filter(Boolean);
      const bad = ids.filter((i) => !SETUP_APP_IDS.includes(i as SetupAppId));
      if (bad.length) o.error = `unknown app: ${bad.join(", ")}`;
      o.only = ids as SetupAppId[];
    } else o.error = `unknown option: ${x}`;
  }
  return o;
}

export interface SetupResult { app: SetupAppId; name: string; where: string; outcome: "added" | "replaced" | "already set up" | "skipped" | "failed"; detail?: string; backup?: string; restart: string }

export interface SetupIo {
  log: (line: string) => void;
  /** ask a yes/no question; absent when there is no terminal to ask in */
  ask?: (question: string) => Promise<boolean>;
  run: Runner;
  /** the active signing key, if there is one */
  existingKey: () => string | undefined;
  /** make a new signing key and return its private file */
  makeKey: () => string;
  now?: () => Date;
}

export interface SetupOutcome { exitCode: number; wrote: boolean; keyPath?: string; results: SetupResult[] }

const STATE_WORD: Record<FileState, string> = { add: "add Ingress", replace: "replace your acepaste-ingress entry", unchanged: "already set up", unreadable: "skip" };

export async function runSetup(o: SetupOptions, e: SetupEnv, io: SetupIo): Promise<SetupOutcome> {
  const log = io.log;
  const apps = detectApps(e, o.only);
  if (!apps.length) {
    log(o.only ? `None of these apps was found on this machine: ${o.only.join(", ")}.` : "No AI app that can run MCP servers was found on this machine (looked for Claude Code, Codex, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Zed and Cline).");
    log("For another app, the setup builder at https://acepaste.xyz/ingress/#install writes its settings for you.");
    return { exitCode: 1, wrote: false, results: [] };
  }
  const existing = o.noKey ? undefined : io.existingKey();
  log(o.noKey ? "Signing key: none (--no-key): receipts will be chained but not signed."
    : existing ? `Signing key: ${existing} (your active key)`
    : `Signing key: a new one, made in ${defaultKeyDir(e.env)}`);
  // the plan as it stands with the key that will be used (a new key changes every entry, so those are all "add" or "replace")
  const planEnv = ingressEnv(e.home, o.noKey ? undefined : existing ?? join(defaultKeyDir(e.env), "signing-new.key"));
  log("");
  log("Ingress will be added to:");
  for (const a of apps) {
    if (a.kind === "command") { log(`  ${a.name.padEnd(15)} with \`${a.bin} mcp add\``); continue; }
    const p = planFile(a, serverEntry(a, planEnv));
    log(`  ${a.name.padEnd(15)} ${a.path}  (${STATE_WORD[p.state]}${p.state === "unreadable" ? `: ${p.reason}` : ""}${p.commentsDropped ? "; its comments are kept only in the backup" : ""})`);
  }
  log("");
  if (o.dryRun) { log("Dry run: nothing was written."); return { exitCode: 0, wrote: false, results: [] }; }
  if (!o.yes) {
    if (!io.ask) { log("Nothing was written. Run `ingress setup --yes` to write these, or run it in a terminal to be asked."); return { exitCode: 0, wrote: false, results: [] }; }
    if (!(await io.ask("Go ahead? [y/N] "))) { log("Nothing was written."); return { exitCode: 0, wrote: false, results: [] }; }
  }

  const keyPath = o.noKey ? undefined : existing ?? io.makeKey();
  if (keyPath && !existing) log(`Made a signing key: ${keyPath}`);
  const env = ingressEnv(e.home, keyPath);
  const results: SetupResult[] = [];
  for (const a of apps) {
    if (a.kind === "command") {
      const c = commandArgs(a, env, e.platform);
      io.run(a.bin, c.remove);
      const r = io.run(a.bin, c.add);
      results.push(r.status === 0
        ? { app: a.id, name: a.name, where: `${a.bin} mcp add`, outcome: "added", restart: a.restart }
        : { app: a.id, name: a.name, where: `${a.bin} mcp add`, outcome: "failed", detail: r.stderr.trim().split("\n")[0] || `exit ${r.status}`, restart: a.restart });
      continue;
    }
    const p = planFile(a, serverEntry(a, env));
    if (p.state === "unreadable") { results.push({ app: a.id, name: a.name, where: a.path, outcome: "skipped", detail: p.reason, restart: a.restart }); continue; }
    if (p.state === "unchanged") { results.push({ app: a.id, name: a.name, where: a.path, outcome: "already set up", restart: a.restart }); continue; }
    try {
      const backup = applyFile(p, io.now?.());
      results.push({ app: a.id, name: a.name, where: a.path, outcome: p.state === "add" ? "added" : "replaced", backup, detail: p.commentsDropped ? "its comments are kept only in the backup" : undefined, restart: a.restart });
    } catch (err) {
      results.push({ app: a.id, name: a.name, where: a.path, outcome: "failed", detail: (err as Error).message, restart: a.restart });
    }
  }
  log("");
  for (const r of results) {
    log(`  ${r.outcome === "failed" ? "FAILED " : r.outcome === "skipped" ? "skipped" : "ok     "} ${r.name}: ${r.outcome}${r.detail ? ` (${r.detail})` : ""}${r.backup ? `; the old file is at ${r.backup}` : ""}`);
  }
  const done = results.filter((r) => r.outcome === "added" || r.outcome === "replaced" || r.outcome === "already set up");
  if (done.length) {
    log("");
    log("Next:");
    for (const r of done) log(`  ${r.name}: ${r.restart}.`);
    log("  Then ask your agent: \"run ingress_status\".");
  }
  return { exitCode: results.some((r) => r.outcome === "failed") ? 1 : 0, wrote: true, keyPath, results };
}
