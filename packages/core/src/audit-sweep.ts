/**
 * Project sweep for the environment audit (0.14, owner's advisory A11).
 *
 * The rest of the audit reads fixed paths in the home folder. Agents also load files from the project they work
 * in: `.mcp.json`, `.claude/settings.json`, `CLAUDE.md`, `AGENTS.md`, `.env`. A server, hook or base-URL override
 * planted in one of those runs as surely as one in the home folder. So the audit walks the home folder for them.
 *
 * It walks with `find`, never Spotlight (`mdfind`). Spotlight does not index `~/Developer` (Xcode excludes it), and
 * that is where code lives: an earlier sweep that relied on Spotlight missed every project there. On Windows, where
 * there is no `find`, the folders are walked in-process.
 */

import { execFile } from "node:child_process";
import { readdirSync } from "node:fs";
import { join, sep } from "node:path";

/** folders never descended into: system and app data, package caches, dependency trees, media libraries */
export const SWEEP_PRUNE = [
  "Library", "node_modules", ".git", ".hg", ".svn", ".Trash", ".cache", ".npm", ".pnpm-store", ".yarn", ".cargo", ".rustup",
  ".venv", "venv", "__pycache__", ".tox", ".gradle", ".m2", ".docker", ".colima", ".orbstack", "Pictures", "Movies", "Music",
  "Applications", "Photos Library.photoslibrary", "go", ".local", ".nvm", ".pyenv", ".rbenv", "Pods", "DerivedData", ".next", "dist", "build",
];

/** file names an agent reads from a project, wherever they are */
export const SWEEP_NAMES = [".mcp.json", "CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "GEMINI.md", ".cursorrules", ".windsurfrules", ".env", ".envrc"];
/** files that count only inside a given folder (folder/name) */
export const SWEEP_IN_FOLDER: Array<[string, string]> = [
  [".claude", "settings.json"], [".claude", "settings.local.json"], [".cursor", "mcp.json"], [".vscode", "mcp.json"], [".gemini", "settings.json"],
];

export const SWEEP_MAX_DEPTH = 6;
export const SWEEP_MAX_FILES = 5000;
export const SWEEP_TIMEOUT_MS = 60_000;

export interface SweepResult { paths: string[]; partial: boolean; method: "find" | "walk"; note?: string }

/** the `find` arguments for one root: prune the noisy folders, print the agent files */
export function findArgs(root: string, maxDepth = SWEEP_MAX_DEPTH): string[] {
  const prune: string[] = [];
  SWEEP_PRUNE.forEach((n, i) => prune.push(...(i ? ["-o"] : []), "-name", n));
  const want: string[] = [];
  SWEEP_NAMES.forEach((n, i) => want.push(...(i ? ["-o"] : []), "-name", n));
  for (const [dir, name] of SWEEP_IN_FOLDER) want.push("-o", "-path", `*/${dir}/${name}`);
  // -L is not given: a link is not followed, so a link to / or to a network share cannot make the walk endless
  return [root, "-maxdepth", String(maxDepth), "(", "-type", "d", "(", ...prune, ")", ")", "-prune", "-o", "-type", "f", "(", ...want, ")", "-print"];
}

/** keep a path only if it is one of the agent files (find's -path is a glob; this is the same test, exact) */
export function isSweepTarget(path: string): boolean {
  const parts = path.split(/[\\/]/);
  const name = parts[parts.length - 1], dir = parts[parts.length - 2];
  return SWEEP_NAMES.includes(name) || SWEEP_IN_FOLDER.some(([d, n]) => d === dir && n === name);
}

export type FindRunner = (args: string[], timeoutMs: number) => Promise<{ out: string; timedOut: boolean } | undefined>;

const defaultFind: FindRunner = (args, timeoutMs) => new Promise((res) => {
  execFile("/usr/bin/find", args, { timeout: timeoutMs, maxBuffer: 32 * 1024 * 1024 }, (err, out) => {
    // find exits 1 when some folders cannot be read (permission denied); what it printed still counts
    if (err && !out && (err as NodeJS.ErrnoException).code === "ENOENT") return res(undefined);
    res({ out: String(out ?? ""), timedOut: !!(err as { killed?: boolean } | null)?.killed });
  });
});

function walk(root: string, depth: number, out: string[], limit: number): void {
  if (depth < 0 || out.length >= limit) return;
  let entries: import("node:fs").Dirent[];
  try { entries = readdirSync(root, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    if (out.length >= limit) return;
    const p = join(root, e.name);
    if (e.isDirectory()) { if (!SWEEP_PRUNE.includes(e.name)) walk(p, depth - 1, out, limit); }
    else if (e.isFile() && isSweepTarget(p)) out.push(p);
  }
}

/** every agent file under the roots, found with `find` (or a walk where there is none) */
export async function sweepProjects(roots: string[], o: { os?: string; find?: FindRunner; maxDepth?: number; maxFiles?: number; timeoutMs?: number } = {}): Promise<SweepResult> {
  const maxFiles = o.maxFiles ?? SWEEP_MAX_FILES, maxDepth = o.maxDepth ?? SWEEP_MAX_DEPTH;
  if ((o.os ?? process.platform) === "win32" && !o.find) {
    const out: string[] = [];
    for (const r of roots) walk(r, maxDepth, out, maxFiles);
    return { paths: out, partial: out.length >= maxFiles, method: "walk", note: out.length >= maxFiles ? `stopped at ${maxFiles} files` : undefined };
  }
  const run = o.find ?? defaultFind;
  const paths = new Set<string>();
  let partial = false;
  const notes: string[] = [];
  for (const r of roots) {
    const res = await run(findArgs(r, maxDepth), o.timeoutMs ?? SWEEP_TIMEOUT_MS);
    if (!res) return { paths: [], partial: true, method: "find", note: "find is not available" };
    if (res.timedOut) { partial = true; notes.push(`${r}: stopped after ${Math.round((o.timeoutMs ?? SWEEP_TIMEOUT_MS) / 1000)} s`); }
    for (const line of res.out.split("\n")) {
      const p = line.trim();
      if (p && isSweepTarget(p)) paths.add(p);
      if (paths.size >= maxFiles) { partial = true; notes.push(`stopped at ${maxFiles} files`); break; }
    }
    if (paths.size >= maxFiles) break;
  }
  return { paths: [...paths].sort(), partial, method: "find", note: notes.length ? notes.join("; ") : undefined };
}

/** what kind of agent file a path is, for the audit's classifiers */
export function sweepKind(path: string): "mcp-config" | "settings" | "instructions" | "env" {
  const parts = path.split(/[\\/]/);
  const name = parts[parts.length - 1], dir = parts[parts.length - 2];
  if (name === ".env" || name === ".envrc") return "env";
  if (name === ".mcp.json" || name === "mcp.json") return "mcp-config";
  if (name.endsWith(".json") && (dir === ".claude" || dir === ".gemini")) return "settings";
  return "instructions";
}

/** the folder that holds a path, for short report lines */
export function projectOf(path: string, home: string): string {
  const rel = path.startsWith(home + sep) ? "~" + path.slice(home.length) : path;
  return rel;
}
