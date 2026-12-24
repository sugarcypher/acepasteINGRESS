import { homedir, platform } from "node:os";
import { join } from "node:path";

/** where MCP clients keep their server lists (label, path); shared by the audit and `ingress mcpscan` */
export function mcpConfigLocations(home: string = homedir(), os: string = platform()): Array<[string, string]> {
  return [
    ["Claude Desktop", os === "darwin" ? join(home, "Library/Application Support/Claude/claude_desktop_config.json") : join(home, ".config/Claude/claude_desktop_config.json")],
    ["Claude Code", join(home, ".claude.json")], ["Claude Code settings", join(home, ".claude/settings.json")],
    ["Cursor", join(home, ".cursor/mcp.json")], ["Windsurf", join(home, ".codeium/windsurf/mcp_config.json")],
    ["VS Code", os === "darwin" ? join(home, "Library/Application Support/Code/User/mcp.json") : join(home, ".config/Code/User/mcp.json")],
    ["Gemini CLI", join(home, ".gemini/settings.json")],
  ];
}
