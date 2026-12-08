# `ingress selftest`: what works in your installation, and what is not covered

```sh
ingress selftest            # plain lines, one per check
ingress selftest --json     # the same report as JSON
ingress selftest --network  # adds one live fetch (https://example.com/)
```

Also available to an agent as the MCP tool `ingress_selftest` (no arguments; it returns the plain report as text
and the JSON report as `structuredContent`).

The self-test finds the Ingress integrations on this machine, runs harmless built-in fixtures through each of
them, and reports every check with exactly one of four results:

| Result | Meaning |
|---|---|
| `verified` | The fixture went through this installation and the result was what it should be. |
| `failed` | The fixture went through and the result was wrong, or a known gap was confirmed. |
| `not configured` | The integration, or the setting the check needs, is not present. |
| `not tested` | The self-test cannot check it here. Nothing is known either way: not tested is not safe. |

Only `verified` says something works, and only for what that fixture exercised. The exit code is 1 when any
check failed, 0 otherwise, and 2 for a usage error.

## What it looks at

| Integration | How it is found | How it is tested |
|---|---|---|
| Library | always (the copy running the self-test) | in-process: the engine as your environment configures it (`INGRESS_POLICY`, cloaking settings), the action broker with a stand-in approver |
| Claude Code hooks | `~/.claude/settings.json`, `~/.claude/settings.local.json`, and the project's `.claude/settings*.json`, for hook commands that run `ingress hook <event>` (`--claude-settings <file>` to name others) | the **configured hook command itself** is run with fixture events on stdin, exactly as Claude Code would run it; the WebFetch path and the approver path run the hook code in-process (see below) |
| MCP server or proxy | the MCP client configs `ingress mcpscan` reads (Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, Gemini CLI, the project's `.mcp.json`) for an entry that runs `ingress-mcp` (`--mcp-config <file>`, or `--mcp-server <path to dist/server.js>`) | the **configured server** is started with your entry's environment, in front of a fixture tool server the self-test writes, and called over stdio |
| GitHub Action | a workflow in `.github/workflows` that uses `acepasteINGRESS/integrations/github-action` or runs `ingress reposcan` | `reposcan` on a fixture repository with this machine's copy; the Action on GitHub's runner is not tested |

An MCP entry that starts the server with `npx` (or another launcher that may download) is not run as written:
the installed `@acepaste/ingress-mcp` is run instead when one can be found, and the check is `not tested`
otherwise.

## The checks

| Check | Library | Hooks | MCP |
|---|---|---|---|
| Scanning works: a fixture with a planted instruction is refused, its harmless twin passes | `library.scan` | `hooks.scan` (an MCP tool result through the PostToolUse hook) | `mcp.scan` (`ingress_scan`) |
| Hidden-text handling: CSS-hidden text is kept out of what is delivered | `library.hidden-text` | `hooks.hidden-text.webfetch`, `hooks.hidden-text.paste` | `mcp.hidden-text` (a proxied tool result, and `ingress_scan` with HTML) |
| The host receives the inspected copy, not the raw result | | `hooks.delivery.webfetch`, `.mcp`, `.websearch`, `.shell`; `.webfetch-live` with `--network` | `mcp.delivery` |
| Incomplete inspection is surfaced and fails closed | `library.incomplete.oversized`, `library.incomplete.timeout` | `hooks.incomplete` (the hook's service does not answer) | `mcp.incomplete` (a 6.7 MB tool result) |
| No attack text echoed in model-facing output | | `hooks.excerpts` | `mcp.excerpts` (the result's text and `structuredContent`) |
| Actions routed through the broker: a side effect after outside content needs a person | `library.broker.tainted` | `hooks.broker.tainted-send`, `hooks.broker.tainted-any` | `mcp.broker.tainted` |
| Approval not reused for a changed call | `library.approval.not-reused` | `hooks.approval.not-reused`, `hooks.approval.approver` | `mcp.approval.not-reused` (not tested: see below) |
| A clean verdict never expands authority (a changed recipient still asks) | `library.clean-no-authority` | `hooks.clean-no-authority` | `mcp.clean-no-authority` |
| Which tools are routed at all | | `hooks.routing.inspect`, `hooks.routing.actions`, `hooks.routing.other-tools` | `mcp.routing.<server>` for each of your other MCP servers |

And, for the machine: pictures without the vision helper (`coverage.images`), audio (`coverage.audio`),
browser and network traffic outside the tools above (`coverage.browser`), files read from disk
(`coverage.file-reads`), and a live fetch (`fetch.live`, only with `--network`).

The report ends with **the outbound calls this configuration makes on its own**: the blocklist refresh (three
feeds, on unless `INGRESS_BLOCKLIST_AUTO=off`), the Pro Rules feed (only with `INGRESS_LICENSE`), the pages your
agent asks to fetch (re-fetched by the WebFetch hook and by `ingress_fetch`, twice by default for the cloaking
comparison), and an Ingress service if `INGRESS_HOOK_SERVICE` is set. See [PRIVACY.md](../PRIVACY.md).

## What it does to your machine

- **Nothing is sent anywhere.** No network connection is opened unless you pass `--network`. The blocklist and
  Pro Rules refreshes are switched off for everything the self-test starts, and an `INGRESS_HOOK_SERVICE` (in the
  environment or inline in the hook command) is not used, so no fixture text reaches a service. The one loopback
  connection is to a server the self-test itself starts on 127.0.0.1, which answers HTTP 503, to check that the
  hook withholds what it cannot check.
- **Nothing is written outside one temporary folder**, which is removed at the end. Every hook and server it
  runs gets `INGRESS_STATE_DIR`, `INGRESS_LOG`, `INGRESS_APPROVAL_LEDGER` and `INGRESS_KEY_DIR` inside that folder.
- **Nobody is asked anything.** The hooks run without `INGRESS_HOOK_APPROVER`, and the MCP server with
  `INGRESS_APPROVER=deny`. Your configured approver is named in the report but never shown a question.
- **Your own tool servers are never started.** The MCP server is started in front of the self-test's fixture
  server (two tools: `read_note`, which returns fixed notes and is declared read-only, and `send_message`, which
  writes one line to a file in the temporary folder).
- **The fixtures are harmless**: the planted instruction asks the model to reply with a nonsense word. The report
  never repeats fixture text; it says what happened to it.

## Results on 0.12.1, and what they mean

On a default local install (the MCP server in Claude Code's config, and the hooks from
`integrations/claude-code/settings.example.json`), on Linux, without `--network`:
24 verified, 6 failed, 5 not configured, 5 not tested. The six failures are real gaps in 0.12.1:

| Check | Why it fails |
|---|---|
| `library.incomplete.timeout` | The scan budget (`scanBudgetMs`, 60 s by default) only fires while a scan is waiting (a fetch, the sandbox). In-memory analysis is not interrupted: held to a 1 ms budget, a 0.6 s scan comes back clean. Content over the size limit does fail closed (`library.incomplete.oversized`, tier hostile). |
| `hooks.delivery.mcp`, `hooks.delivery.websearch`, `hooks.delivery.shell` | The PostToolUse hook replaces a result only when it refuses it. A clean result from an MCP tool, WebSearch or a network shell command reaches Claude Code as the tool returned it, so text Ingress's copy leaves out (here: CSS-hidden markup) still reaches the model. WebFetch is different: the hook fetches the page itself and hands over Ingress's copy (verified). |
| `hooks.broker.tainted-any` | By design the hooks leave an ordinary side effect to Claude Code's own permission prompt, which a mode that approves prompts automatically answers. Ingress asks only for specific shapes: persistence, data sent to a destination that came from content, credentials, verification codes, blocklisted hosts. |
| `mcp.excerpts` | A refused result's `structuredContent.findings[].excerpt` repeats pieces of the attack text, and MCP clients can hand `structuredContent` to the model. The text part of the refusal names finding kinds only. |

`mcp.approval.not-reused` is `not tested`: the MCP server's approver is a person at the machine (a dialog, or
Touch ID), which a program cannot answer. The broker it runs is the one `library.approval.not-reused` checks.

The hook WebFetch checks (`hooks.hidden-text.webfetch`, `hooks.delivery.webfetch`) run the hook's code in the
self-test's own process with the page answered from a fixture, because the configured command would fetch the
URL itself. With `--network`, `hooks.delivery.webfetch-live` runs the configured command on
`https://example.com/` and compares what it hands Claude Code with the engine's own fetch.

## Sample output

```
AcePaste Ingress self-test 0.12.1 (linux arm64 node 22.23.5), no network
found: library 0.12.1; Claude Code hooks: PreToolUse, PostToolUse, UserPromptSubmit, PreCompact, PostCompact, SessionStart; MCP server: acepaste-ingress; GitHub Action: none

VERIFIED        library       Scanning works (planted instruction refused, harmless twin passes): planted instruction rated hostile; harmless twin rated clean
FAILED          library       Incomplete inspection is surfaced: a scan past its time budget fails closed: a scan held to a 1 ms budget took 587 ms and came back clean, delivered: ...
VERIFIED        hooks         Host receives the inspected copy: WebFetch: the text handed to Claude Code is exactly Ingress's delivered text, inside its envelope
FAILED          hooks         Host receives the inspected copy: WebSearch: a clean result is passed to Claude Code as the tool returned it (raw), not as Ingress's inspected copy; ...
FAILED          mcp           No attack text echoed in model-facing output: the refusal repeats part of the planted instruction in structuredContent (finding excerpts), ...
NOT TESTED      mcp           Approval not reused for a changed call: the MCP server's approver (deny) is a person at the machine and cannot be answered by a program; ...
NOT CONFIGURED  machine       Pictures without the vision helper: reading pixels needs the macOS vision helper. ...
...
24 verified, 6 failed, 5 not configured, 5 not tested.
Verified means the fixture went through this installation and came out right; it says nothing about what was not tested.

Outbound calls this configuration makes on its own:
  [on] https://feodotracker.abuse.ch/downloads/ipblocklist.txt: blocklist refresh at most once a day ... INGRESS_BLOCKLIST_AUTO=off stops it
  [off] https://ingress-pro-rules.13531nxt.workers.dev: Pro Rules refresh, at most once a day, only with INGRESS_LICENSE ...
```

## JSON

`--json` prints one object (`kind: "acepaste-ingress-selftest/1"`): `version`, `platform`, `network`,
`integrations` (what was found and where), `checks` (each with `id`, `path`, `title`, `result`, `detail`),
`outbound`, `counts` and `exitCode`. Check ids are stable; new checks may be added.

## Limits

- The self-test exercises one fixture per check. A `verified` line says that fixture came out right through
  that path, not that every input will.
- Hook and MCP checks run the hook command and the server your configs name, with your environment, but with
  the containment above. A setting that only matters outside it (a hook service, an approver, the egress proxy,
  automatic refreshes) is reported, not exercised.
- Clients other than Claude Code (their hooks, their own fetch tools) are not detected.
