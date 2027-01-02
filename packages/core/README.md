<p align="center"><img src="https://acepaste.xyz/ingress/logo/ingress-logo-512.png" alt="AcePaste Ingress logo" width="160" height="160"></p>

# @acepaste/ingress

**Checks what your AI agent reads for hidden instructions before it reads it.** A local gate in front of your agent's web fetch: it compares what a person would see with what the model would receive, refuses or holds pages that hide instructions from people, and keeps a hash-chained receipt for every decision (signed when you configure a key). Runs on your machine or your own server, no telemetry. It catches many hidden injections, not all: see [Results and limits](https://github.com/sugarcypher/acepasteINGRESS/blob/main/README.md#results-and-limits).

![Ingress refusing a page with white-on-white instructions, then passing a clean page](https://raw.githubusercontent.com/sugarcypher/acepasteINGRESS/main/docs/demo/ingress-demo.gif)

**What it is, in plain words:** prompt injection is when someone plants instructions in what an AI agent reads (a web page, a file, an MCP tool description) and hopes the agent treats them as orders. The worst versions are hidden from people: white-on-white text, off-screen text, HTML comments, invisible Unicode. Ingress is built to catch what people can't see; it still misses many plainly visible injections, and some hidden techniques too. Use it alongside model-side defenses and least-privilege tools. For people who build or run AI agents and MCP tools.

- **Checks web pages for hidden instructions:** invisible Unicode, CSS-hidden or same-colour text, payloads in attributes, comments, SVG or `srcdoc`, and pages that serve agents different content by user agent (not cloaking by IP address, TLS fingerprint, timing or JavaScript). `ingress https://acepaste.xyz/ingress/try/hidden.html`
- **Shows you what your agent sees:** `ingress show` writes one HTML page with what a person sees beside what the agent receives, hidden text highlighted. `ingress show https://acepaste.xyz/ingress/try/hidden.html --open`
- **Checks files and knowledge bases:** `ingress filescan` finds hidden text in PDFs, Word, Excel, PowerPoint and images; `ingress corpusscan` checks a whole RAG folder and moves hostile files aside. `ingress corpusscan ./docs --quarantine ./held`
- **Checks your MCP servers:** `ingress mcpscan` finds poisoned tool descriptions, look-alike tool names and tools that changed since you pinned them. `ingress mcpscan --connect`
- **Gates repos for coding agents:** `ingress reposcan` and a GitHub Action flag Trojan Source Unicode, instructions hidden in markdown, poisoned AGENTS.md files and risky install scripts. `ingress reposcan --diff origin/main`
- **Catches data leaving in links and images:** `ingress outcheck` reads a model's reply for data hidden in image URLs, links and subdomains before it is rendered; the action broker does the same for tool calls. `ingress outcheck --safe < reply.md`
- **Checks packages before install:** `ingress pkgcheck` catches made-up package names, lookalikes of popular ones and brand-new packages with install scripts. `ingress pkgcheck npm left-pad`
- **Checks your own APIs:** `ingress apiscan` looks for exposed files, open CORS, missing auth, leaked keys and responses an agent would obey, with safe read-only requests. `ingress apiscan https://api.example.com`
- **Keeps a receipt for every verdict, and asks a person before risky actions:** hash-chained receipts, signed with ECDSA P-256 when a key is set, record what your agent read and what Ingress decided (deleting the newest receipts shows only against an anchor from `ingress anchor` that you keep off the machine; receipts after your newest anchor are not covered); once outside content is read, side-effecting tool calls routed through the broker need human approval.
- **Quarantines sources:** block a host and see everything it already delivered.
- **Runs on your machine:** MCP server, CLI and library, or an HTTP service you host yourself. No telemetry, but not offline: it contacts the sites you fetch, refreshes public blocklists daily, and `pkgcheck` looks up npm and PyPI ([PRIVACY.md](https://github.com/sugarcypher/acepasteINGRESS/blob/main/PRIVACY.md) lists every contact).

Every command runs as `npx -y @acepaste/ingress@latest <command>`, or as `ingress <command>` after `npm install -g @acepaste/ingress`.


## Results and limits

On SEALED-3, a set no version of Ingress had seen before it was scored, Ingress 0.18.0 caught 78.7% of truly hidden attacks (558/709) and 61.5% of all attacks, with false alarms on 5.3% of benign items, all of them web pages. Counting hidden text it removes from what the agent receives without raising an alarm, 98.4% of truly hidden attacks never reach the agent. 0.18.2 has not been scored on that set. On the Hidden Injection Bench's held-out split, 0.18.2 raises an alarm on 93.0% of truly hidden attacks with 0 false alarms, down from 97.4% in 0.18.0, and keeps all of them from the agent; Ingress was tuned on that split, so read it as an upper bound. The same author wrote the attack sets and Ingress; SEALED-3's benign half and its perception check were written independently ([docs/SEALED-3.md](https://github.com/sugarcypher/acepasteINGRESS/blob/main/docs/SEALED-3.md)).

It still misses many plainly visible injections: 0.16.1 refuses 67.0% of BIPIA's held-out attacks (instructions in plain sight in emails and other text), and a reworded attack can still get past it. By default the scan is rules plus a small local text classifier, with no large language model, which keeps it deterministic and private, but it does not understand meaning. With its browser sandbox off, it also misses text that scripts add after the page loads, which matters on the modern web, where many pages are built in the browser, and instructions in MCP tool parameter descriptions. Ingress and its action broker only cover calls routed through them; if your agent also has a raw fetch or a shell, it can go around them. Use it alongside model-side defenses and least-privilege tools. Details: [docs/HIB-RESULTS-0.18.0.md](https://github.com/sugarcypher/acepasteINGRESS/blob/main/docs/HIB-RESULTS-0.18.0.md).

---

The AcePaste Ingress engine: a security gate between internet content and AI ingestion. Anything a model would receive that a human looking at the same source would not see is suspect by default.

```ts
import { IngressEngine } from "@acepaste/ingress";
const ingress = new IngressEngine({ signingKey: process.env.INGRESS_SIGNING_KEY });
const r = await ingress.fetch("https://acepaste.xyz/ingress/try/clean.html");   // or ingress.scan(text)
model.push(r.envelope);   // clean text in a provenance envelope, or a refusal with the reason
```

Verdicts: `clean` (delivered with a receipt, signed when a key is set), `suspect` (refused, human-overridable), `hostile` (refused, not overridable). Passes: acquire, policy, visibility, character (the production AcePaste invisible alphabet), script and supply-chain (underlight lineage), sandbox (optional headless Chromium), meaning, plugins.

CLI: `npx -y @acepaste/ingress@0.18.2 https://acepaste.xyz/ingress/try/hidden.html` or `ingress --text < page.html`.

## MCP scan

`ingress mcpscan [--config file] [--connect] [--url URL [--header "Name: value"]] [--json]` checks the MCP servers
in your AI apps' config files (Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, Gemini CLI, `./.mcp.json`).
Without `--connect` it reads only the configs: download-and-run launch commands, unpinned `npx`/`uvx` packages,
credentials written into the file (names only) and plain-http servers. With `--connect` it starts each server
(this runs the server's code), lists its tools, prompts and resources, and shuts it down; no tool is ever called.
A started server does not get your environment: `${VAR}` references in its config's `env` are left empty (the scan
notes which), unless you list the names in `INGRESS_MCPSCAN_PASS_ENV` (`INGRESS_*` names are never passed). Every description is scanned for hidden instructions, invisible characters, orders aimed at the model, orders about
another server's tools, and look-alike tool names. Each server's tool list is pinned by fingerprint in the Ingress
state directory; later scans show tools added, removed or changed, with the old and new text. `ingress mcpscan pin
--connect` accepts the current tools. Exit code 1 when any finding is high. In code: `mcpscan(options)`.

## API scan

`ingress apiscan <base-url> [--spec openapi.json|url] [--auth-header "Name: value"] [--burst] [--json] [--max-requests N]`
checks an HTTP API you own, or are authorized to test, for common mistakes: plain HTTP, missing security headers,
open CORS, routes that answer without auth (from a JSON OpenAPI spec), exposed files such as `.env` and `.git`,
stack traces, version headers, leaked credentials, missing rate limits (only with `--burst`), and responses an AI
agent would read as instructions. It sends only GET, HEAD and OPTIONS requests, no bodies and no attack payloads,
about 60 at most, to the URL you give. Exit code 1 when any finding is high. In code: `apiscan(url, options)`.
YAML specs are not read; convert them to JSON.

## See what your agent sees

`ingress show <url|file> [--out report.html] [--open]` writes one static HTML page with what a person sees beside
what your AI agent receives. Hidden text is highlighted in place by kind (CSS, colour match, invisible Unicode,
comments and attributes, text served only to AI fetchers), with the verdict, the findings linked to their
highlights, the bots-versus-browsers comparison and the receipt digest. No scripts or remote content; everything
from the page is escaped. `ingress show --term <url|file>` prints the same in the terminal with hidden spans in red
brackets. In code: `show()`, `renderShowHtml()`, `renderShowTerm()`.

## The local page

`ingress ui [--port=N] [--no-open] [--policy=file]` opens a page in your browser with four screens.
- **Status:** whether the local service, the stop switch and the egress proxy are running, which version is
  installed, which engine issued the latest verdict, and counts for the last 7 days.
- **Verdicts:** recent verdicts, each with its reasons.
- **Held:** suspect verdicts withheld from the agent, each with the `ingress approve` command that releases it.
- **Settings:** the stricter policy settings, such as `trackingHostile`.

It reads the files the local service and hooks write (`~/.acepaste-ingress/receipts.jsonl` and `attacks.jsonl`).
It listens on 127.0.0.1 only. The link it prints works once, in one browser.

From the page you can only tighten protection:
- stop every agent action;
- refuse a host;
- move a setting to its stricter value.

Loosening has no button on the page:
- resume with `ingress resume`, typed in a terminal;
- release a held item with `ingress approve`, which needs the approval key;
- turn a setting off by editing the policy file.

## Repo scan

`ingress reposcan [dir] [--diff <git-ref>] [--json] [--sarif <file>|-]` checks a repository before a coding
agent reads it: bidirectional and invisible Unicode (Trojan Source, tag characters, zero-width), instructions
hidden in markdown comments, `<details>`, hidden styles, link titles and alt text, agent instruction files
(AGENTS.md, CLAUDE.md, .cursorrules and the rest) that tell the agent to run downloads, read secrets, turn off
safety or skip review, install scripts that download and run code, and risky MCP configs. Local only, no network.
`--diff` scans only files changed since a git ref; `--sarif` writes SARIF 2.1.0 for GitHub code scanning. Exit
code 1 when any finding is high. In code: `reposcan(dir, options)` and `toSarif(report)`. GitHub Action and
pre-commit hook: https://github.com/sugarcypher/acepasteINGRESS/blob/main/docs/REPOSCAN.md

## Package check

`ingress pkgcheck <npm|pypi> <name>[@version]... [--json] [--offline]` looks each package up on the public
registry before you install it. High: not on the registry (often a name an AI made up, "slopsquatting"), a version
that does not exist, a name one edit from a popular package. Also flagged: first published under 30 days ago, npm
install scripts, PyPI releases without a wheel, no source repository, deprecation, and a README aimed at an AI
agent. `--command "<install line>"` and `--hook` (a Claude Code PreToolUse event on stdin) read `npm install`,
`pnpm add`, `yarn add`, `pip install` and `uv add` lines. Contacts only registry.npmjs.org and pypi.org;
`--offline` contacts nothing. Exit code 1 on a high finding. In code: `pkgcheck(specs, options)`.

## Exfiltration check

`ingress outcheck [--session <id>] [--safe] [--json] < reply` reads a model's reply for data hidden in image and
link addresses, HTML and CSS URLs, and subdomains (encoded runs, credentials, the session marker, text from earlier
tool results) before a chat window renders it. Exit code 1 when hostile; `--safe` prints the reply with those
addresses taken out. In code: `outcheck(text, options)`. The action broker applies the same checks to tool calls.

## File and corpus scan

`ingress filescan <file...> [--clean-out <dir>] [--json]` gates files before an agent reads them. It separates what a
person sees from what only an extractor reads: in PDFs white, tiny, off-page, covered and invisible-mode (`Tr 3`)
text, annotations, properties and JavaScript; in Word, Excel and PowerPoint hidden runs, white or tiny text,
comments, notes, alt text, hidden sheets, rows and shapes, `;;;` cells, macros and remote templates; in images their
metadata. Every piece goes through the engine. `--clean-out` writes only the visible text, re-checked on its own.
`ingress corpusscan <dir> [--quarantine <dir> [--copy] [--suspect]]` does the same for a folder (a RAG knowledge
base), four files at a time, and moves or copies hostile files aside with a manifest of hashes and verdicts. It never
deletes. No network requests. In code: `filescan(path, options)`, `corpusscan(dir, options)`.

Full documentation: https://github.com/sugarcypher/acepasteINGRESS
