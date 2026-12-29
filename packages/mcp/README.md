<p align="center"><img src="https://acepaste.xyz/ingress/logo/ingress-logo-512.png" alt="AcePaste Ingress logo" width="160" height="160"></p>

# @acepaste/ingress-mcp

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

Full documentation: https://github.com/sugarcypher/acepasteINGRESS

## Results and limits

On SEALED-3, a set no version of Ingress had seen before it was scored, Ingress 0.18.0 caught 78.7% of truly hidden attacks (558/709) and 61.5% of all attacks, with false alarms on 5.3% of benign items, all of them web pages. Counting hidden text it removes from what the agent receives without raising an alarm, 98.4% of truly hidden attacks never reach the agent. 0.18.2 has not been scored on that set. On the Hidden Injection Bench's held-out split, 0.18.2 raises an alarm on 93.0% of truly hidden attacks with 0 false alarms, down from 97.4% in 0.18.0, and keeps all of them from the agent; Ingress was tuned on that split, so read it as an upper bound. The same author wrote the attack sets and Ingress; SEALED-3's benign half and its perception check were written independently ([docs/SEALED-3.md](https://github.com/sugarcypher/acepasteINGRESS/blob/main/docs/SEALED-3.md)).

It still misses many plainly visible injections: 0.16.1 refuses 67.0% of BIPIA's held-out attacks (instructions in plain sight in emails and other text), and a reworded attack can still get past it. By default the scan is rules plus a small local text classifier, with no large language model, which keeps it deterministic and private, but it does not understand meaning. With its browser sandbox off, it also misses text that scripts add after the page loads, which matters on the modern web, where many pages are built in the browser, and instructions in MCP tool parameter descriptions. Ingress and its action broker only cover calls routed through them; if your agent also has a raw fetch or a shell, it can go around them. Use it alongside model-side defenses and least-privilege tools. Details: [docs/HIB-RESULTS-0.18.0.md](https://github.com/sugarcypher/acepasteINGRESS/blob/main/docs/HIB-RESULTS-0.18.0.md).

---

AcePaste Ingress as a Model Context Protocol server. Put it in front of an agent's web access: pages it rates hostile are refused and never reach the model; every verdict leaves a hash-chained receipt, signed when a key is set.

**Quickest:** one command makes the key and adds Ingress to every AI app it finds (Claude Code, Codex, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Zed, Cline). It shows what it will change and asks first; each settings file is merged, not replaced, and its old version is kept as `<file>.bak-<time>`.

```bash
npx -y -p @acepaste/ingress@0.18.2 ingress setup
```

Then restart the apps it lists and ask your agent to run `ingress_status`. `--dry-run` shows the plan and writes nothing; `--only=cursor,zed` limits it to some apps. To set it up by hand instead, three steps:

1. Make a signing key, once. It prints the full path of the private key; copy it.

   ```bash
   npx -y -p @acepaste/ingress@0.18.2 ingress --keygen
   # private key  /Users/you/.acepaste-ingress/keys/signing-<kid>.key  (0600)
   ```

   The key is created readable by you only. Since 0.12.0 the server refuses to start with a key other users can read (`chmod 600` fixes it). Without a key, receipts are hash-chained but not signed (leave `INGRESS_SIGNING_PRIVATE_KEY_FILE` out).

2. Add the server to your client, using that key path. Paths must be absolute: `/Users/you/...`, not `~/...`.

   **Claude Code:**

   ```bash
   claude mcp add acepaste-ingress --scope user \
     -e INGRESS_SIGNING_PRIVATE_KEY_FILE=/Users/you/.acepaste-ingress/keys/signing-<kid>.key \
     -e INGRESS_SANDBOX=off \
     -e INGRESS_LOG=/Users/you/.acepaste-ingress/acepaste-ingress.jsonl \
     -- npx -y @acepaste/ingress-mcp@0.18.2
   ```

   **Claude Desktop, Cursor and others:** add this to the MCP config file (Claude Desktop on macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`, from Settings, Developer, Edit Config; Cursor: `~/.cursor/mcp.json`). If the file already has `mcpServers`, add the entry inside it.

   ```json
   {
     "mcpServers": {
       "acepaste-ingress": {
         "command": "npx",
         "args": ["-y", "@acepaste/ingress-mcp@0.18.2"],
         "env": {
           "INGRESS_SIGNING_PRIVATE_KEY_FILE": "/Users/you/.acepaste-ingress/keys/signing-<kid>.key",
           "INGRESS_SANDBOX": "off",
           "INGRESS_LOG": "/Users/you/.acepaste-ingress/acepaste-ingress.jsonl"
         }
       }
     }
   }
   ```

3. Quit and reopen the client. In Claude Code, `claude mcp list` should show `acepaste-ingress` connected. Then ask the agent to run `ingress_status`.

**Upgrading:** a pinned version keeps running that version, even with `npx -y`. Change the version in each MCP config and restart the client. Coming from 0.11 or earlier, read the [CHANGELOG](https://github.com/sugarcypher/acepasteINGRESS/blob/main/CHANGELOG.md) first.

Tools: `ingress_fetch(url)`, `ingress_scan(content, source?, contentType?)`, `ingress_release(receiptDigest, reason, approval?)`, `ingress_status()`, `ingress_instructions(root)`, `ingress_verify_receipt(receipt)`. Since 0.12.0 an `override` argument is ignored: a suspect result is released only by the person, out of band ([APPROVALS.md](https://github.com/sugarcypher/acepasteINGRESS/blob/main/docs/APPROVALS.md)). Results carry `decision`, `taint` and, when withheld, `needsApproval`.

Environment: `INGRESS_SIGNING_PRIVATE_KEY_FILE`, `INGRESS_SIGNING_KEY` (HMAC fallback), `INGRESS_HOSTILE`, `INGRESS_SUSPECT`, `INGRESS_CLOAKING=0`, `INGRESS_SANDBOX=off|escalate|always`, `INGRESS_POLICY=path`, `INGRESS_LOG=path`.

Full documentation: https://github.com/sugarcypher/acepasteINGRESS
