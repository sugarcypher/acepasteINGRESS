# @acepaste/ingress-http

**Checks what your AI agent reads (web pages, files, repos, MCP tool descriptions) for hidden prompt-injection instructions and refuses or flags them, with signed receipts. Runs locally. It catches many hidden injections, not all: see [Results and limits](https://github.com/sugarcypher/acepasteINGRESS/blob/main/README.md#results-and-limits).**

![Ingress refusing a page with white-on-white instructions, then passing a clean page](https://raw.githubusercontent.com/sugarcypher/acepasteINGRESS/main/docs/demo/ingress-demo.gif)

**The problem:** an AI agent reads everything, including what a person never sees: white-on-white text on a web page, invisible Unicode in a repo, a hidden layer in a PDF, a poisoned tool description in an MCP server. It can follow those instructions, slip your data out inside a link or an image, or install a package an AI made up, and afterward nobody can show what it read. Ingress checks what goes into your agent and what comes out, and refuses what it finds that the model would receive and you would not see.

- **Checks web pages for hidden instructions:** invisible Unicode, CSS-hidden or same-colour text, payloads in attributes, comments, SVG or `srcdoc`, and pages that show bots something different. `ingress https://example.com`
- **Shows you what your agent sees:** `ingress show` writes one HTML page with what a person sees beside what the agent receives, hidden text highlighted. `ingress show https://example.com --open`
- **Checks files and knowledge bases:** `ingress filescan` finds hidden text in PDFs, Word, Excel, PowerPoint and images; `ingress corpusscan` checks a whole RAG folder and moves hostile files aside. `ingress corpusscan ./docs --quarantine ./held`
- **Checks your MCP servers:** `ingress mcpscan` finds poisoned tool descriptions, look-alike tool names and tools that changed since you pinned them. `ingress mcpscan --connect`
- **Gates repos for coding agents:** `ingress reposcan` and a GitHub Action flag Trojan Source Unicode, instructions hidden in markdown, poisoned AGENTS.md files and risky install scripts. `ingress reposcan --diff origin/main`
- **Catches data leaving in links and images:** `ingress outcheck` reads a model's reply for data hidden in image URLs, links and subdomains before it is rendered; the action broker does the same for tool calls. `ingress outcheck --safe < reply.md`
- **Checks packages before install:** `ingress pkgcheck` catches made-up package names, lookalikes of popular ones and brand-new packages with install scripts. `ingress pkgcheck npm left-pad`
- **Checks your own APIs:** `ingress apiscan` looks for exposed files, open CORS, missing auth, leaked keys and responses an agent would obey, with safe read-only requests. `ingress apiscan https://api.example.com`
- **Signs a receipt for every verdict, and asks a person before risky actions:** hash-chained ECDSA P-256 receipts record what your agent read and what Ingress decided; once outside content is read, side-effecting tool calls need human approval.
- **Quarantines sources:** block a host and see everything it already delivered.
- **Runs on your machine:** MCP server, CLI and library, or HTTP service. No telemetry ([PRIVACY.md](https://github.com/sugarcypher/acepasteINGRESS/blob/main/PRIVACY.md)).

Every command runs as `npx @acepaste/ingress <command>`, or as `ingress <command>` after `npm install -g @acepaste/ingress`.

Full documentation: https://github.com/sugarcypher/acepasteINGRESS

## Results and limits

On a sealed test of 1,002 attacks it had never seen (Hidden Injection Bench held-out-v2, scored once), Ingress 0.11.0 caught 60.1% of attacks and 63.8% of truly hidden ones, with 0 false alarms on 1,002 benign items (0.10.0: 35.5% and 28.1%, 4.8% false alarms). It misses most plainly visible injections (BIPIA: 0.02%) and some hidden techniques (script-injected text, MCP tool parameter descriptions). Use it alongside model-side defenses and least-privilege tools. Details: [docs/HIB-RESULTS-fixes.md](https://github.com/sugarcypher/acepasteINGRESS/blob/main/docs/HIB-RESULTS-fixes.md).

---

AcePaste Ingress as a metered HTTP service with a public attack feed and a per-key audit plane.

```sh
PORT=8787 INGRESS_KEYS="key1:acme" INGRESS_SIGNING_KEY=… npx @acepaste/ingress-http
```

`POST /v1/scan`, `POST /v1/fetch`, `POST /v1/verify` (Bearer key; refusals return 422). `GET /v1/feed` and `/` (public attack feed: attacking hosts and payload excerpts, never customer content). `GET /v1/receipts`, `/v1/receipts/export`, `/v1/receipts/stats`, `/console` (the caller's own signed receipts).

Full documentation and deploy notes: https://github.com/sugarcypher/acepasteINGRESS
