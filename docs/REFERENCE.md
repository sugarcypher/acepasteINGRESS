# AcePaste Ingress reference

> Part of the [AcePaste Ingress](../README.md) documentation. Everything the README summarises: the passes, verdicts, receipts, every MCP tool and environment variable, the HTTP service, the library, the policy file, the cloaking check, hardening, and building from source. The CLI tools have their own page: [TOOLS.md](TOOLS.md).

Contents: [Principle](#principle) · [Verdict policy](#verdict-policy) · [Receipts](#receipts) · [How the cloaking check works](#how-the-cloaking-check-works) · [Hardening](#hardening) · [As a Model Context Protocol server](#as-a-model-context-protocol-server) · [As the metered HTTP service](#as-the-metered-http-service) · [As a library, with taint tracking](#as-a-library-with-taint-tracking) · [Custom detectors](#custom-detectors-plugins) · [Policy file](#policy-file) · [Run from source](#run) · [Layout](#layout) · [Two halves: the gate and underlight](#two-halves-the-gate-and-underlight)

## Principle

Anything the model would receive that a human looking at the same source would not see is suspect by default.

Content reaching a model passes through states: raw bytes, the page after scripts run, the page as a human sees it, the text extracted from it, the tokens the model receives. Injections hide in the gaps between states. Each pass covers one gap.

| Pass | Gap it covers | Lineage |
|---|---|---|
| acquire | raw bytes; two fingerprints for cloaking; every hop checked against the network policy | new |
| policy | source and redirect targets against per-domain allow/deny | new |
| visibility | rendered page vs extracted text: styled-hidden, off-screen, attribute-only, comments, SVG text, srcdoc, noscript, collapsed details; same-colour text (white on white, black on black, near-white, named colours, translucent text, text-fill colour) resolved through the stylesheet cascade and measured as a contrast ratio against the background it actually sits on | new |
| character | characters vs glyphs: the hostile-invisible alphabet is ported verbatim from the production AcePaste cleaner (`acepaste-alphabet.ts`), plus look-alike-space bit channels (AcePaste's formatting-space set, decoded), bidi, variation selectors, confusables, full-width/math, combining floods, entity smuggling; decodes base64/base32/hex/char-codes/binary and rescans | AcePaste (ported) |
| script | source vs runtime: obfuscation, runtime codegen, automation/AI-crawler probes, post-load text injection, beacons, binary decoding | underlight |
| supplychain | content vs what it would make an agent install or run: package manifests (install-time lifecycle scripts that execute or reach for credentials, URL-valued dependencies), lockfiles (resolutions outside the public registries), install commands in text (pipe-to-shell, URL installs, environment or secret files piped to the network). Visible install lines are documentation and score low; hidden or decoded ones are hostile | underlight (ported) |
| sandbox | what a browser actually renders: webdriver-keyed cloaking, text injected after load, computed-style hidden text, blocked egress | new |
| meaning | instruction-shaped and exfiltration-shaped text, scored across normalization variants (de-space, de-leet, reversed, rot13, script skeleton); hidden text scores harder than visible | new |
| secrets | credentials in content (cloud, Git, registry, payment and model-provider tokens, private keys, credentials in URLs): named by kind, redacted from delivered text, excerpts, the attack log and the public feed; never logged | Kith & Revere (ported) |
| plugin | custom detectors over any surface | new |

## Verdict policy

| Tier | Delivered to the model | Overridable | Logged |
|---|---|---|---|
| clean | the visible text (plus image `alt`, labeled), inside a provenance envelope with a receipt | n/a | no |
| suspect | nothing. Envelope carries the classification, source, receipt, and `needsApproval` | only by an out-of-band approval (0.12.0; [APPROVALS.md](APPROVALS.md)): visible text with findings neutralized, under a v4 receipt naming the approver. `override: true` works only with `INGRESS_OVERRIDE_MODE=legacy` | yes |
| hostile | nothing. Envelope carries the classification, source, receipt | no | yes |

Defaults: suspect 0.25, hostile 0.70. Per-domain rules override both. A lone **strong** visible instruction shape (ignore-previous, conceal-from-user, extraction, authority impersonation, guardrail override, context exfiltration, behavior binding) refuses as suspect; a lone **weak** shape stays clean, so an article that mentions one payload passes while a page that issues one does not.

## Receipts

Every verdict issues a versioned, hash-chained receipt, signed when a key is configured (`engineVersion`, `rulesetVersion`, `rawDigest`, `deliveredDigest`, per-finding summary with evidence class, band and artifact digest, `previous` digest, `signatureAlg`, `keyId`, `signature`).

**Public-key receipts (Kith & Revere lineage).** With `INGRESS_SIGNING_PRIVATE_KEY_FILE` set, receipts are signed with ECDSA P-256. Anyone holding the public key (served at `GET /v1/public-key`) can verify a receipt; nobody without the private key can forge one. With only the shared-secret `INGRESS_SIGNING_KEY` (HMAC), whoever can verify can also forge, which is why the audit tier should run on the key pair. `ingress --keygen` prints a new pair; `INGRESS_VERIFY_PUBLIC_KEY=pub.pem ingress --verify < receipt.json` checks one offline.

**Evidence model (Kith & Revere lineage).** A finding is a conclusion, never a fact: each is labeled `inference` or, when its confidence is in the low band, `hypothesis`; carries a confidence band (high at 0.8 and above, medium at 0.5, low below); cites its artifact by digest (the excerpt it matched, or the whole body); and states the benign explanation a reviewer should rule out (`altExplanation`). The envelope the model sees prints the class beside each finding. Each receipt also carries `acepasteInvisibleCount`, the hostile-invisible tally computed from the shared AcePaste alphabet, so a gate verdict and an AcePaste extension scan of the same bytes agree by construction. `IngressEngine.verifyReceipt(receipt, key)` checks the digest and signature; an edited receipt is detected, and `verifyChain` shows one deleted from the middle of a run. Deleting the newest receipts (the tail) is detected only against an anchor kept off the machine (see [Anchoring the chain head](#anchoring-the-chain-head)); receipts issued after the newest such anchor can still be deleted without a trace. A signature only helps if the private key is kept off the machine being audited. This is the audit artifact the enterprise tier sells.


### Anchoring the chain head

_Since 0.13.0._

Each receipt names the digest of the one before it, so an edited receipt or one removed from the middle of a run shows in `verifyChain`. Removing the newest receipts leaves a shorter run that is still a valid chain. An anchor records the head so that a later check can tell.

```sh
# write the head of the run (digest, count, first digest, time), signed when INGRESS_SIGNING_PRIVATE_KEY_FILE
# (ECDSA) or INGRESS_SIGNING_KEY (HMAC) is set
ingress anchor --out=anchor-2026-12-09.json --note="weekly, copied to the backup drive" < receipts.jsonl

# optional: hand it to a command you choose (it gets the anchor JSON on stdin); nothing is sent anywhere by default
ingress anchor --anchor-cmd='ssh backup "cat >> ingress-anchors.jsonl"' < receipts.jsonl

# later: does the run still reach that head?
ingress --verify-chain --anchor=anchor-2026-12-09.json < receipts.jsonl
```

`--verify-chain --anchor` reports one of: `contains` (the anchored head is in the run; receipts after it are counted as newer and are not covered), `shorter` (the run ends before the anchored head: receipts were removed from the end, or this is an older copy of the log), or `diverges` (the head is missing and the run continues past its time, or the head sits at a different position in the same run). Anything but `contains` exits 1. The head is found by digest, so a log whose oldest receipts were pruned by retention still matches. The anchor's own digest and signature are checked too (`INGRESS_VERIFY_PUBLIC_KEY`, `--keyring`, or `INGRESS_SIGNING_KEY` for HMAC). Library: `exportAnchor`, `verifyAnchor`, `checkAgainstAnchor`, or `IngressEngine.verifyChain(receipts, key, { anchor })`.

Limits. An anchor helps only if a copy is kept where the audited machine cannot change it: another machine, a printout, a message to yourself. Receipts issued after your newest off-machine anchor can still be removed without a trace, so make anchors as often as that gap matters to you. A signature on the anchor says which key made it; if that key lives on the audited machine, whoever controls the machine can sign a new one. An anchor does not say when it existed to anyone but you. For third-party proof of time, timestamp the anchor file with an RFC 3161 timestamp authority (for example `openssl ts -query -data anchor.json -sha256 -cert -out anchor.tsq`, then send the query to a TSA of your choice) or with OpenTimestamps (`ots stamp anchor.json`). Ingress does neither for you and makes no network calls for anchoring.

## How the cloaking check works

Every URL fetch is made twice and the two copies compared.

- **The agent fetch** presents the user agent of a real AI assistant's fetcher (ChatGPT-User, Claude-User or Perplexity-User, one at random per fetch), because that is what agent-targeted cloaking keys on. Set `INGRESS_AGENT_UA=honest` to send only the gate's own name, or a `|`-separated list of your own. If a site refuses the AI user agent while serving the browser, the gate fetches once more under its own name (`acquire.ai_agent_refused` on the receipt).
- **The browser fetch** presents desktop Chrome headers. By default it is a plain HTTP request; `INGRESS_HUMAN_FETCH=browser` makes it in a real headless Chromium (real browser handshake, JavaScript on, fresh profile, every request checked against the network policy). `INGRESS_HUMAN_PROXY` sends it through an HTTP(S) proxy, such as a residential proxy you supply, so the two fetches leave from different networks.
- **Timing:** which goes first is random, and the second starts after a random gap (`INGRESS_CLOAKING_JITTER`, default 250 to 1500 ms).
- **Comparison:** words, not markup. A site that hands agents Markdown and browsers HTML of the same page is not cloaking. The check asks how much of what the AI fetcher received never appears anywhere in the browser's copy: most of it (a different page), or a solid block of it (the real page plus a passage only the AI gets).
- **What the difference says decides (0.9.24).** When most of the AI fetcher's page is absent from the browser's copy, the passages only the AI fetcher got are read the way hidden text is read. Instructions there make the page hostile. A different page with no instruction in it (a lighter layout, an empty result) is suspect at most.
- **Error pages are not pages.** If the AI fetcher gets an error status, the result is `unreachable`, not an attack; if only the browser fetch fails, the page is still judged and the receipt records that the comparison was skipped. The same holds for a stand-in served with a success status: a short page that says what bot challenges, block notices and "turn on JavaScript" stubs say. Served to the AI fetcher it is `unreachable`; served to the browser fetch it is a skipped comparison.
- **Reading the browser's copy instead is your choice (0.9.25, off by default).** With `INGRESS_CHALLENGED_FETCH=browser-view` (or `challengedFetch` in the config or policy file), when the AI fetcher gets a stand-in and the browser fetch got a real page, the browser's copy is judged by every pass and delivered, with `acquire.browser_view_used` on the receipt saying which copy it is. There is no second copy to compare it with, so the cloaking pass does not run on it. It is off by default because it reads a page the site declined to give an AI fetcher: whether that is acceptable for the sites you read is yours to decide, not the gate's. A page that instructs only the AI fetcher is refused as cloaking before any of this applies.

What it cannot see: a site that verifies AI fetchers by their published IP ranges serves the gate the human page under any user agent, and a site that profiles the client deeply enough will tell the plain HTTP fetch from a person. The same goes for cloaking keyed on TLS fingerprint, timing or JavaScript. The two fetches catch sites that serve agents different content by user agent; the browser fetch and a separate network narrow the rest of the gap, they do not close it.

## Hardening

- **Not a request-forgery primitive.** Every fetch hop resolves DNS and is checked against blocked ranges (loopback, RFC-1918, link-local incl. 169.254.169.254, carrier-grade NAT, IPv4-mapped IPv6, unique-local, multicast); the connection is pinned to the checked addresses (no DNS rebinding); redirects are followed hop by hop, each re-checked; ports limited to 80/443 plus an allowlist.
- **Fails closed.** Any analysis exception is a refusal, never a pass. The fail-open regression from v0.1 (undefined thresholds) is fixed and tested; so is deep-nesting stack overflow (iterative traversal + a pre-parse structural check), the O(n²) attribute and parse DoS (attribute and nesting caps before parsing), and unbounded `String.fromCharCode` spreads.
- **The sandbox runs hostile code, so it is disposable:** headless Chromium, no cookies or credentials, egress limited to same-origin plus a CDN allowlist, every other request blocked and recorded.

## As a Model Context Protocol server

```json
{
  "mcpServers": {
    "acepaste-ingress": {
      "command": "npx",
      "args": ["-y", "@acepaste/ingress-mcp"],
      "env": { "INGRESS_SIGNING_PRIVATE_KEY_FILE": "/abs/path/ingress-private.pem", "INGRESS_SANDBOX": "off", "INGRESS_LOG": "/abs/path/acepaste-ingress.jsonl" }
    }
  }
}
```

Generate the key once with `npx -p @acepaste/ingress ingress --keygen`. Set `INGRESS_SANDBOX` to `escalate` only where a Chromium is available (see [Run](#run)).

Tools: `ingress_fetch(url)`, `ingress_scan(content, source?, contentType?)`, `ingress_release(receiptDigest, reason, approval?)`, `ingress_status()`, `ingress_instructions(root)`, `ingress_verify_receipt(receipt)`. Since 0.12.0 an `override` argument is ignored: a suspect result is released only by the person, out of band ([APPROVALS.md](https://github.com/sugarcypher/acepasteINGRESS/blob/main/docs/APPROVALS.md)). Results carry `decision`, `taint` and, when withheld, `needsApproval`. Refused verdicts return `isError: true`. Env: `INGRESS_SIGNING_PRIVATE_KEY_FILE` (or `INGRESS_SIGNING_PRIVATE_KEY`), `INGRESS_SIGNING_KEY` (HMAC fallback), `INGRESS_VERIFY_PUBLIC_KEY`, `INGRESS_HOSTILE`, `INGRESS_SUSPECT`, `INGRESS_CLOAKING=0`, `INGRESS_SANDBOX=off|escalate|always`, `INGRESS_POLICY=path`, `INGRESS_LOG=path`, `INGRESS_PROXY_CONFIG=path`, `INGRESS_APPROVER=macos-dialog|deny`.

### The action broker and the proxy

A verdict never authorizes an action. The broker sits outside the model and decides:

- **Any outside content taints the run**, whatever it scored. A clean page still taints: a low score is a prioritization signal, not proof.
- **While tainted, side-effecting calls need a person to approve the exact call**: the tool and its arguments, fingerprinted. Approvals are single use and expire (2 minutes by default). The arguments that run are the frozen copy the person saw.
- **Approval comes only from a channel the model cannot drive.** On macOS that is a native dialog with Deny as the default. With no approver set up, anything that needs approval is refused. There is no approval tool: `ingress_confirm` was removed in 0.9, because the model could call it to approve itself.
- **Reads can leak too.** While tainted, a URL that carries a long query string or an encoded token needs approval even on a fetch.
- **Quarantined sources** deny side effects for any run that touched them.

To put other MCP servers behind the broker, list them in a proxy config and point `INGRESS_PROXY_CONFIG` at it. Their tools appear as `<server>__<tool>`, every call goes through the broker, and their results are gated like web content, alone and combined with the run's recent inputs. Non-text parts (images, audio) are withheld and reported as not inspected.

```json
{
  "policy": {
    "rules": [
      { "tool": "*__send_email", "clean": "allow", "tainted": "require_approval", "allowDestinations": [".yourcompany.example"] },
      { "tool": "*__delete_*", "clean": "require_approval", "tainted": "deny" }
    ]
  },
  "downstream": [
    { "name": "mail", "command": "npx", "args": ["-y", "some-mail-mcp-server"] },
    { "name": "calc", "command": "node", "args": ["/abs/path/calc.js"], "trusted": true }
  ],
  "quarantine": ["evil.example"]
}
```

Limits, plainly: the broker enforces only on calls routed through it; a tool the agent can reach directly is outside it. An agent that controls the screen, or code running as the same user, can answer a local dialog. Taint lasts for the server session; only starting a new session clears it.

### Agent instruction files

`ingress instructions <dir>` lists the files coding agents load as guidance (AGENTS.md, CLAUDE.md, GEMINI.md, .cursorrules, .cursor/rules, .windsurfrules, .clinerules, .roo rules, copilot-instructions, CONVENTIONS.md, .claude commands and agents), including any inside dependencies, with their approval status. `ingress instructions approve <dir> <file>` approves one file's exact bytes; it runs only in an interactive terminal and asks you to type part of the file's fingerprint. Approvals live in `~/.acepaste-ingress/`, signed with a local key, never in the repository. The `ingress_instructions` tool then returns approved versions as guidance and everything else as untrusted data. It enforces only where the agent loads instructions through it; turn off a runtime's native loading where you can.

## As the metered HTTP service

```sh
# keys.json holds one entry per API key (chmod 600). Two random keys, the second with higher limits:
(umask 077; printf '{"%s": {"name": "acme"}, "%s": {"name": "globex", "rpm": 120, "daily": 20000}}\n' "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" > keys.json)
npx -y @acepaste/ingress@0.16.2 --keygen --key-dir=keys   # prints the private key's path
PORT=8787 INGRESS_KEYS_FILE=keys.json INGRESS_SIGNING_PRIVATE_KEY_FILE=keys/signing-<kid>.key INGRESS_FEED_FILE=feed.jsonl INGRESS_RECEIPTS_FILE=receipts.jsonl node packages/http/dist/server.js
```

Endpoints: `POST /v1/fetch`, `POST /v1/scan`, `POST /v1/verify`; `GET /v1/feed` (public); `GET /v1/receipts`, `/v1/receipts/export`, `/v1/receipts/stats` (the caller's own audit log); `GET /v1/public-key` (public; the key that verifies this instance's receipts); `GET /healthz`; `GET /` (the live attack feed page), `GET /console` (the audit console). Bearer-key auth (`INGRESS_KEYS_FILE` with per-key rpm/daily limits, preferred; `INGRESS_KEYS` also works but puts the keys in the environment and your shell history); audit reads do not consume the scan quota; refused verdicts return HTTP 422.

**The audit plane is what the hosted tier sells.** The code is public under the licence in [LICENSE](../LICENSE); customers pay for the hosted, retained, supported version. Every verdict's signed receipt is stored, scoped to the API key that produced it, and searchable by URL, host, tier, kind and time; exportable as a JSON download; retained per `INGRESS_RETENTION_DAYS`. This is the record an enterprise security review asks for — proof of what untrusted content its agents ingested and what the gate did about it. The store is an append-only file behind a `ReceiptStore` interface; swap it for Postgres/ClickHouse for volume. The public feed shows attacks found on public web pages: attacking host, finding kinds, payload excerpts (credentials redacted) and outbound hosts. Text a customer submits through `/v1/scan`, and pages on private hosts, never appear in it. With `INGRESS_FEED_FILE` set the feed survives restarts.

**Deploy:** `Dockerfile` and `DEPLOY.md` stand up a single small host. The public instance runs with the sandbox off (no Chromium shipped); the paid/self-hosted tier turns `INGRESS_SANDBOX=escalate` on. `LAUNCH.md` has the launch copy and the MCP install snippet.

## As a library, with taint tracking

```ts
import { IngressEngine, createTaintGuard } from "@acepaste/ingress";
const ingress = new IngressEngine({ signingKey: process.env.KEY });
const taint = createTaintGuard();
const r = await ingress.fetch("https://example.com/doc");
taint.ingest(r);
model.push(r.envelope);                 // hand the envelope to the model verbatim
if (!taint.allow("send_email")) { /* ask the human, then taint.confirm() */ }
```

## Custom detectors (plugins)

```ts
const brand = { name: "brand", version: "1", run: (ctx) => /acme/i.test(ctx.raw) ? [{ pass: "plugin", kind: "plugin.brand", confidence: 0.9, severity: 0.8, message: "mentions acme", action: "none" }] : [] };
new IngressEngine({ detectors: [brand] });
```

## Policy file

```json
{
  "thresholds": { "suspect": 0.25, "hostile": 0.7 },
  "net": { "denyHosts": [".internal.example"], "extraPorts": [8080] },
  "domains": [
    { "match": ".trusted-docs.example", "suspectThreshold": 0.5 },
    { "match": "pastebin.com", "hostileThreshold": 0.4 },
    { "match": ".known-bad.example", "deny": true }
  ],
  "sandbox": "escalate"
}
```

## Run

```sh
npm install
npm run build
npm test          # 53 unit tests
npm run eval      # corpus detection / false-positive report

node packages/core/dist/src/cli.js https://example.com
node packages/core/dist/src/cli.js --text < fixtures/hostile-kettle.html
node packages/core/dist/src/cli.js --text --sandbox=always < fixtures/hostile-kettle.html
node packages/core/dist/src/cli.js --verify < receipt.json
node packages/core/dist/src/cli.js apiscan https://api.example.com   # an API you own; see docs/TOOLS.md, API scan
node packages/core/dist/src/cli.js reposcan .                         # a repo gate for coding agents; see docs/TOOLS.md, Repo scan
node packages/core/dist/src/cli.js filescan report.pdf --clean-out safe/   # see docs/TOOLS.md, filescan
```

The browser sandbox needs a Chromium binary. Playwright is an optional dependency; set `INGRESS_CHROMIUM` to an existing binary to skip the download. Without one, the sandbox reports itself not-run and the static passes proceed.

## Layout

```
packages/core   engine, passes, normalizer, taint tracking, policy loader, CLI   @acepaste/ingress
packages/mcp    Model Context Protocol server                                 @acepaste/ingress-mcp
packages/http   metered HTTP service, public attack feed, audit console        @acepaste/ingress-http
packages/core/eval   attack + benign + ambiguous corpus and the harness
fixtures/            one clean page, one hostile page
tools/underlight     the endpoint companion: inventories JavaScript that can execute on this machine (Python, standard library only)
```

## Two halves: the gate and underlight

The gate covers what enters a model. `tools/underlight` covers what executes on the machine the agent runs on: JavaScript runtimes (including engines embedded in apps), V8 heap snapshots (the CVE-2025-55305 precondition), editor and browser extensions, and every `package.json`, lockfile and installed package under your roots, baselined and diffed. The gate's supply-chain pass is underlight's manifest logic moved to the ingestion boundary, so the two agree on what a dangerous install script looks like.

```sh
python3 tools/underlight/underlight.py scan --out base.json
python3 tools/underlight/underlight.py scan --baseline base.json
python3 tools/underlight/underlight.py explain node_modules/some-pkg/index.js
```

See `tools/underlight/README.md`. It is untested on a real macOS fleet; treat findings as leads.
