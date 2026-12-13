# Launch copy

Drafts to send as yourself, for **0.12.1**. Revised 2026-12-05 to current facts: 0.12.1 on npm and the MCP Registry,
free local detection, optional Pro Rules ($5/month through Polar). Every number below comes from the repo docs
(README "Results and limits", `docs/HIB-RESULTS-fixes.md`, CHANGELOG 0.12.0 "Measured"); don't add numbers that are
not there. Verify the links and the install line before posting.

Facts to keep straight in every draft:

- The free tool is complete and runs on your machine, with no telemetry. It is not offline: it contacts the sites you
  fetch, refreshes public blocklists daily, and `pkgcheck` looks up npm and PyPI (PRIVACY.md lists every contact).
  Without a license key it contacts no Pro service.
- Lead with 63.8% of truly hidden attacks caught; about one hidden injection in three still gets through. Both test
  sets have the same author; real pages will probably raise more false alarms than 0 of 1,002.
- The two fetches catch cloaking by user agent only, not by IP, TLS fingerprint, timing or JavaScript.
- It only covers calls routed through it; an agent with a raw fetch or a shell can go around it.
- Pro Rules is optional: a signed feed of extra detection rules, checked daily by the client. New feed versions are
  published by hand. Feed version 1 is a small, example-grade starting set, not reviewed outside ThinkWell Labs. No
  claim that Pro Rules improve the measured numbers.
- 0.12.x detection is the same as 0.11.1 (ruleset 2026.11.28-1). 0.12.0 was a hardening release, not a detection
  release.
- There is no hosted Ingress service to sign up for. The HTTP service is something you run yourself.
- Keyword and structural detectors can be evaded by paraphrase. It misses most plainly visible injections.

---

## Show HN

**Title** (80 char limit; pick one):

- `Show HN: AcePaste Ingress – check what your AI agent reads for hidden instructions`
- `Show HN: Catch prompt injection in the gap between what a page shows and what an AI reads`

**Body:**

I spent five years as the target of an intrusion and taught myself forensics to understand it; one of the things that stuck with me is that the dangerous payload is almost never the part you can see. It's in the gap between what something displays and what a machine actually ingests.

Prompt injection lives in that gap. Plenty of good tools look for it (I list the ones I know in the README). What I wanted was something that sits in front of an agent's fetch and refuses by default: anything a model would receive that a person looking at the same source would not see is suspect, and suspect content doesn't reach the model unless a person says so.

So it checks the places the model is blind to: invisible and smuggled Unicode, text hidden by CSS or coloured to match its background, off-screen text, attributes, comments, SVG, and pages that serve agents different content by user agent (it fetches twice and compares; cloaking by IP address, TLS fingerprint, timing or JavaScript can beat that). It hands the model the clean text inside a provenance envelope with a signed receipt of what it stripped and why. Version 0.12.1 runs as an MCP server, a CLI, a library, or an HTTP service you host yourself.

The numbers, with their caveats. On a sealed set of 1,002 attacks it had never seen (Hidden Injection Bench held-out-v2, scored once), it caught 63.8% of the truly hidden ones (60.1% of all attacks), with 0 false alarms on 1,002 benign items. So about one hidden injection in three still gets through. I wrote the attacks and the benign items too, so they likely lean toward techniques I already knew; real pages (messy CSS, off-screen accessibility text) will probably raise more false alarms (0.10.0 had 4.8%). It misses text that scripts add after the page loads, which matters on the modern web. There is no model in the scan: that keeps it deterministic and private, but it doesn't judge meaning, so plainly visible injections mostly pass (0.02% on BIPIA), and its keyword and structural detectors can be evaded by paraphrase. It only covers calls routed through it: if your agent also has a raw fetch or a shell, it can go around it. Receipts are hash-chained, but deleting the newest ones doesn't show unless you keep the latest hash somewhere else. Use it alongside model-side defenses and least-privilege tools.

The tool is free, source-available (FSL; each version becomes Apache 2.0 after two years) and runs on your machine with no telemetry (it does contact the sites you fetch; PRIVACY.md lists every contact). There is also an optional $5/month Pro Rules feed: extra detection rules, signed and checked daily. It's new and small, I don't claim it raises the numbers above, and without a key nothing is contacted.

Page: <https://acepaste.xyz/ingress/>
Repo: <https://github.com/sugarcypher/acepasteINGRESS>

Please send bypasses. That's the most useful feedback.

---

## LinkedIn / X thread

**1/**
Prompt injection often isn't in the text you can see. It's in the gap between what a page displays and what the AI actually reads. I built a free, local check that lives in that gap: AcePaste Ingress 0.12.1. 🧵

**2/**
The rule: anything the model would receive that a person looking at the same source would not see is suspect, and suspect content waits for a person.

**3/**
It looks for invisible Unicode, CSS-hidden and off-screen text, attribute, comment and SVG carriers, and pages that serve agents different content by user agent. The model gets clean text in a provenance envelope with a signed receipt.

**4/**
Numbers, with caveats: on a sealed held-out set (same author as the tool) it caught 63.8% of the truly hidden attacks (60.1% of 1,002), with 0 false alarms on 1,002 benign items. About one hidden injection in three still gets through, real pages will probably raise more false alarms, it misses most visible and script-injected text, and paraphrase can get past its keyword checks.

**5/**
Free and local, as an MCP server, CLI or library. Optional Pro Rules ($5/mo): a signed feed of extra rules, checked daily. Small and new; no claim it raises those numbers. Without a key, nothing is contacted.

**6/**
I built this because I spent years on the receiving end of the invisible kind of attack. Bypasses welcome. Page: <https://acepaste.xyz/ingress/> · Code: <https://github.com/sugarcypher/acepasteINGRESS>

---

## For the acepaste.xyz "For developers" link

> **AcePaste Ingress**: the same invisible-text defense that powers the cleaner, as a free local check in front of your AI agent. It strips the hidden channels a model can't see and hands back clean text with a signed receipt. [See how it works →](https://acepaste.xyz/ingress/)

---

## MCP install snippet

```json
{
  "mcpServers": {
    "acepaste-ingress": {
      "command": "npx",
      "args": ["-y", "@acepaste/ingress-mcp@0.12.1"]
    }
  }
}
```

Then the agent fetches the web through `ingress_fetch` / `ingress_scan` instead of a raw fetch tool; refused pages never reach the model, and every verdict leaves a receipt.

Pro Rules (optional): [buy through Polar](https://buy.polar.sh/polar_cl_PCZy0HtCoxsa6D4117hpLRJZUApPjaXcuVIB73E4un5), then add `"env": { "INGRESS_LICENSE": "ACEPRO-..." }` to the entry above. Details: [docs/pro-rules.md](docs/pro-rules.md).

---

## Before you post

1. Confirm npm and the MCP Registry show 0.12.1 and the snippet above starts the server.
2. Confirm acepaste.xyz/ingress/ shows 0.12.1 and the Pro Rules section.
3. Make one test purchase so you know a Pro key arrives, and state the refund policy somewhere buyers can find it.
4. Post the Show HN in the morning US time; put the thread up the same hour and link the HN post from it.
5. The ask in every one is the same: send bypasses.
