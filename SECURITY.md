# Security policy

## Supported versions

Only the latest release of `@acepaste/ingress`, `@acepaste/ingress-mcp` and `@acepaste/ingress-http` gets security
fixes. Ingress is pre-1.0; upgrade to the newest version before reporting.

## Two kinds of report

**A detection miss (a page or payload that should have been flagged and was not).** Ingress catches many hidden
injections, not all of them, and its known limits are public. A miss like this can go in a normal
[issue](https://github.com/sugarcypher/acepasteINGRESS/issues), with the smallest sample that reproduces it.

**A vulnerability in Ingress itself.** Report these privately, not in an issue. Examples:

- a way for a model or a page to release suspect or hostile content without a person's approval
- a forged, replayed or altered receipt or approval that verifies
- signing keys or license keys leaking into logs, receipts, envelopes or files with loose permissions
- code execution, path traversal or file writes outside `~/.acepaste-ingress` from a scanned page, file or MCP server
- a way to make the Pro Rules client load an unsigned, downgraded or lowered rule feed
- an auth bypass or crash in `@acepaste/ingress-http` or the Pro Rules service

## How to report privately

Use GitHub's private vulnerability reporting:
<https://github.com/sugarcypher/acepasteINGRESS/security/advisories/new>

If you can't use GitHub, email help@acepaste.xyz with "SECURITY" in the subject. Please include the version, how to
reproduce it, and what an attacker gains. Don't include real secrets or other people's data.

## What to expect

Ingress is maintained by one person, so timings are best effort: an acknowledgement within 7 days, and a fix or a
plan within 30 days for confirmed issues. You'll be credited in the CHANGELOG and the advisory unless you ask not to
be. Please give us a reasonable chance to ship a fix before you publish details.
