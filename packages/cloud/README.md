# AcePaste Ingress Cloud

**Checks what your AI agent reads for hidden instructions before it reads it.** Nothing to install: connect it, and your agent gets three read-only tools.

| Tool | What it does |
|---|---|
| `check_page` | Fetches a public web page. Clean text comes back marked as untrusted data. Suspect and hostile pages are withheld, with the reason. |
| `check_text` | Checks HTML, markdown, JSON or plain text you already have. |
| `check_tools` | Checks another MCP server's tool descriptions and parameters for instructions aimed at the model. |

Tell your agent: *"Read web pages with check_page instead of your built-in fetch."* Ingress only protects what goes through it.

## What it catches

White-on-white, tiny, off-screen and styled-away text, HTML comments, invisible Unicode, and pages that show agents something different from what they show people.

The engine's published results for version 0.18.0 on SEALED-3, a set it had not seen before: 78.7% of truly hidden attacks caught (558 of 709), and 53 of 617 normal web pages wrongly refused (8.6%). The attacks were written by the author of Ingress. Full results: https://acepaste.xyz/ingress

## Limits

- It is one layer of defense. Keep your agent's permissions narrow and ask a person before risky actions.
- It does not run a page's scripts, so it misses text they add after loading.
- It misses many instructions written in plain sight.
- Pages are limited to 2 MB and text to 500,000 characters. Only secure public web addresses can be read.

## Your data

Text and addresses you check pass through MCPRush to a server running this package. The package writes no log of them, keeps nothing after it stops, and uses no language model. It contacts the site you ask it to read. For checks that stay on your own machine, use the free edition: https://acepaste.xyz/ingress

Support: help@acepaste.xyz. Built by Briar Greenway, ThinkWell Labs. License: FSL-1.1-ALv2.
