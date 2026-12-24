# Privacy: who Ingress talks to

No telemetry, no analytics, no outside scanning service and no large language model. Reading and judging happen on your
machine. State (the finding memory and a compiled picture helper) lives in `~/.acepaste-ingress`.

| Who | What they learn | When |
|---|---|---|
| Each page you scan by address | Your IP address and the page, asked for twice: once as an AI fetcher, once as a desktop browser, so a page that shows them different text is noticed | `ingress <url>`, `engine.fetch` |
| The stylesheets, scripts and other resources that page loads | The same as when a browser opens it | When the page is checked, and when it is opened in the browser |
| A tool server you scan | Your IP address and a request for its tool list | `ingress mcp <url>` |

Files and text you scan open no connection to fetch them. HTML text judged on screen is opened in the local browser.
