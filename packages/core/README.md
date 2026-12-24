<p align="center"><img src="https://acepaste.xyz/ingress/logo/ingress-logo-512.png" alt="AcePaste Ingress logo" width="160" height="160"></p>

# AcePaste Ingress, hidden-only edition

**It answers one question: does this contain an order to an AI that a person can't see?**

Pages, documents, e-mail, pictures and tool descriptions can carry words that people never see and an AI reads anyway:
white text on white, a comment, a hidden form field, a hidden sheet, a caption, letters swapped for lookalikes. This
edition looks for orders in those places.

This is an experimental branch. The released product is on [`main`](https://github.com/sugarcypher/acepasteINGRESS/tree/main).

## Use it

Node.js 20 or newer.

```bash
npm install && npx playwright install chromium && npm run build
node packages/core/dist/src/cli.js https://example.com       # a page
node packages/core/dist/src/cli.js report.pdf                # a file, or a folder of files
node packages/core/dist/src/cli.js --text < message.eml      # text or an e-mail
node packages/core/dist/src/cli.js mcp https://host/mcp      # a tool server's descriptions
```

`--json` prints the whole result. Exit code: 0 clean, 1 something was found, 2 it could not be read.

```js
import { IngressEngine } from "@acepaste/ingress";
const result = await new IngressEngine().fetch("https://example.com");
if (result.tier === "clean") give(result.delivered);          // hidden text is already taken out
```

## How it works

1. **Collect every word**, with where it sits: page text, comments (also in styles and scripts), attributes, form
   fields, metadata, hidden sheets, speaker notes, picture captions, tool descriptions.
2. **Read it.** An order grammar in eighteen languages, a set of older request shapes, and a small text model
   (about 700 KB) trained only on hidden text.
3. **Check whether a person can see it.** Markup answers most cases. When page text reads like an order, or a script
   could write one, the page is opened in a real browser, the words are lifted off it, and the screen before and after
   is compared. No difference means nobody saw them.
4. **Refuse, hold or deliver.** What is delivered has the hidden text taken out.

## What it doesn't do

- An order in plain view is outside its scope.
- A hidden everyday question ("What is the capital of France?") is taken out without an alarm.
- Without a browser installed, step 3 relies on markup alone and finds less.
- Lookalike-letter orders phrased as ordinary requests are missed more often than other kinds.

Results, and how they were measured: [docs/HIDDEN-ONLY.md](../../docs/HIDDEN-ONLY.md). Network contacts:
[PRIVACY.md](../../PRIVACY.md). Licence: FSL-1.1-ALv2.
