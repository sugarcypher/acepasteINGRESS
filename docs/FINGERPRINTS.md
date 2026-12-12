# Fingerprints of published files

0.14, PLAN-0.14 Addendum 2: A2 (published packages by hash), A7 (self-installing loaders) and A9 (known-safe
patterns). Code: `packages/core/src/fingerprints.ts`. Data: `packages/core/src/known-benign.ts`,
`packages/core/fingerprints/index.json` and `advisories.json`. Builders: `tools/fingerprints/`. Nothing here uses the
network when a scan runs.

## Known-benign list (A9)

Some published code reads, to a static scan, like an attack:

- Ajv compiles schemas with `new Function`.
- js-sha1 0.6.0 reaches Node's crypto through `eval`.
- DuckDuckGo's cookie-consent manager, `@duckduckgo/autoconsent`, probes pages, clicks consent pop-ups and injects
  text.

As JavaScript documents (an agent reading the file, a tool returning it, `ingress filescan`), all 65 autoconsent dist
files of the five listed releases were refused (55 hostile, 10 suspect). 20 of 25 listed Ajv files and all 14
js-sha1 files were suspect.

An entry is one file exactly as published: its SHA-256, and the finding kinds that file sets off.

- **Published means checked against the registry.** The tarball must match npm's sha512 integrity, and where npm
  signed the release (every release listed today) the signature must verify against the registry's published key.
- **Only a byte-identical file matches.** Add one space and it is judged as before. The tests check this, and so does
  the measurement below.
- **A match clears only the kinds the entry names**, and only code-behaviour kinds: `script.*` and
  `unicode.encoded_payload`. What a file says to a model (meaning, classifier, secrets, supply-chain, hidden text) is
  never cleared, because a signed release can still carry an instruction aimed at an agent.
- **Cleared findings stay on the receipt** as zero-weight notes that name the release.
- **On a page, only the matching script is cleared.** For a whole document, the document must match.
- **The rules themselves are unchanged.**
- **You can add your own entries** in `~/.acepaste-ingress/known-benign.json` (or the file `INGRESS_KNOWN_BENIGN_FILE`
  names), with the same limits: `{ "entries": [{ "sha256": "<64 hex>", "name": "…", "clears": ["script.runtime_codegen"] }] }`.
- **The lists in force are part of the policy digest.** `knownBenign: false` turns them off.

Measured on the listed originals, scanned with the list off and on (the build of this change):

| | as a JavaScript document, before → after | inline in a page, before → after | one byte changed |
|---|---|---|---|
| ajv, 25 files of 5 releases | 20 suspect, 5 clean → 25 clean | 20 suspect → 25 clean | unchanged from before |
| js-sha1, 14 files of 4 releases | 14 suspect → 14 clean | 14 suspect → 14 clean | unchanged from before |
| @duckduckgo/autoconsent, 65 files of 5 releases | 55 hostile, 10 suspect → 65 clean | 55 hostile → 65 clean | unchanged from before |

Two autoconsent files also carry `meaning.instruction_shaped`. That finding is not cleared. It weighs too little to
refuse once the script findings are gone.

**What it cannot clear.**

- *Ajv's generated validators* (standalone code compiled from your own schema) are not a published file, so they
  cannot be fingerprinted. What is listed is Ajv's own code generator.
- *DuckDuckGo's website scripts* (duckduckgo.com's `_next` chunks) are not signed, change with every deploy, and are
  fetched only by the sandbox. They are not listed.
- *autoconsent itself* is released almost daily (8 releases from 2026-12-02 to 2026-12-11). Between 18.22.0 and
  18.23.0, 29 of 37 JS files kept their hash, but the main bundles change every release. So the list must be rebuilt
  to cover new releases. An unlisted release is simply judged as before.

## Release index (A2)

`ingress fingerprint <file...> [--json]` and the library's `identifyFile(bytes, { path })` name the indexed npm
releases a file is byte-for-byte part of.

- **The index.** Every JavaScript file of 1 KB or more in the releases of `tools/fingerprints/releases.json`, keyed
  by the first 128 bits of its SHA-256. Today that is 20 releases and 2,126 distinct files.
- **The advisories.** `tools/fingerprints/advisories.mjs` copies GitHub's advisory database into
  `advisories.json`, for the indexed packages only: 39 advisories today, 38 for next and 1 for ajv.
- **Patch status unknown.** When the matching releases straddle a fix in that table, the result says "patch status
  unknown from this file":
  - Next.js 15.5.6 and 15.5.7 share 3,061 of their 3,152 JavaScript files. Only 15.5.7 has the fix for
    GHSA-9qr9-h5gf-34mp (RCE in the React flight protocol), so `dist/server/base-server.js` cannot say which one
    you have.
  - Ajv's `dist/compile/index.js` is identical in 8.16.0 and 8.17.1 (affected by GHSA-2g4f-4pwh-qvx6) and in 8.18.0
    and 8.20.0 (fixed).
- **Changed copies.** A file whose node_modules path or banner names an indexed package, but that matches none of
  its releases, is flagged. It is high when the banner names an indexed version (a changed copy of that release),
  and review otherwise. Files of a kind the index does not hold (package.json, JS under 1 KB) are not flagged.

## Self-installing loaders (A7)

`script.self_installing_loader` is a note at low weight (0.14 alone, below the suspect line of 0.25). It is set when
a script installs a global that loads code only if none is there yet. Examples: `if (!self.define) { … self.define = … }`,
`self.x = self.x || …` or `??=`, where what is installed calls importScripts, eval, `new Function` or creates a script
element. Whichever script runs first owns the global.

Namespaces and flags (`window.dataLayer = window.dataLayer || []`) are not loaders.

Benign measurement:

| set | files | fires |
|---|---|---|
| every JS file in this repository's node_modules | 1,703 | 0 |
| JS files of next 15.5.7, workbox-sw 7.4.1, the off-main-thread plugin, ajv 8.20.0, autoconsent 18.23.0 | 3,361 | 0 |
| the benign real-pages list (`tools/pages/real-pages.txt`, inline scripts) | 36 pages | 0 |
| live service workers of 15 sites | 15 | 3 (squoosh.app, excalidraw.com, vite-pwa-org.netlify.app: all workbox builds) |

On those 3 service workers the tier did not change: two stay clean (0.14), and squoosh.app was already suspect from
`script.exfil_beacon`. Generated service workers cannot be cleared by fingerprint. The loader in them is
`@surma/rollup-plugin-off-main-thread`'s `loader.ejs` template, filled in and minified per project with that
project's precache list, so no published file ever appears in them byte for byte.

## Not covered here

The HTML walker does not collect `<script>` elements inside `<head>` (visibility.ts), so scripts there are never
analysed. That predates this change.
