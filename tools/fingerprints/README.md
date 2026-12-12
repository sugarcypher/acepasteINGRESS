# tools/fingerprints

Builds the data behind `packages/core/src/fingerprints.ts` (see docs/FINGERPRINTS.md). Network: registry.npmjs.org,
and api.github.com for the advisories. The engine itself never fetches any of it.

```sh
npm ci && npm run build
node tools/fingerprints/build.mjs          # index.json + known-benign.ts, from releases.json
node tools/fingerprints/advisories.mjs     # advisories.json (GITHUB_TOKEN optional)
npm run build && npm test
```

- `releases.json`: the releases to index. A package with `knownBenign.include` also contributes entries to the
  known-benign list: every file under that path that sets off a clearable kind, clearing exactly those kinds.
- `npm-release.mjs`: downloads one release. It checks the tarball against the registry's sha512 integrity and, where
  npm signed the release, the signature against `/-/npm/v1/keys`. It refuses the release when either fails.

Never edit the outputs by hand. A change to the known-benign list changes verdicts, so it changes the ruleset id at
release.
