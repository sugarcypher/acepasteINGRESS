# Contributing to AcePaste Ingress

Thanks for helping. Ingress is maintained by one person, so small, focused changes are the easiest to review.

## Before you start

- Bugs and detection misses: open an [issue](https://github.com/sugarcypher/acepasteINGRESS/issues) with the smallest
  sample that reproduces it and the version (`npm ls @acepaste/ingress`, or the `engine` line on any receipt).
- Security vulnerabilities in Ingress itself: don't open an issue. See [SECURITY.md](SECURITY.md).
- Larger changes (a new pass, a new command, a change to verdicts or receipts): open an issue first so we can agree
  on the approach.

## Build and test

Node.js 20 or newer.

```bash
git clone https://github.com/sugarcypher/acepasteINGRESS.git
cd acepasteINGRESS
npm ci
npm run build
npm test
```

A few tests need macOS and `swiftc` and are skipped elsewhere. The timing test "pathological inputs stay linear" can
fail on a heavily loaded machine; rerun `node --test packages/core/dist/test/engine.test.js` on its own before
treating it as a real failure.

## Pull requests

- One change per pull request, with a test that fails before it and passes after.
- Keep the free gate's verdicts stable. If a change moves any verdict on the local evaluation sets (`npm run eval`),
  say so in the pull request and in `CHANGELOG.md` under `## Unreleased`.
- Describe what changed and how you checked it. Public claims about detection must match a measurement in `docs/`.
- Don't commit keys, `.env` files or real customer data. Test fixtures that look like secrets must be clearly fake.

## License

Ingress is under the [Functional Source License 1.1, Apache 2.0 future licence](LICENSE) (FSL-1.1-ALv2). By opening a
pull request you agree that your contribution is licensed under the same terms.

## Conduct

Be kind and constructive. See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
