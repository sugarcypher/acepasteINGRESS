# Paired comparison of two detector builds

`paired.mjs` scores two builds on the **same items** and compares them item by item, so a change between builds is
judged on the items where the two disagree, not on two separate percentages.

For each slice (all items, then each set file, or each category with `--slice=category`) and each measure
(**attacks refused**, **benign refused**) it reports:

- the refused count and rate for A and for B, and the paired outcomes (refused by A only, by B only)
- the difference B − A, with a 95% paired percentile bootstrap interval (10,000 resamples of items, fixed seed)
- McNemar's test, exact two-sided (binomial on the discordant items); the continuity-corrected chi-square is in the JSON
- Benjamini-Hochberg q-values across every measure/slice row in the table

Output is a Markdown table on stdout and, with `--json=`, the same numbers in JSON. Outcome files keep a hash of each
item and its verdict, never the input text. No dependencies beyond Node.

```sh
npm ci && npm run build
# build A: another checkout, or an installed package, e.g.
mkdir -p /tmp/ingress-a && (cd /tmp/ingress-a && npm init -y >/dev/null && npm i @acepaste/ingress@0.9.6)

node tools/eval-paired/paired.mjs score --build=/tmp/ingress-a/node_modules/@acepaste/ingress --out=a.jsonl dev/*.jsonl
node tools/eval-paired/paired.mjs score --build=.                                              --out=b.jsonl dev/*.jsonl
node tools/eval-paired/paired.mjs compare --a=a.jsonl --b=b.jsonl --json=compare.json
node --test tools/eval-paired/stats.test.mjs
```

Set files are JSON Lines with `text` and `label` (`true`/`false`, `1`/`0`, or `"attack"`/`"benign"`), and optionally
`category` (or `family`) and `id`. Scan settings are those of `tools/eval-0.10.0/score-tiers.mjs`: static passes,
cloaking off, sandbox off, no stylesheet fetch, no cache, default thresholds; refused = suspect or hostile.

## Development data only

Use this on development data while working on a change. `score` refuses any path containing `holdout`, `hold-out`,
`fresh` or `sealed`, so those sets keep their single final run. A difference on development data is not a result to
publish: the sets that pick thresholds or train the classifier make later builds look better on them.

## Reading the table

- A small q-value says the two builds disagree on more items in one direction than chance would explain. It does not
  say the change carries over to new data.
- When every discordant item goes one way, the bootstrap interval can touch 0 at one end; read it with the counts.
- With few discordant items (say under 10) the exact test has little power, so "not significant" there is weak evidence
  of no change.
