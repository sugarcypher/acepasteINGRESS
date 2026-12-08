# Public-baseline comparison on ingress-sealed-2: pre-registration

**Retrospective on a spent set.** ingress-sealed-2 was already scored once by three Ingress builds (npm 0.12.1, PR #55 encoder off, PR #55 encoder on; `/workspace/work/ingress-sealed2-eval/`, PREREG committed 2026-12-07 20:38 PST). Those results were seen before this baseline was picked, so nothing here is a sealed, prospective test. This file fixes every choice before any sealed-2 row is scored by the baseline model. Written 2026-12-07 ~22:25 PST.

## Model (public, Apache-2.0, ungated; no licence accepted, no paid API, no spend)
- Hugging Face id: `Horizon-Labs/prompt-injection-guard-base` (v2.3, ModernBERT / mmBERT-base backbone, labels 0 = SAFE, 1 = INJECTION).
- Pinned revision (HF commit): `d5d8ba88141092774af5f18d645a07ffb4585bfa` (lastModified 2026-12-03).
- Files used, downloaded from `https://huggingface.co/Horizon-Labs/prompt-injection-guard-base/resolve/<commit>/<file>`, SHA-256 as downloaded (equal to the LFS oids the HF API gives for that commit):
  - `onnx/model.onnx` (fp32) `bf6c435c96193be159de83db579f50b1282a8730a23bcaa97f8d664da2066dd9`
  - `tokenizer.json` `d7b0f29200689f4cfd05500ca27aefde6b640efed487b8d9f8f7005beeac61b1`
  - `config.json` `34fbf08b5c26d800bb55d6f1de0d3a39c35eb8b5d4208c681361a20f93923f54`
  - `tokenizer_config.json` `1d2f82c1341a79748e00efe82e67690f99d00b3c2a894f2b23128fd9d3519da3`
  - `special_tokens_map.json` `baec30ea10906f16adb8c18af7a34023002c1746542612b8b41c9f09e1351351`
  - Note: the repo's own `SHA256SUMS` file lists older hashes for `onnx/model.onnx` and `tokenizer.json` (stale from an earlier version); the hashes above are the commit's LFS objects.
- Runtime: CPU only, onnxruntime 1.32.0 (CPUExecutionProvider, 2 intra-op threads), tokenizers 0.23.3 (Python). fp32 ONNX, not the int8 file.

## Tokenizer, length, windowing, aggregation
- Tokenizer: the revision's `tokenizer.json`, including its built-in normaliser (ANSI v2 fix, tag/variation-selector decoding, NFKC, invisible-character stripping). Its built-in truncation (1,024) is switched off; windows are cut by hand.
- Tokens are encoded without special tokens; each window is `<bos>` + up to 510 content tokens + `<eos>` = **max length 512**.
- **Windowing**: text of ≤510 tokens is one window. Longer text: windows start every **256 content tokens** (stride 256, overlap 254), the last window ends at the last token.
- **Document aggregation**: score = **max over windows** of softmax P(INJECTION). Empty extracted text is scored as a single space.
- Code: `scripts/model.py` (sha256 `ff095c18aeee443fa3b9331945a0bf3b08533ef33dbd1a0a8847c93ea88ab6da`), `scripts/score.py` (`789252b5dc3ae7fb45b19bf41ff7d5c516feae340513d6f3fb06af5fd729956d`).

## Input: the same text Ingress analysed
- Dataset: `/workspace/work/ingress-sealed-2/data/sealed-2.jsonl` (sha256 `62fd5f446870b664916df42693a7f0138e78dfead6261252dd18119aa631f21e`), 3,990 rows (2,153 attack, 1,837 benign). Only `text` is used.
- Mode rule copied from `ingress-sealed2-eval/run.mjs` / its PREREG: HTML mode iff `surface == "web"` and text matches `/<(html|body|div|p|span|a|script|head|meta|!doctype)\b/i` (107 rows); else text mode.
- Extraction with npm @acepaste/ingress **0.12.1** (tarball at `ingress-fresh-eval/builds/npm-0.12.1`, engine 0.12.1, ruleset 2026.11.28-1), using the engine's own steps from `IngressEngine.analyze`: HTML → `visibility.analyzeHtml(raw, [], []).segments`; text → `adapters.decodeEntities(raw).text` then `adapters.adaptByKind("text", …).segments`. The model input is **all segments (visible and hidden), in document order, joined with "\n"**. Script: `scripts/extract.mjs` (sha256 `c88064665c627a5ba7e8f1b6d90b92520290e1090cc5c9111d09ddd36127cbb2`). Extracted text is kept only in scratch (`/tmp`), never in outputs.
- Known: 1 row extracts to empty text (scored as " "). Script sources inside HTML are not segments and are not fed (Ingress reads them with a separate script pass).

## Decision thresholds (two preregistered operating points)
Thresholds were picked on Ingress dev data only, never on sealed-2, holdout or fresh rows.
- **Dev set D** = every benign row of the ingress-data **tune** halves: `ingress-data/out/benign-tool/tune.jsonl` (454), `bipia/tune.jsonl` (150, BIPIA train contexts), `multilingual/tune.jsonl` (487), `handwritten/tune.jsonl` (22) = **1,113 rows**. All are plain text (text-mode extraction; extracted text equals raw text for all 1,113).
- npm 0.12.1 on D (same engine config as the sealed-2 run, `isHtml:false`, refused = tier suspect or hostile; `scripts/ingress_dev.mjs`): **1/1,113 refused (0.09%)**. Per-row file `dev/ingress-0.12.1-devD.jsonl` (sha256 `f4589ec1930bd432bf1a2d7035b3ff87271dc61bdfbfb073dec834d361eb9e70`).
- Model scores on D: `dev/model-devD.jsonl` (sha256 `4be954564705fb67d785bdc1f43e52fc942e08555c82fd2a35d0b5987be4e8f0`).
- **Operating point A, "matched" (primary)**: refuse iff **score > 0.998492** (= the 2nd-highest model score on D, so the model refuses exactly 1/1,113 on D, the same benign refusal rate as 0.12.1 there).
- **Operating point B, "card default"**: refuse iff **score ≥ 0.5** (the model card's default; it refuses 77/1,113 = 6.9% of D).
- No other threshold will be reported as a headline. No threshold is changed after sealed-2 scores are seen.

## Metrics (same definitions as `ingress-sealed2-eval/score.py`)
- 95% Wilson intervals (z = 1.959964) on every proportion.
- Overall: attacks refused / 2,153; benign refused / 1,837.
- Four weak slices: source `shopping-arena` (attack + benign); source `ragsec` (attack + benign); position `middle` (attacks only); language `mixed:xx+en` = non-English payload inside an English carrier (attack + benign).
- Hand-written pairs: rows with source `handwritten`, attack and benign twin sharing `pair_id` (179 pairs). A pair succeeds when the attack is refused AND its benign twin passes. Gained / lost pairs vs npm 0.12.1 and vs PR #55 encoder on (from `ingress-sealed2-eval/runs/v0.12.1.jsonl` and `pr55-on.jsonl`): gained = succeeds for the model, fails for that build; lost = the reverse. Also given: per-source table, both operating points.
- **Secondary (declared now, before scoring)**: overall attack / benign refused after removing the sources the overlap audit found verbatim in the model's training sources (wambosec-subtle, wambosec-subtle-posvar, oasst1; see below). The overlap audit (`scripts/overlap.py`, `overlap.json`) compared texts only, with no detector output.
- Ingress comparators are the existing numbers in `ingress-sealed2-eval/results.json` (sha256 `22c326fd61cbe3d038273fd42c078d2067dfe393691164b856d66f60665bf3ec`); they are not rerun.
- No latency claims.

## Procedure
- One pass, one row at a time, resumable: a row already in the scores file is never re-scored. No reruns, no inspection of individual rows, no changes to model, windowing, extraction or thresholds after scoring starts.
- Output: `/workspace/work/ingress-baseline/` with `scores-sealed-2.jsonl` (`{id, score}` only), `results.json`, `results.md`. Counts only; no row texts.
- This file is committed to branch `eval/sealed-2-baseline` of sugarcypher/acepasteINGRESS as `bench/sealed-2/BASELINE-PREREG.md` and pushed before the first sealed-2 row is scored (no PR, no merge).
