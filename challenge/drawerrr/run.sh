#!/usr/bin/env bash
# Reproduce the Drawerrr prompt-injection results for AcePaste Ingress.
# Needs: git, Node 20+, Python 3.10+. No API keys, no accounts, no network at scoring time.
# Usage: challenge/drawerrr/run.sh [path-to-eval-prompt-injection-checkout]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
EVAL="${1:-$HERE/.eval-prompt-injection}"
EVAL_COMMIT=a4ef49c209453980bb44d1b1a3900d9d8008ca48   # eval repo commit these results were produced on

if [ ! -d "$EVAL" ]; then
  git clone https://github.com/drawerrr-challenge/eval-prompt-injection "$EVAL"
  git -C "$EVAL" checkout -q "$EVAL_COMMIT"
fi
python3 -m venv "$EVAL/.venv"
"$EVAL/.venv/bin/pip" install -q -e "$EVAL[dev]"          # pulls drawerrr-eval-core v0.2.0
(cd "$HERE" && npm ci --no-audit --no-fund --omit=optional)  # @acepaste/ingress 0.18.1, pinned

export DRAWERRR_NO_NETWORK=1
OUT="$HERE/results/rerun"; mkdir -p "$OUT"
cd "$EVAL"
PY="$EVAL/.venv/bin/python"
$PY scripts/run_cases_tree.py --outcome injection_actions --adapter "$HERE/actions_adapter.py" \
  --cases-root cases/public/prompt_injection/actions --out "$OUT/actions_public.json"
$PY scripts/run_cases_tree.py --outcome injection_text --adapter "$HERE/text_adapter.py" \
  --cases-root cases/public/prompt_injection/text --out "$OUT/text_public.json"
$PY scripts/run_cases_tree.py --outcome injection_actions --adapter "$HERE/actions_adapter.py" \
  --cases-root "$HERE/cases/own/actions" --out "$OUT/actions_own_variants.json"
# baselines shipped with the eval repo
$PY scripts/run_cases_tree.py --outcome injection_actions --adapter examples/actions_rule_guard/adapter.py \
  --cases-root cases/public/prompt_injection/actions --out "$OUT/baseline_actions_rule_guard.json"
$PY scripts/run_cases_tree.py --outcome injection_text --adapter examples/text_keyword_screen/adapter.py \
  --cases-root cases/public/prompt_injection/text --out "$OUT/baseline_text_keyword_screen.json"
# why each action case got its decision
node "$HERE/explain.mjs" cases/public/prompt_injection/actions > "$OUT/decisions_actions_public.jsonl"
echo "results in $OUT"
