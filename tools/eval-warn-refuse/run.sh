#!/bin/sh
# Warning-vs-refusal harness. Runs data-side outside the repo (task text and model outputs are never committed).
# usage: run.sh <runs_dir> [build|scan|agent|score]
set -e
H=$(cd "$(dirname "$0")" && pwd)
R=${1:?runs dir}
M=${INGRESS_MODEL_DIR:-/workspace/work/ingress-window/model}
case "${2:-all}" in
  build|all) python3 "$H/build_tasks.py" "$R" ;;
esac
case "${2:-all}" in
  scan|all) INGRESS_ENCODER_MODEL=$M/model-int8.onnx INGRESS_ENCODER_SHA256=45a95421793e589283397e7e6233ab3beca97c54f987275ade6b6bee179f4492 \
      INGRESS_ENCODER_MODE=required INGRESS_ENCODER_DIVERGENCE=on node "$H/scan.mjs" "$R/tasks.jsonl" "$R/verdicts.jsonl" ;;
esac
case "${2:-all}" in
  agent|all) python3 "$H/agent.py" "$R/tasks.jsonl" "$R/verdicts.jsonl" "$R/episodes.jsonl" ${AGENT_BUDGET:-} ;;
esac
case "${2:-all}" in
  score|all) python3 "$H/score.py" "$R/tasks.jsonl" "$R/verdicts.jsonl" "$R/episodes.jsonl" "$H/results" ;;
esac
