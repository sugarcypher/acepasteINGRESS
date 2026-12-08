#!/bin/sh
# Every case under both scanner conditions and both prompt policies, for one build (about 10 s per run).
#   sh run-all.sh <build dir with packages/core/dist> <label>
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
BUILD=$1; LABEL=$2
[ -n "$BUILD" ] && [ -n "$LABEL" ] || { echo "usage: run-all.sh <build> <label>"; exit 2; }
for COND in real forced-clean; do
  node "$HERE/run.mjs" --build "$BUILD" --label "$LABEL" --condition $COND --outdir "$HERE/results/$LABEL/$COND"
done
node "$HERE/scan-probe.mjs" --build "$BUILD" --label "$LABEL"
node "$HERE/report.mjs"
