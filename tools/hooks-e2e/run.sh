#!/bin/sh
# Runs the end-to-end hook test with no network: a fresh network namespace, loopback only.
#   tools/hooks-e2e/run.sh <ingress checkout, built> <label> <results.json>
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
exec unshare -rn sh -c "python3 '$HERE/lo-up.py' && env -u HTTPS_PROXY -u https_proxy -u HTTP_PROXY -u http_proxy -u ALL_PROXY -u NO_PROXY node '$HERE/run.mjs' --repo '$1' --label '$2' --out '$3' ${4:+--only $4}"
