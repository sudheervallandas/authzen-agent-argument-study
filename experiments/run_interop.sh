#!/usr/bin/env bash
# Regression: the upgraded PDP (todo mode) against the AuthZEN WG interop runner, all three suites.
# The runner is the WG's authzen-todo-backend test runner; scripts/setup_interop_runner.sh builds it.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUNNER="${AUTHZEN_RUNNER_DIR:-$ROOT/third_party/authzen/interop/authzen-todo-backend}"
PORT=18181
cd "$ROOT/ref-pdp"
"$ROOT/.venv/bin/python" -m authzen_pdp --mode todo --host 127.0.0.1 --port $PORT > "$ROOT/logs/interop-pdp.log" 2>&1 &
PID=$!
trap 'kill $PID' EXIT
sleep 1.5
mkdir -p "$ROOT/results/interop"
for v in authorization-api-1_0-00 authorization-api-1_0-01 authorization-api-1_0-02; do
  (cd "$RUNNER" && node build/test/runner.js "http://127.0.0.1:$PORT" "$v" markdown) > "$ROOT/results/interop/$v.md" 2>&1 || true
  echo "$v PASS=$(grep -c 'bgColor="green">PASS' "$ROOT/results/interop/$v.md") FAIL=$(grep -c 'bgColor="red"' "$ROOT/results/interop/$v.md" || true)"
done
