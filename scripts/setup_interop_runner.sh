#!/usr/bin/env bash
# Fetch and build the AuthZEN working group's interop runner (authzen-todo-backend) at the
# commit the paper pins. Needs git, Node.js and npm. Used by experiments/run_interop.sh and by
# the ref-pdp tests that run the official vectors (they skip if this checkout is missing).
set -euo pipefail
cd "$(dirname "$0")/.."
COMMIT=a73f46c
mkdir -p third_party
if [ ! -d third_party/authzen/.git ]; then
  git clone --quiet https://github.com/openid/authzen.git third_party/authzen
fi
git -C third_party/authzen checkout --quiet "$COMMIT"
cd third_party/authzen/interop/authzen-todo-backend
npm install --silent --no-audit --no-fund
npx tsc
echo "interop runner built at $(pwd)/build/test/runner.js"
