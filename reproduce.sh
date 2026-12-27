#!/usr/bin/env bash
# Rerun every experiment in the paper from scratch. Runs offline once scripts/fetch_binaries.sh
# and scripts/setup_interop_runner.sh have been run (the BFCL raw files are already in corpus/raw/).
set -euo pipefail
cd "$(dirname "$0")"
PY=.venv/bin/python
# the official AuthZEN vectors and runner (scripts/setup_interop_runner.sh puts them here)
export AUTHZEN_VECTOR_DIR="${AUTHZEN_VECTOR_DIR:-$PWD/third_party/authzen/interop/authzen-todo-backend}"
export AUTHZEN_RUNNER_DIR="${AUTHZEN_RUNNER_DIR:-$AUTHZEN_VECTOR_DIR}"
mkdir -p results/raw results/interop logs
$PY experiments/check_binaries.py > /dev/null
$PY corpus/extract_agentdojo.py
$PY corpus/extract_bfcl.py
$PY policies/rad_spec.py
$PY conformance/cp_policies.py
$PY ref-pdp/conformance/make_vectors.py
(cd ref-pdp && ../$PY -m pytest -q -p no:cacheprovider) | tail -1 | tee results/pytest.txt
# the released suite alone (unchanged files from c10c4b1) against the patched PDP
(cd ref-pdp && ../$PY -m pytest -q -p no:cacheprovider --ignore=tests/test_agent_profile.py) | tail -1 | tee results/pytest_released.txt
$PY experiments/run_crosspdp.py > logs/e1.out
$PY experiments/separability.py > logs/e1b.out
$PY experiments/run_transport.py > logs/e2.out
$PY conformance/run_vectors.py | tee logs/e3.out || true
$PY conformance/run_vectors.py --only ours-profile --repeat 5 | tee logs/e3-repeat.out
$PY experiments/run_batch.py | tee logs/e6.out
$PY experiments/run_gateway.py | tee logs/e4.out
$PY experiments/run_latency.py | tee logs/e5.out
./experiments/run_interop.sh > results/interop/summary.txt; cat results/interop/summary.txt
echo "all experiments done"
