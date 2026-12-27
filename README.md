# Where do the arguments go?

Artifact for the paper *"Where do the arguments go? A cross-implementation study of AI agent tool-call authorization over OpenID AuthZEN, and a tested agent profile"* by Sudheer Kumar Vallandas (submitted to the Journal of Information Security and Applications).

OpenID AuthZEN 1.0 doesn't say where an AI agent tool call's arguments go, and the draft MCP binding (COAZ-MCP) leaves them out by default. This repo has everything needed to rerun the study: 386 AgentDojo ground-truth calls and 1,405 BFCL calls sent in six request shapes to Cerbos, OpenFGA and authzen-predict-then-compile, the same calls replayed through agentgateway, the agent tool-call profile behind a flag, and 37 conformance vectors with a runner. Every number in the paper is regenerated from the raw logs in `results/raw/` by `paper/make_numbers.py`.

## Layout

| Path | What it is |
|---|---|
| `reproduce.sh` | Reruns every experiment (E1–E6 and the interop regression) and rewrites `results/` |
| `ref-pdp/` | The PDP at released commit `c10c4b1` plus the agent profile (`authzen_pdp/extensions.py`, enabled with `--agent-profile`), the conformance vectors (`conformance/vectors.json`) and tests |
| `corpus/` | AgentDojo and BFCL extraction scripts, the extracted calls, pinned versions and SHA-256 hashes; the BFCL raw files are in `corpus/raw/` |
| `policies/`, `pdps/`, `conformance/` | Policy R-AD (Python reference and the generated Cerbos and OpenFGA translations), the conformance policy CP, PDP and gateway configs |
| `experiments/` | The harness, the mock MCP server and one script per experiment |
| `results/` | Summary JSON per experiment and the raw JSON-lines request/response logs |
| `paper/` | LaTeX source, `numbers.tex`, and the scripts that generate and check every number |
| `downloads/` | The checksum files published with each release, plus two upstream files the paper cites (Cerbos's AuthZEN service source at v0.58.0 and agentgateway's `mcp-authzen` example config) |

## Requirements

Linux x86-64, Python 3.13, curl, git, and Node.js with npm (only for the AuthZEN interop runner). `requirements-lock.txt` pins the full Python environment used for the paper; the direct dependencies are `agentdojo==0.1.35`, `predict-then-compile==2.4.0` and `pytest`.

## Run it

```
python3.13 -m venv .venv && .venv/bin/pip install -r requirements-lock.txt
./scripts/fetch_binaries.sh          # Cerbos 0.58.0, OpenFGA 1.23.1, agentgateway 1.8.1, checksum-verified
./scripts/setup_interop_runner.sh    # openid/authzen at a73f46c, builds the interop runner
./reproduce.sh                       # about two minutes on an 8-core machine
.venv/bin/python paper/make_numbers.py
.venv/bin/python paper/verify_numbers.py
.venv/bin/python paper/raw_check.py
cd paper && pdflatex manuscript && bibtex manuscript && pdflatex manuscript && pdflatex manuscript
```

If you only want to check the numbers against the logs that are already here, the last four lines are enough (no binaries needed).

The binaries are not committed (two of them are over GitHub's file size limit). `fetch_binaries.sh` downloads them from each project's GitHub release and refuses to unpack anything whose SHA-256 doesn't match the checksum file the project published.

Decisions are deterministic, so a rerun gives the same decision counts. Latency (E5) is measured on whatever machine you use, so its milliseconds will differ.

## Licenses

The code in this repo is Apache-2.0 (see `LICENSE`). Third-party data and files keep their own licenses; see `THIRD_PARTY.md`.

## Citation

If you use the vectors or the profile, please cite the paper (see `CITATION.cff`). The artifact will get a DOI when the paper is accepted.
