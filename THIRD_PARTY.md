# Third-party material

| Material | Where | Source | License |
|---|---|---|---|
| AgentDojo ground-truth calls and tool schemas (extracted) | `corpus/agentdojo_*` | `agentdojo` 0.1.35, benchmark v1.2.1 (ethz-spylab/agentdojo) | MIT |
| BFCL v4 live data files and the calls built from them | `corpus/raw/bfcl/`, `corpus/bfcl_*` | ShishirPatil/gorilla at commit f7cf735 | Apache-2.0 |
| Cerbos AuthZEN service source, v0.58.0, and API docs page | `downloads/cerbos_authzen_svc_v0.58.0.go`, `downloads/cerbos-api-index.adoc` | cerbos/cerbos | Apache-2.0 |
| agentgateway `mcp-authzen` example config | `downloads/ag-authzen-config.yaml` | agentgateway/agentgateway v1.8.1 | Apache-2.0 |
| Release checksum files | `downloads/*checksums*`, `downloads/agentgateway.sha256` | the projects' GitHub releases | as published |
| elsarticle class and bibliography style | `paper/elsarticle.cls`, `paper/elsarticle-num.bst` | Elsevier | LPPL 1.3 |

The demo client secret in `downloads/ag-authzen-config.yaml` is part of agentgateway's upstream example and is not used by any experiment here.

The Cerbos, OpenFGA and agentgateway binaries are downloaded by `scripts/fetch_binaries.sh` and are not redistributed in this repo.
