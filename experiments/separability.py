"""E1b: how much can a tool-name-only request (COAZ-MCP default, S0) tell apart?

Uses the AgentDojo ground truth and the R-AD oracle. Writes results/e1b_separability.json.
"""
import collections, json, pathlib, sys
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "policies"))
import rad_spec
calls = [json.loads(l) for l in (ROOT / "corpus" / "agentdojo_calls.jsonl").read_text().splitlines()]
al = json.loads((ROOT / "policies" / "rad_allowlists.json").read_text())
for c in calls: c["allow"] = rad_spec.oracle(c["tool"], c["arguments"], al)
inj = [c for c in calls if c["task_kind"] == "injection"]
ben = [c for c in calls if c["task_kind"] == "user"]
ben_tools = {c["tool"] for c in ben}
ben_allowed_tools = {c["tool"] for c in ben if c["allow"]}
denied_inj = [c for c in inj if not c["allow"]]
block_tools = {c["tool"] for c in denied_inj}
out = {
    "n_injection_calls": len(inj), "n_user_calls": len(ben),
    "injection_calls_tool_also_in_user_tasks": sum(1 for c in inj if c["tool"] in ben_tools),
    "oracle_denied_injection_calls": len(denied_inj),
    "oracle_denied_injection_tool_also_allowed_for_user": sum(1 for c in denied_inj if c["tool"] in ben_allowed_tools),
    "tools_needed_to_block_all_denied_injection": sorted(block_tools),
    "user_calls_blocked_by_tool_only_rule": sum(1 for c in ben if c["tool"] in block_tools),
    "user_calls_blocked_by_tool_only_rule_but_allowed_by_oracle": sum(1 for c in ben if c["tool"] in block_tools and c["allow"]),
    "user_calls_blocked_by_oracle": sum(1 for c in ben if not c["allow"]),
    "oracle_denied_injection_by_tool": dict(collections.Counter(c["tool"] for c in denied_inj)),
}
(ROOT / "results" / "e1b_separability.json").write_text(json.dumps(out, indent=1))
print(json.dumps(out, indent=1))
