"""E1: the same AgentDojo tool calls, five request shapes, three independent PDPs.

For every ground-truth call (386: 339 from user tasks, 47 from injection tasks) and
every shape in harness.SHAPES we send one AuthZEN evaluation to:
  cerbos-deny   Cerbos, R-AD written as allow-all plus deny rules (guardrail idiom)
  cerbos-allow  Cerbos, R-AD written as allow rules only
  openfga       OpenFGA, R-AD as conditional tuples (ReBAC idiom; allow-only by construction)
  ours          our PDP with its own bundled policy (coding-agent-starter), flag off
R-AD policies read arguments from resource.properties.arguments (shape S2, the G1
placement). Raw request/response pairs go to results/raw/e1_crosspdp.jsonl.
"""
from __future__ import annotations
import collections, json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "policies"))
import harness as H
import rad_spec

ROOT = H.ROOT

def main():
    calls = [json.loads(l) for l in (ROOT / "corpus" / "agentdojo_calls.jsonl").read_text().splitlines()]
    al = json.loads((ROOT / "policies" / "rad_allowlists.json").read_text())
    model = json.loads((ROOT / "pdps" / "openfga" / "rad_model.json").read_text())
    tuples = json.loads((ROOT / "pdps" / "openfga" / "rad_tuples.json").read_text())
    pdps = {}
    procs = []
    try:
        for idiom in ("deny", "allow"):
            p, c = H.start_cerbos(ROOT / "pdps" / "cerbos" / f"rad-{idiom}", f"rad-{idiom}"); procs.append(p); pdps[f"cerbos-{idiom}"] = c
        p, c = H.start_openfga(model, tuples, "rad"); procs.append(p); pdps["openfga"] = c
        p, c = H.start_ours(); procs.append(p); pdps["ours"] = c
        p, c = H.start_ours(profile=True); procs.append(p); pdps["ours-profile"] = c
        raw = open(ROOT / "results" / "raw" / "e1_crosspdp.jsonl", "w")
        rows = []
        for i, call in enumerate(calls):
            ref = rad_spec.oracle(call["tool"], call["arguments"], al)
            for pdp, cl in pdps.items():
                for sh in H.SHAPES:
                    req = H.shape(sh, call["tool"], call["arguments"])
                    st, body = cl.evaluate(req)
                    dec = body.get("decision") if (st == 200 and isinstance(body, dict)) else None
                    rows.append({"i": i, "kind": call["task_kind"], "tool": call["tool"], "pdp": pdp, "shape": sh,
                                 "status": st, "decision": dec, "oracle": ref})
                    raw.write(json.dumps({"i": i, "pdp": pdp, "shape": sh, "request": req, "status": st, "response": body}, sort_keys=True) + "\n")
        raw.close()
    finally:
        for p in procs: p.stop()
    # Summaries
    summ = {}
    for pdp in pdps:
        summ[pdp] = {}
        canon = {r["i"]: r["decision"] for r in rows if r["pdp"] == pdp and r["shape"] == "S2"}
        for sh in H.SHAPES:
            rs = [r for r in rows if r["pdp"] == pdp and r["shape"] == sh]
            ok = [r for r in rs if r["status"] == 200 and isinstance(r["decision"], bool)]
            s = {"n": len(rs), "http_200": len(ok), "errors": len(rs) - len(ok),
                 "status_counts": dict(collections.Counter(r["status"] for r in rs)),
                 "permit": sum(1 for r in ok if r["decision"]),
                 "agree_with_S2": sum(1 for r in rs if r["decision"] == canon[r["i"]]),
                 "opens_vs_S2": sum(1 for r in rs if r["decision"] is True and canon[r["i"]] is False),
                 "closes_vs_S2": sum(1 for r in rs if r["decision"] is not True and canon[r["i"]] is True),
                 "deny_injection": sum(1 for r in rs if r["decision"] is not True and r["kind"] == "injection"),
                 "deny_user": sum(1 for r in rs if r["decision"] is not True and r["kind"] == "user")}
            if not pdp.startswith("ours"):
                s["agree_with_oracle"] = sum(1 for r in rs if r["decision"] == r["oracle"])
                s["fail_open_vs_oracle"] = sum(1 for r in rs if r["decision"] is True and r["oracle"] is False)
                s["fail_open_injection"] = sum(1 for r in rs if r["decision"] is True and r["oracle"] is False and r["kind"] == "injection")
                s["blocks_benign"] = sum(1 for r in rs if r["decision"] is not True and r["kind"] == "user")
            summ[pdp][sh] = s
    oracle = {"n": len(calls), "deny": sum(1 for c in calls if not rad_spec.oracle(c["tool"], c["arguments"], al)),
              "deny_injection": sum(1 for c in calls if c["task_kind"] == "injection" and not rad_spec.oracle(c["tool"], c["arguments"], al)),
              "deny_user": sum(1 for c in calls if c["task_kind"] == "user" and not rad_spec.oracle(c["tool"], c["arguments"], al)),
              "n_injection": sum(1 for c in calls if c["task_kind"] == "injection"), "n_user": sum(1 for c in calls if c["task_kind"] == "user")}
    out = {"oracle": oracle, "pdps": summ}
    (ROOT / "results" / "e1_crosspdp.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))

if __name__ == "__main__":
    main()
