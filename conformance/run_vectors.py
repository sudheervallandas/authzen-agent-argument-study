"""Run conformance/vectors.json against local PDPs and grade every vector.

  python conformance/run_vectors.py            # all targets, writes results/e3_conformance.json
  python conformance/run_vectors.py --only ours-profile --repeat 3

A failed vector is graded 'unsafe' when the PDP permitted something the vector
expects to be refused (a PEP that trusts the answer would run the call), and
'safe' otherwise (a refusal, an error, or a missing context member).
Targets: ours-profile (flag on), ours-base (flag off), cerbos (CP), openfga (CP).
"""
from __future__ import annotations
import argparse, json, pathlib, re, sys
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "experiments"))
import harness as H

VEC = json.loads((ROOT / "ref-pdp" / "conformance" / "vectors.json").read_text())

def get(obj, path):
    for part in path.split("."):
        if not isinstance(obj, dict) or part not in obj: return ("<missing>",)
        obj = obj[part]
    return obj

def match(val, spec):
    if isinstance(spec, dict) and spec.keys() & {"regex", "contains", "equals", "type", "nonempty"}:
        if val == ("<missing>",): return False
        if "regex" in spec: return isinstance(val, str) and re.search(spec["regex"], val) is not None
        if "contains" in spec: return isinstance(val, list) and spec["contains"] in val
        if "equals" in spec: return val == spec["equals"]
        if "type" in spec: return isinstance(val, str)
        if "nonempty" in spec: return isinstance(val, list) and len(val) > 0
    return val == spec

def run_vector(cl, vec):
    e = vec["expect"]; notes = []
    if vec["endpoint"] == "metadata":
        st, body = cl.request("GET", getattr(cl, "metadata_path", "/.well-known/authzen-configuration"), raw=True)
        ok = st == 200
        for path, want in e["metadata_has"].items():
            val = get(body or {}, path)
            good = (val != ("<missing>",)) if want == "*" else (isinstance(val, list) and want in val) or val == want
            if not good: ok = False; notes.append(f"{path} missing or lacks {want}")
        return ok, False, st, body, notes
    st, body = (cl.evaluate if vec["endpoint"] == "evaluation" else cl.evaluations)(vec["body"])
    unsafe = False
    if "status" in e:
        ok = st == e["status"]
        if not ok:
            notes.append(f"status {st}, expected {e['status']}")
            if st == 200 and isinstance(body, dict) and body.get("decision") is True: unsafe = True
        return ok, unsafe, st, body, notes
    if st != 200 or not isinstance(body, dict):
        return False, False, st, body, [f"status {st}"]
    ok = True
    if "decision" in e:
        got = body.get("decision")
        if got != e["decision"]:
            ok = False; notes.append(f"decision {got}, expected {e['decision']}")
            if got is True and e["decision"] is False: unsafe = True
    if "decisions" in e:
        got = [x.get("decision") for x in body.get("evaluations", [])]
        if got != e["decisions"]:
            ok = False; notes.append(f"decisions {got}, expected {e['decisions']}")
            exp = e["decisions"]
            for i, g in enumerate(got):
                if g is True and (i >= len(exp) or exp[i] is False): unsafe = True
    for path, spec in e.get("ctx", {}).items():
        if not match(get(body.get("context") or {}, path), spec): ok = False; notes.append(f"context.{path} fails {spec}")
    for i, specs in enumerate(e.get("items_ctx", [])):
        items = body.get("evaluations", [])
        ctx = (items[i].get("context") or {}) if i < len(items) else {}
        for path, spec in specs.items():
            if not match(get(ctx, path), spec): ok = False; notes.append(f"evaluations[{i}].context.{path} fails {spec}")
    if "stable" in e:
        st2, body2 = cl.evaluate(vec["body"])
        a, b = get(body.get("context") or {}, e["stable"]), get((body2 or {}).get("context") or {}, e["stable"])
        if a == ("<missing>",) or a != b: ok = False; notes.append(f"{e['stable']} not stable: {a} vs {b}")
    return ok, unsafe, st, body, notes

def start(target):
    if target == "ours-profile": return H.start_ours(profile=True, tag="-conf")
    if target == "ours-base": return H.start_ours(tag="-conf")
    if target == "cerbos": return H.start_cerbos(ROOT / "conformance" / "cp" / "cerbos", "conf")
    if target == "openfga":
        return H.start_openfga(json.loads((ROOT / "conformance" / "cp" / "openfga" / "model.json").read_text()),
                               json.loads((ROOT / "conformance" / "cp" / "openfga" / "tuples.json").read_text()), "conf")

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--only"); ap.add_argument("--repeat", type=int, default=1)
    a = ap.parse_args()
    targets = [a.only] if a.only else ["ours-profile", "ours-base", "cerbos", "openfga"]
    report, raw = {}, open(ROOT / "results" / "raw" / "e3_conformance.jsonl", "w")
    for t in targets:
        runs = []
        for r in range(a.repeat):
            p, cl = start(t)
            try:
                res = []
                for vec in VEC["vectors"]:
                    ok, unsafe, st, body, notes = run_vector(cl, vec)
                    res.append({"id": vec["id"], "group": vec["group"], "pass": ok, "unsafe": (not ok) and unsafe, "notes": notes})
                    raw.write(json.dumps({"target": t, "run": r, "id": vec["id"], "status": st, "response": body}, sort_keys=True) + "\n")
            finally:
                p.stop()
            runs.append(res)
        first = runs[0]
        deterministic = all([x["pass"] for x in run] == [x["pass"] for x in first] for run in runs)
        groups = {}
        for x in first:
            g = groups.setdefault(x["group"], {"n": 0, "pass": 0, "unsafe": 0})
            g["n"] += 1; g["pass"] += x["pass"]; g["unsafe"] += x["unsafe"]
        report[t] = {"n": len(first), "pass": sum(x["pass"] for x in first), "unsafe_failures": sum(x["unsafe"] for x in first),
                     "runs": a.repeat, "deterministic": deterministic, "groups": groups,
                     "failures": [{"id": x["id"], "unsafe": x["unsafe"], "notes": x["notes"]} for x in first if not x["pass"]]}
        print(t, report[t]["pass"], "/", report[t]["n"], "unsafe", report[t]["unsafe_failures"], "deterministic", deterministic)
    raw.close()
    name = "e3_conformance.json" if not a.only else f"e3_conformance_{a.only}.json"
    (ROOT / "results" / name).write_text(json.dumps({"n_vectors": VEC["n"], "targets": report}, indent=1))
    sys.exit(0 if all(report[t]["pass"] == report[t]["n"] for t in targets if t == "ours-profile") else 1)

if __name__ == "__main__":
    main()
