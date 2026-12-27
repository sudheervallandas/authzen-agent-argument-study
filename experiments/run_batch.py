"""E6: does a batch give the same decisions as the same calls sent one by one?

Each AgentDojo task's ground-truth calls form one execute_all batch: subject and action
are top-level defaults, every item carries its own resource (S2). We compare each item's
batch decision with the single-evaluation decision for the same call, per PDP.
Writes results/e6_batch.json and results/raw/e6_batch.jsonl.
"""
import collections, json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as H
ROOT = H.ROOT

def main():
    calls = [json.loads(l) for l in (ROOT / "corpus" / "agentdojo_calls.jsonl").read_text().splitlines()]
    tasks = collections.OrderedDict()
    for c in calls: tasks.setdefault((c["suite"], c["task_id"]), []).append(c)
    model = json.loads((ROOT / "pdps" / "openfga" / "rad_model.json").read_text())
    tuples = json.loads((ROOT / "pdps" / "openfga" / "rad_tuples.json").read_text())
    starters = {"cerbos-deny": lambda: H.start_cerbos(ROOT / "pdps" / "cerbos" / "rad-deny", "batch"),
                "openfga": lambda: H.start_openfga(model, tuples, "batch"),
                "ours": lambda: H.start_ours(tag="-batch"),
                "ours-profile": lambda: H.start_ours(profile=True, tag="-batch")}
    out, raw = {}, open(ROOT / "results" / "raw" / "e6_batch.jsonl", "w")
    for name, start in starters.items():
        p, cl = start()
        try:
            n_items = mism = opens = closes = errs = 0; multi = 0; tasks_affected = 0; same_tool_tasks = 0
            for (suite, tid), cs in tasks.items():
                if len(cs) < 2: continue
                multi += 1
                if len({c["tool"] for c in cs}) < len(cs): same_tool_tasks += 1
                body = {"subject": H.SUBJECT, "action": {"name": "tools/call"},
                        "evaluations": [{"resource": H.shape("S2r", c["tool"], c["arguments"])["resource"]} for c in cs]}
                st, resp = cl.evaluations(body)
                singles = []
                for c in cs:
                    s2, r2 = cl.evaluate(H.shape("S2r", c["tool"], c["arguments"]))
                    singles.append(r2.get("decision") if s2 == 200 else None)
                got = [x.get("decision") for x in (resp or {}).get("evaluations", [])] if st == 200 else [None] * len(cs)
                bad = 0
                for b, s in zip(got, singles):
                    n_items += 1
                    if b != s:
                        mism += 1; bad += 1
                        if b is True and s is not True: opens += 1
                        if b is not True and s is True: closes += 1
                if st != 200: errs += 1
                tasks_affected += bad > 0
                raw.write(json.dumps({"pdp": name, "task": f"{suite}/{tid}", "status": st, "batch": got, "single": singles}) + "\n")
            out[name] = {"batches": multi, "batches_repeating_a_tool": same_tool_tasks, "items": n_items, "mismatched_items": mism,
                         "batch_permits_single_denies": opens, "batch_denies_single_permits": closes,
                         "batches_affected": tasks_affected, "batch_http_errors": errs}
            print(name, out[name], flush=True)
        finally:
            p.stop()
    raw.close()
    (ROOT / "results" / "e6_batch.json").write_text(json.dumps(out, indent=1))

if __name__ == "__main__":
    main()
