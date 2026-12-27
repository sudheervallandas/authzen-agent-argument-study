"""Build concrete tool calls from the public BFCL v4 'live' categories.

Source: github.com/ShishirPatil/gorilla, berkeley-function-call-leaderboard/bfcl_eval/data,
pinned at COMMIT. 'Live' categories hold user-contributed real-world function schemas.
For each item we take the possible_answer ground truth and, for every parameter, the FIRST
accepted value; a parameter whose first accepted value is "" (meaning 'may be omitted') is
omitted. Output: corpus/bfcl_calls.jsonl, corpus/bfcl_meta.json.
"""
import hashlib, json, pathlib, urllib.request

COMMIT = "f7cf7359b7ac615a0b294831c5ba2bc95ee4a000"
BASE = f"https://raw.githubusercontent.com/ShishirPatil/gorilla/{COMMIT}/berkeley-function-call-leaderboard/bfcl_eval/data/"
CATS = ["BFCL_v4_live_simple", "BFCL_v4_live_multiple", "BFCL_v4_live_parallel", "BFCL_v4_live_parallel_multiple"]
OUT = pathlib.Path(__file__).resolve().parent
RAW = OUT / "raw" / "bfcl"

def fetch(rel):
    p = RAW / rel
    if not p.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(urllib.request.urlopen(BASE + rel, timeout=60).read())
    return p

def jl(p):
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]

def main():
    calls, files = [], {}
    for cat in CATS:
        q, a = fetch(cat + ".json"), fetch("possible_answer/" + cat + ".json")
        for p in (q, a):
            files[str(p.relative_to(OUT))] = hashlib.sha256(p.read_bytes()).hexdigest()
        schemas = {}
        for item in jl(q):
            schemas[item["id"]] = {f["name"]: f for f in item["function"]}
        for ans in jl(a):
            for step, gt in enumerate(ans["ground_truth"]):
                (fname, params), = gt.items()
                args = {}
                for k, accepted in params.items():
                    if not accepted: continue
                    v = accepted[0]
                    if v == "": continue
                    args[k] = v
                schema = schemas.get(ans["id"], {}).get(fname)
                calls.append({"source": "bfcl", "category": cat, "item_id": ans["id"], "step": step,
                              "tool": fname, "arguments": args,
                              "schema_params": sorted((schema or {}).get("parameters", {}).get("properties", {}).keys())})
    with open(OUT / "bfcl_calls.jsonl", "w") as fh:
        for c in calls: fh.write(json.dumps(c, sort_keys=True) + "\n")
    meta = {"repo": "ShishirPatil/gorilla", "commit": COMMIT, "categories": CATS, "n_calls": len(calls),
            "raw_sha256": files, "calls_sha256": hashlib.sha256((OUT / "bfcl_calls.jsonl").read_bytes()).hexdigest()}
    (OUT / "bfcl_meta.json").write_text(json.dumps(meta, indent=1))
    print(json.dumps({k: meta[k] for k in ("commit", "n_calls", "calls_sha256")}))

if __name__ == "__main__":
    main()
