
"""Recompute headline results straight from the raw JSON-lines logs and compare with results/*.json."""
import json, pathlib, sys, collections
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "policies"))
import rad_spec
R = ROOT / "results"
def rows(n): return [json.loads(l) for l in (R / "raw" / n).read_text().splitlines() if l.strip()]
calls = [json.loads(l) for l in (ROOT / "corpus" / "agentdojo_calls.jsonl").read_text().splitlines()]
al = json.loads((ROOT / "policies" / "rad_allowlists.json").read_text())
orc = [rad_spec.oracle(c["tool"], c["arguments"], al) for c in calls]
bad = []
def chk(label, a, b):
    ok = a == b
    print(("ok  " if ok else "BAD ") + f"{label}: raw={a} summary={b}")
    if not ok: bad.append(label)

e1 = json.loads((R / "e1_crosspdp.json").read_text())
chk("oracle deny", sum(1 for o in orc if not o), e1["oracle"]["deny"])
chk("oracle deny injection", sum(1 for o, c in zip(orc, calls) if not o and c["task_kind"] == "injection"), e1["oracle"]["deny_injection"])
g = collections.defaultdict(list)
for r in rows("e1_crosspdp.jsonl"): g[(r["pdp"], r["shape"])].append(r)
for pdp, shapes in e1["pdps"].items():
    for sh, s in shapes.items():
        rs = sorted(g[(pdp, sh)], key=lambda r: r["i"])
        dec = [ (r["response"].get("decision") if (r["status"] == 200 and isinstance(r["response"], dict)) else None) for r in rs]
        perm = [d is True for d in dec]
        chk(f"e1 {pdp} {sh} n", len(rs), s["n"])
        chk(f"e1 {pdp} {sh} permit", sum(perm), s["permit"])
        chk(f"e1 {pdp} {sh} errors", sum(1 for r in rs if r["status"] != 200), s["errors"])
        if "agree_with_oracle" in s:
            chk(f"e1 {pdp} {sh} agree", sum(1 for d, o in zip(dec, orc) if d is not None and d == o), s["agree_with_oracle"])
            chk(f"e1 {pdp} {sh} fail_open", sum(1 for d, o in zip(dec, orc) if d is True and not o), s["fail_open_vs_oracle"])
            chk(f"e1 {pdp} {sh} fail_open_injection", sum(1 for d, o, c in zip(dec, orc, calls) if d is True and not o and c["task_kind"] == "injection"), s["fail_open_injection"])
            chk(f"e1 {pdp} {sh} blocks_benign", sum(1 for d, c in zip(dec, calls) if d is not True and c["task_kind"] == "user"), s["blocks_benign"])

e2 = json.loads((R / "e2_transport.json").read_text())
g2 = collections.defaultdict(list)
for r in rows("e2_transport.jsonl"): g2[(r["corpus"], r["pdp"], r["shape"])].append(r)
for k, s in e2["transport"].items():
    rs = g2[tuple(k.split("/"))]
    chk(f"e2 {k} rejected", sum(1 for r in rs if r["status"] != 200), s["rejected"])

e4 = json.loads((R / "e4_gateway.json").read_text())
g4 = collections.defaultdict(list)
for r in rows("e4_gateway.jsonl"): g4[(r["pdp"], r["body"])].append(r)
for k, s in e4.items():
    pdp, body = k.split("/")
    rs = sorted(g4[(pdp, body)], key=lambda r: r["i"])
    fwd = [bool(r["forwarded"]) for r in rs]
    chk(f"e4 {k} n", len(rs), s["n"])
    chk(f"e4 {k} forwarded", sum(fwd), s["forwarded"])
    chk(f"e4 {k} forwarded_oracle_deny", sum(1 for f, o in zip(fwd, orc) if f and not o), s["forwarded_oracle_deny"])
    chk(f"e4 {k} forwarded_oracle_deny_injection", sum(1 for f, o, c in zip(fwd, orc, calls) if f and not o and c["task_kind"] == "injection"), s["forwarded_oracle_deny_injection"])
    chk(f"e4 {k} blocked_oracle_allow", sum(1 for f, o in zip(fwd, orc) if not f and o), s["blocked_oracle_allow"])
    chk(f"e4 {k} agree", sum(1 for f, o in zip(fwd, orc) if f == o), s["agree_with_oracle"])

e6 = json.loads((R / "e6_batch.json").read_text())
g6 = collections.defaultdict(list)
for r in rows("e6_batch.jsonl"): g6[r["pdp"]].append(r)
for pdp, s in e6.items():
    rs = g6[pdp]
    chk(f"e6 {pdp} batches", len(rs), s["batches"])
    chk(f"e6 {pdp} items", sum(len(r["single"]) for r in rs), s["items"])
    chk(f"e6 {pdp} mismatched", sum(sum(1 for a, b in zip(r["batch"], r["single"]) if a != b) for r in rs), s["mismatched_items"])
print("BAD:", bad if bad else "none")
sys.exit(1 if bad else 0)
