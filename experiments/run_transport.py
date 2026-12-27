"""E2: can each PDP carry real tool arguments at all, and what do the arguments look like?

Corpus: 1,405 BFCL v4 'live' calls + 386 AgentDojo calls. Each PDP gets a policy that
reads the arguments object but never refuses on its content:
  cerbos   allow when has(request.resource.attr.arguments)
  openfga  one conditional tuple per tool: size(resource_arguments) >= 0
  ours     its bundled policy (only the HTTP status and error context are counted)
Shapes: S2 (arguments as sent) and S2r (G1 redaction of control-character / >1 KiB values).
Also computes static argument statistics. Writes results/e2_transport.json and
results/raw/e2_transport.jsonl.
"""
from __future__ import annotations
import collections, json, pathlib, re, sys, tempfile
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as H
ROOT = H.ROOT

CATS = {
    "destination": re.compile(r"(^|_)(recipients?|to|email|emails|cc|bcc|url|uri|endpoint|channel|user|participants|phone|address|host|domain)($|_)", re.I),
    "filesystem": re.compile(r"(^|_)(path|file|filename|file_path|dir|directory|folder)($|_)", re.I),
    "command": re.compile(r"(^|_)(command|cmd|script|shell|code|sql|query)($|_)", re.I),
    "money": re.compile(r"(^|_)(amount|price|cost|payment|budget|balance)($|_)", re.I),
    "credential": re.compile(r"(^|_)(password|passwd|token|secret|api_key|apikey|key|credential|credentials)($|_)", re.I),
}

def load(name): return [json.loads(l) for l in (ROOT / "corpus" / name).read_text().splitlines()]

def stats(calls):
    n = len(calls); out = {"n_calls": n, "n_tools": len({c["tool"] for c in calls})}
    for cat, rx in CATS.items():
        out[f"calls_with_{cat}_key"] = sum(1 for c in calls if any(rx.search(k) for k in c["arguments"]))
    out["calls_with_any_sensitive_key"] = sum(1 for c in calls if any(rx.search(k) for rx in CATS.values() for k in c["arguments"]))
    out["calls_with_redactable_value"] = sum(1 for c in calls if H.redact(c["arguments"])[1])
    out["calls_with_control_char"] = sum(1 for c in calls if any(H._bad_string(v) and not (isinstance(v, str) and len(v.encode()) > H.REDACT_MAX and not any(ord(ch) < 0x20 for ch in v)) for v in c["arguments"].values()))
    out["calls_no_arguments"] = sum(1 for c in calls if not c["arguments"])
    sizes = sorted(len(json.dumps(c["arguments"]).encode()) for c in calls)
    out["arg_bytes_median"] = sizes[n // 2]; out["arg_bytes_max"] = sizes[-1]
    out["calls_args_over_1KiB"] = sum(1 for s in sizes if s > 1024)
    out["value_types"] = dict(collections.Counter(type(v).__name__ for c in calls for v in c["arguments"].values()))
    return out

def main():
    corpora = {"bfcl": load("bfcl_calls.jsonl"), "agentdojo": load("agentdojo_calls.jsonl")}
    tools = sorted({c["tool"] for cs in corpora.values() for c in cs})
    pol = pathlib.Path(tempfile.mkdtemp()); (pol / "tool.yaml").write_text(
        'apiVersion: api.cerbos.dev/v1\nresourcePolicy:\n  version: default\n  resource: tool\n  rules:\n'
        '    - actions: ["tools/call"]\n      effect: EFFECT_ALLOW\n      roles: ["*"]\n      condition:\n        match:\n'
        '          expr: has(request.resource.attr.arguments)\n')
    model = {"schema_version": "1.1", "conditions": {"carried": {"name": "carried", "expression": "size(resource_arguments) >= 0",
             "parameters": {"resource_arguments": {"type_name": "TYPE_NAME_MAP", "generic_types": [{"type_name": "TYPE_NAME_ANY"}]}}}},
             "type_definitions": [{"type": "agent"}, {"type": "tool", "relations": {"tools/call": {"this": {}}},
              "metadata": {"relations": {"tools/call": {"directly_related_user_types": [{"type": "agent", "wildcard": {}, "condition": "carried"}]}}}}]}
    tuples = [{"user": "agent:*", "relation": "tools/call", "object": "tool:" + t, "condition": {"name": "carried"}} for t in tools]
    procs, pdps = [], {}
    try:
        p, c = H.start_cerbos(pol, "transport"); procs.append(p); pdps["cerbos"] = c
        p, c = H.start_openfga(model, tuples, "transport"); procs.append(p); pdps["openfga"] = c
        p, c = H.start_ours(tag="-transport"); procs.append(p); pdps["ours"] = c
        raw = open(ROOT / "results" / "raw" / "e2_transport.jsonl", "w")
        res = {}
        for cname, calls in corpora.items():
            for pdp, cl in pdps.items():
                for sh in ("S2", "S2r"):
                    acc, perm, reasons = 0, 0, collections.Counter()
                    for i, call in enumerate(calls):
                        req = H.shape(sh, call["tool"], call["arguments"])
                        st, body = cl.evaluate(req)
                        good = st == 200 and isinstance(body, dict) and isinstance(body.get("decision"), bool) \
                            and "error" not in (body.get("context") or {})
                        acc += good; perm += bool(good and body["decision"])
                        if not good:
                            msg = (body or {}).get("message") or json.dumps((body or {}).get("context", {}))
                            reasons[re.sub(r'"[^"]*"', '"…"', str(msg))[:120]] += 1
                        raw.write(json.dumps({"corpus": cname, "i": i, "pdp": pdp, "shape": sh, "status": st, "response": body}, sort_keys=True) + "\n")
                    res[f"{cname}/{pdp}/{sh}"] = {"n": len(calls), "accepted": acc, "rejected": len(calls) - acc,
                                                   "permit": perm, "top_rejections": reasons.most_common(4)}
        raw.close()
    finally:
        for p in procs: p.stop()
    out = {"stats": {k: stats(v) for k, v in corpora.items()}, "transport": res}
    (ROOT / "results" / "e2_transport.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))

if __name__ == "__main__":
    main()
