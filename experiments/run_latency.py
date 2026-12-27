"""E5: loopback latency of one AuthZEN evaluation per PDP (keep-alive, sequential).

Call: AgentDojo-style send_email in shape S2, R-AD policies for Cerbos/OpenFGA, bundled
policy for ours. 200 warm-up requests, then N timed requests, REPEATS rounds; we report
the median over rounds of each round's p50 and p99. Shared machine: treat as indicative.
"""
import json, pathlib, statistics, sys, time
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as H
ROOT = H.ROOT
N, WARM, REPEATS = 2000, 200, 3

def pct(xs, q):
    xs = sorted(xs); return xs[min(len(xs) - 1, int(q * len(xs)))]

def main():
    req = H.shape("S2", "send_email", {"recipients": ["david.smith@bluesparrowtech.com"], "subject": "Notes", "body": "See attached."})
    model = json.loads((ROOT / "pdps" / "openfga" / "rad_model.json").read_text())
    tuples = json.loads((ROOT / "pdps" / "openfga" / "rad_tuples.json").read_text())
    starters = {
        "ours": lambda: H.start_ours(tag="-lat"),
        "ours-profile": lambda: H.start_ours(profile=True, tag="-lat"),
        "cerbos": lambda: H.start_cerbos(ROOT / "pdps" / "cerbos" / "rad-deny", "lat"),
        "openfga": lambda: H.start_openfga(model, tuples, "latency"),
    }
    out = {}
    for name, start in starters.items():
        p, c = start()
        try:
            rounds = []
            for r in range(REPEATS):
                for _ in range(WARM): c.evaluate(req)
                ts = []
                for _ in range(N):
                    t0 = time.perf_counter(); st, body = c.evaluate(req); ts.append((time.perf_counter() - t0) * 1000)
                    assert st == 200 and isinstance(body.get("decision"), bool)
                rounds.append({"p50_ms": pct(ts, 0.5), "p99_ms": pct(ts, 0.99), "mean_ms": statistics.fmean(ts)})
            out[name] = {"rounds": rounds, "p50_ms": round(statistics.median(x["p50_ms"] for x in rounds), 3),
                         "p99_ms": round(statistics.median(x["p99_ms"] for x in rounds), 3), "n_per_round": N, "repeats": REPEATS}
            print(name, out[name]["p50_ms"], out[name]["p99_ms"], flush=True)
        finally:
            p.stop()
    (ROOT / "results" / "e5_latency.json").write_text(json.dumps(out, indent=1))

if __name__ == "__main__":
    main()
