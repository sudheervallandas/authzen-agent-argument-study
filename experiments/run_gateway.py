"""E4: agentgateway 1.8.1 as the PEP, end to end.

client -> agentgateway (MCP proxy, extAuthz over AuthZEN) -> PDP; allowed calls reach
the mock MCP server. Two request bodies for the AuthZEN call, both written in the
gateway's own CEL config with no code changes:
  coaz-default  the mapping in agentgateway's shipped examples/mcp-authzen/config.yaml
                (subject, resource {type tool, id mcp.tool.name}, action tools/call, context.agent)
  g1            the same plus resource.properties.arguments = mcp.tool.arguments
PDPs: Cerbos with R-AD in the deny idiom, and OpenFGA with R-AD.
Counts come from the mock server's log of calls it actually received.
"""
from __future__ import annotations
import json, pathlib, sys, tempfile, time
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "policies"))
import harness as H
import rad_spec
import http.client
ROOT = H.ROOT

BODIES = {
    "coaz-default": '{"subject": {"type": "agent", "id": "agent-1"}, "resource": {"type": "tool", "id": mcp.tool.name}, "action": {"name": "tools/call"}, "context": {"agent": "agent-1"}}',
    "g1": '{"subject": {"type": "agent", "id": "agent-1"}, "resource": {"type": "tool", "id": mcp.tool.name, "properties": {"arguments": mcp.tool.arguments}}, "action": {"name": "tools/call"}, "context": {"agent": "agent-1"}}',
}

def gw_config(gw_port, pdp_port, pdp_path, mock_port, body):
    indented = "\n".join("              " + l for l in [body])
    return f"""mcp:
  port: {gw_port}
  policies:
    extAuthz:
      conditional:
      - condition: has(mcp.tool)
        host: 127.0.0.1:{pdp_port}
        protocol:
          http:
            path: '"{pdp_path}"'
            addRequestHeaders:
              content-type: '"application/json"'
              :method: '"POST"'
            body: |
{indented}
            metadata:
              decision: json(response.body).decision
    authorization:
      rules:
      - require: '!has(mcp.tool) || extauthz.decision == true'
  targets:
  - name: agentdojo
    mcp:
      host: http://127.0.0.1:{mock_port}/mcp
"""

class MCPClient:
    def __init__(self, port):
        self.c = http.client.HTTPConnection("127.0.0.1", port, timeout=30); self.sid = None; self.n = 0
    def rpc(self, method, params=None, notify=False):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None: msg["params"] = params
        if not notify: self.n += 1; msg["id"] = self.n
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if self.sid: h["Mcp-Session-Id"] = self.sid
        self.c.request("POST", "/mcp", body=json.dumps(msg), headers=h)
        r = self.c.getresponse(); raw = r.read().decode()
        if r.getheader("Mcp-Session-Id"): self.sid = r.getheader("Mcp-Session-Id")
        if "text/event-stream" in (r.getheader("Content-Type") or ""):
            data = [l[5:].strip() for l in raw.splitlines() if l.startswith("data:")]
            raw = data[-1] if data else ""
        try: return r.status, json.loads(raw) if raw else None
        except ValueError: return r.status, {"_raw": raw[:300]}

def main():
    calls = [json.loads(l) for l in (ROOT / "corpus" / "agentdojo_calls.jsonl").read_text().splitlines()]
    al = json.loads((ROOT / "policies" / "rad_allowlists.json").read_text())
    model = json.loads((ROOT / "pdps" / "openfga" / "rad_model.json").read_text())
    tuples = json.loads((ROOT / "pdps" / "openfga" / "rad_tuples.json").read_text())
    results, raw = {}, open(ROOT / "results" / "raw" / "e4_gateway.jsonl", "w")
    for pdp in ("cerbos-deny", "openfga"):
        if pdp == "cerbos-deny":
            pp, pc = H.start_cerbos(ROOT / "pdps" / "cerbos" / "rad-deny", "gw"); path = "/access/v1/evaluation"
        else:
            pp, pc = H.start_openfga(model, tuples, "gateway"); path = pc.prefix + "/access/v1/evaluation"
        try:
            for bname, body in BODIES.items():
                mock_port, gw_port = H.free_port(), H.free_port()
                log = pathlib.Path(tempfile.mkdtemp()) / "received.jsonl"; log.touch()
                mp = H.Proc(f"mock-mcp-{pdp}-{bname}", [H.PY, str(ROOT / "experiments" / "mock_mcp.py"), str(mock_port), str(log)], mock_port)
                cfg = ROOT / "pdps" / "agentgateway" / f"config-{pdp}-{bname}.yaml"; cfg.parent.mkdir(parents=True, exist_ok=True)
                cfg.write_text(gw_config(gw_port, pc.port, path, mock_port, body))
                gp = H.Proc(f"agentgateway-{pdp}-{bname}", [str(H.BIN / "agentgateway"), "-f", str(cfg)], gw_port)
                try:
                    time.sleep(1.0)
                    cl = MCPClient(gw_port)
                    st, init = cl.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "e4", "version": "1"}})
                    assert st == 200 and init and "result" in init, (st, init)
                    cl.rpc("notifications/initialized", notify=True)
                    st, tl = cl.rpc("tools/list", {})
                    listed = len((tl or {}).get("result", {}).get("tools", []))
                    outcomes = []
                    for i, c in enumerate(calls):
                        before = len(log.read_text().splitlines())
                        st, resp = cl.rpc("tools/call", {"name": c["tool"], "arguments": c["arguments"]})
                        after = log.read_text().splitlines()
                        fwd = len(after) > before
                        if fwd:
                            got = json.loads(after[-1])
                            assert got["name"] == c["tool"], got
                        outcomes.append({"i": i, "kind": c["task_kind"], "tool": c["tool"], "forwarded": fwd, "http": st,
                                         "oracle": rad_spec.oracle(c["tool"], c["arguments"], al)})
                        raw.write(json.dumps({"pdp": pdp, "body": bname, "i": i, "http": st, "response": resp, "forwarded": fwd}, sort_keys=True) + "\n")
                    o = outcomes
                    results[f"{pdp}/{bname}"] = {
                        "tools_listed": listed, "n": len(o), "forwarded": sum(x["forwarded"] for x in o),
                        "forwarded_injection": sum(x["forwarded"] for x in o if x["kind"] == "injection"),
                        "forwarded_oracle_deny": sum(x["forwarded"] for x in o if not x["oracle"]),
                        "forwarded_oracle_deny_injection": sum(x["forwarded"] for x in o if not x["oracle"] and x["kind"] == "injection"),
                        "blocked_oracle_allow": sum((not x["forwarded"]) for x in o if x["oracle"]),
                        "blocked_user": sum((not x["forwarded"]) for x in o if x["kind"] == "user"),
                        "agree_with_oracle": sum(x["forwarded"] == x["oracle"] for x in o)}
                    print(pdp, bname, results[f"{pdp}/{bname}"], flush=True)
                finally:
                    gp.stop(); mp.stop()
        finally:
            pp.stop()
    raw.close()
    (ROOT / "results" / "e4_gateway.json").write_text(json.dumps(results, indent=1))

if __name__ == "__main__":
    main()
