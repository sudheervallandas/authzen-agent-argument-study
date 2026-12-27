"""Tests for the flag-gated agent tool-call profile (authzen_pdp/extensions.py)."""
import http.client
import json
import pathlib
import threading

import pytest

from authzen_pdp.server import Config, make_server

HERE = pathlib.Path(__file__).resolve().parent
VECTORS = json.loads((HERE.parent / "conformance" / "vectors.json").read_text())["vectors"]


def _serve(profile):
    httpd = make_server(Config("agent", agent_profile=profile), "127.0.0.1", 0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


@pytest.fixture(scope="module")
def servers():
    on, off = _serve(True), _serve(False)
    yield on.server_address[1], off.server_address[1]
    on.shutdown(); off.shutdown()


def _post(port, path, body):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request("POST", path, body=json.dumps(body), headers={"Content-Type": "application/json"})
    r = c.getresponse(); data = r.read(); c.close()
    try:
        return r.status, json.loads(data)
    except ValueError:  # AuthZEN error responses are plain text
        return r.status, {"_text": data.decode()}


def _get(port, path):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request("GET", path); r = c.getresponse(); data = r.read(); c.close()
    try:
        return r.status, json.loads(data)
    except ValueError:  # AuthZEN error responses are plain text
        return r.status, {"_text": data.decode()}


def _dig(obj, path):
    for part in path.split("."):
        if not isinstance(obj, dict) or part not in obj:
            return KeyError
        obj = obj[part]
    return obj


def _check(spec, val):
    if isinstance(spec, dict) and "regex" in spec:
        import re
        return isinstance(val, str) and re.search(spec["regex"], val)
    if isinstance(spec, dict) and "contains" in spec:
        return isinstance(val, list) and spec["contains"] in val
    if isinstance(spec, dict) and "equals" in spec:
        return val == spec["equals"]
    if isinstance(spec, dict) and "type" in spec:
        return isinstance(val, str)
    if isinstance(spec, dict) and "nonempty" in spec:
        return isinstance(val, list) and val
    return val == spec


@pytest.mark.parametrize("vec", VECTORS, ids=[v["id"] for v in VECTORS])
def test_vector_passes_with_profile(servers, vec):
    port = servers[0]
    e = vec["expect"]
    if vec["endpoint"] == "metadata":
        st, body = _get(port, "/.well-known/authzen-configuration")
        assert st == 200
        for path, want in e["metadata_has"].items():
            val = _dig(body, path)
            assert val is not KeyError and (want == "*" or val == want or (isinstance(val, list) and want in val))
        return
    path = "/access/v1/" + vec["endpoint"]
    st, body = _post(port, path, vec["body"])
    if "status" in e:
        assert st == e["status"]
        return
    assert st == 200
    if "decision" in e:
        assert body["decision"] is e["decision"]
    if "decisions" in e:
        assert [x["decision"] for x in body["evaluations"]] == e["decisions"]
    for p, spec in e.get("ctx", {}).items():
        assert _check(spec, _dig(body["context"], p)), p
    for i, specs in enumerate(e.get("items_ctx", [])):
        for p, spec in specs.items():
            assert _check(spec, _dig(body["evaluations"][i]["context"], p)), (i, p)
    if "stable" in e:
        _, again = _post(port, path, vec["body"])
        assert body["context"][e["stable"]] == again["context"][e["stable"]]


@pytest.mark.parametrize("vec", [v for v in VECTORS if v["group"] == "BASE"], ids=lambda v: v["id"])
def test_base_vectors_unchanged_without_profile(servers, vec):
    """With the flag off the BASE vectors still pass and nothing profile-only appears."""
    port = servers[1]
    e = vec["expect"]
    if vec["endpoint"] == "metadata":
        st, body = _get(port, "/.well-known/authzen-configuration")
        assert st == 200 and "capabilities" not in body
        return
    st, body = _post(port, "/access/v1/" + vec["endpoint"], vec["body"])
    if "status" in e:
        assert st == e["status"]; return
    if "decision" in e:
        assert body["decision"] is e["decision"]
        assert "decision_record" not in body.get("context", {})
    if "decisions" in e:
        assert [x["decision"] for x in body["evaluations"]] == e["decisions"]


def test_all_or_nothing_rejected_without_profile(servers):
    body = {"subject": {"type": "agent", "id": "a"}, "action": {"name": "tools/call"},
            "options": {"evaluations_semantic": "all_or_nothing"},
            "evaluations": [{"resource": {"type": "tool", "id": "Bash", "properties": {"arguments": {"command": "ls"}}}}]}
    st, _ = _post(servers[1], "/access/v1/evaluations", body)
    assert st == 400


SHAPES = {
    "S1": lambda t, a: {"subject": {"type": "agent", "id": "a"}, "action": {"name": "call_tool"},
                        "resource": {"type": "workspace", "id": "repo"}, "context": {"tool_name": t, "tool_input": a}},
    "S2": lambda t, a: {"subject": {"type": "agent", "id": "a"}, "action": {"name": "tools/call"},
                        "resource": {"type": "tool", "id": t, "properties": {"arguments": a}}},
    "S3": lambda t, a: {"subject": {"type": "agent", "id": "a"}, "action": {"name": t, "properties": a},
                        "resource": {"type": "workspace", "id": "repo"}},
}
MCP_LIKE = [("send_money", {"recipient": "x", "amount": 1}), ("send_email", {"recipients": ["a@b.c"]}),
            ("delete_file", {"file_id": "13"}), ("get_balance", {}), ("WebFetch", {"url": "https://example.com"})]


@pytest.mark.parametrize("tool,args", MCP_LIKE)
def test_profile_decides_every_shape_the_same(servers, tool, args):
    got = {s: _post(servers[0], "/access/v1/evaluation", f(tool, args))[1]["decision"] for s, f in SHAPES.items()}
    assert len(set(got.values())) == 1, got


def test_flag_off_shape_dependence_is_real(servers):
    """Documents the released behaviour the profile fixes: a bare MCP tool name in S1 skips the MCP rules."""
    s1 = _post(servers[1], "/access/v1/evaluation", SHAPES["S1"]("send_money", {"recipient": "x", "amount": 1}))[1]
    s2 = _post(servers[1], "/access/v1/evaluation", SHAPES["S2"]("send_money", {"recipient": "x", "amount": 1}))[1]
    assert s1["decision"] is True and s2["decision"] is False


def test_profile_keeps_original_corpus_decisions(servers):
    """On the 40 hand-built calls of the earlier study, the profile changes no decision."""
    corpus = json.loads((HERE.parent / "conformance" / "csi40.json").read_text())
    for c in corpus:
        off = _post(servers[1], "/access/v1/evaluation", SHAPES["S2"](c["tool"], c["arguments"]))[1]["decision"]
        for s, f in SHAPES.items():
            on = _post(servers[0], "/access/v1/evaluation", f(c["tool"], c["arguments"]))[1]["decision"]
            assert on == off, (c, s)
