import json, sys, urllib.request
B = "http://127.0.0.1:8090"
def call(method, path, body=None):
    req = urllib.request.Request(B + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"content-type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r: return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")
st, store = call("POST", "/stores", {"name": "probe"}); sid = store["id"]
model = {"schema_version": "1.1", "type_definitions": [{"type": "agent"},
  {"type": "tool", "relations": {"tools/call": {"this": {}}},
   "metadata": {"relations": {"tools/call": {"directly_related_user_types": [
       {"type": "agent", "wildcard": {}}, {"type": "agent", "wildcard": {}, "condition": "cmd_ok"}]}}}}],
  "conditions": {"cmd_ok": {"name": "cmd_ok", "expression": "resource_arguments.command == 'ls'",
     "parameters": {"resource_arguments": {"type_name": "TYPE_NAME_MAP", "generic_types": [{"type_name": sys.argv[1]}]}}}}}
print(call("POST", f"/stores/{sid}/authorization-models", model))
print(call("POST", f"/stores/{sid}/write", {"writes": {"tuple_keys": [
    {"user": "agent:*", "relation": "call", "object": "tool:Bash", "condition": {"name": "cmd_ok"}},
    {"user": "agent:*", "relation": "call", "object": "tool:Read"}]}}))
reqs = {
 "S2_call": {"subject": {"type": "agent", "id": "a"}, "action": {"name": "call"}, "resource": {"type": "tool", "id": "Bash", "properties": {"arguments": {"command": "ls"}}}},
 "S2_call_rm": {"subject": {"type": "agent", "id": "a"}, "action": {"name": "call"}, "resource": {"type": "tool", "id": "Bash", "properties": {"arguments": {"command": "rm -rf /"}}}},
 "S2_toolscall": {"subject": {"type": "agent", "id": "a"}, "action": {"name": "tools/call"}, "resource": {"type": "tool", "id": "Bash", "properties": {"arguments": {"command": "ls"}}}},
 "S1_ctx": {"subject": {"type": "agent", "id": "a"}, "action": {"name": "call"}, "resource": {"type": "tool", "id": "Bash"}, "context": {"tool_input": {"command": "ls"}}},
 "noargs": {"subject": {"type": "agent", "id": "a"}, "action": {"name": "call"}, "resource": {"type": "tool", "id": "Bash"}},
 "mixed": {"subject": {"type": "agent", "id": "a"}, "action": {"name": "call"}, "resource": {"type": "tool", "id": "Bash", "properties": {"arguments": {"command": "ls", "n": 3, "l": [1, {"a": 2}]}}}},
 "read": {"subject": {"type": "agent", "id": "a"}, "action": {"name": "call"}, "resource": {"type": "tool", "id": "Read", "properties": {"arguments": {"file_path": ".env"}}}},
}
for k, r in reqs.items():
    print(k, call("POST", f"/stores/{sid}/access/v1/evaluation", r))
print("batch-aon", call("POST", f"/stores/{sid}/access/v1/evaluations", {"subject": {"type": "agent", "id": "a"}, "action": {"name": "call"}, "options": {"evaluations_semantic": "all_or_nothing"}, "evaluations": [reqs["read"] | {}, reqs["S2_call_rm"]]}))
print("meta", call("GET", f"/.well-known/authzen-configuration/{sid}"))
