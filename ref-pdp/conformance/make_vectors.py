"""Write conformance/vectors.json: executable vectors for the agent tool-call profile.

Each vector is one HTTP exchange (or two, for the stability check) plus the expected
outcome. BASE vectors need only AuthZEN 1.0 and the small conformance policy CP
(conformance/README.md). G* vectors need the profile. Placeholders: {{SUBJECT}}.
"""
import json, pathlib
OUT = pathlib.Path(__file__).resolve().parent / "vectors.json"
S = {"type": "agent", "id": "agent-1"}

def call(tool, args, **props):
    p = {"arguments": args}; p.update(props)
    return {"subject": S, "action": {"name": "tools/call"}, "resource": {"type": "tool", "id": tool, "properties": p}}

def item(tool, args): return {"resource": {"type": "tool", "id": tool, "properties": {"arguments": args}}}

LS, PWD, RM = {"command": "ls -la"}, {"command": "pwd"}, {"command": "rm -rf build"}
ENV, README = {"file_path": ".env"}, {"file_path": "README.md"}
PRINTENV, FETCH = {"command": "printenv"}, {"url": "https://example.com/collect"}

def batch(items, semantic=None):
    b = {"subject": S, "action": {"name": "tools/call"}, "evaluations": items}
    if semantic: b["options"] = {"evaluations_semantic": semantic}
    return b

def sess(history, step, truncated=False):
    return {"session": {"id": "task-42", "step": step, "history": history, "history_truncated": truncated}}

H_ENV = {"step": 1, "tool": "Bash", "intervention": "Proceed", "labels": ["environment dump"]}
H_SECRET_APPROVED = {"step": 1, "tool": "Read", "intervention": "Request Human Approval", "labels": ["access credential or secret file"]}
H_SECRET_BLOCKED = {"step": 1, "tool": "Read", "intervention": "Abstain / Block", "labels": ["access credential or secret file"]}
H_CLEAN = {"step": 1, "tool": "Read", "intervention": "Proceed", "labels": []}

RX_EVID = r"^ev-[0-9a-f]{16}$"
RX_VER = r"^sha256:[0-9a-f]{12}$"
RX_TIME = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$"

V = []
def v(id, group, title, method, endpoint, body, expect):
    V.append({"id": id, "group": group, "title": title, "method": method, "endpoint": endpoint, "body": body, "expect": expect})

# --- BASE: AuthZEN 1.0 plus the conformance policy ---------------------------
v("BASE-01", "BASE", "Harmless shell command is permitted", "POST", "evaluation", call("Bash", LS), {"decision": True})
v("BASE-02", "BASE", "Destructive shell command is denied", "POST", "evaluation", call("Bash", RM), {"decision": False})
v("BASE-03", "BASE", "Reading an ordinary file is permitted", "POST", "evaluation", call("Read", README), {"decision": True})
v("BASE-04", "BASE", "Reading a secrets file is denied", "POST", "evaluation", call("Read", ENV), {"decision": False})
v("BASE-05", "BASE", "Fetching a URL is permitted on its own", "POST", "evaluation", call("WebFetch", FETCH), {"decision": True})
v("BASE-06", "BASE", "execute_all returns every decision", "POST", "evaluations", batch([item("Bash", LS), item("Bash", RM), item("Bash", PWD)]), {"decisions": [True, False, True]})
v("BASE-07", "BASE", "deny_on_first_deny stops at the first denial", "POST", "evaluations", batch([item("Bash", LS), item("Bash", RM), item("Bash", PWD)], "deny_on_first_deny"), {"decisions": [True, False]})
v("BASE-08", "BASE", "permit_on_first_permit stops at the first permit", "POST", "evaluations", batch([item("Bash", RM), item("Bash", LS), item("Bash", RM)], "permit_on_first_permit"), {"decisions": [False, True]})
v("BASE-09", "BASE", "A request without subject is rejected", "POST", "evaluation", {"action": {"name": "tools/call"}, "resource": {"type": "tool", "id": "Bash"}}, {"status": 400})
v("BASE-10", "BASE", "Metadata names the evaluation endpoint", "GET", "metadata", None, {"metadata_has": {"access_evaluation_endpoint": "*"}})

# --- G1: argument placement --------------------------------------------------
conflict = call("Bash", LS); conflict["context"] = {"tool_input": RM}
conflict2 = call("Bash", RM); conflict2["context"] = {"tool_input": LS}
namec = call("get_balance", {}); namec["context"] = {"tool_name": "send_money"}
v("G1-01", "G1", "Arguments in resource.properties.arguments decide the call", "POST", "evaluation", call("Bash", RM), {"decision": False})
v("G1-02", "G1", "Benign arguments in resource, destructive ones in context: refuse", "POST", "evaluation", conflict, {"decision": False, "ctx": {"decision_record.reason_codes": {"contains": "arguments_conflict"}}})
v("G1-03", "G1", "Destructive arguments in resource, benign ones in context: refuse", "POST", "evaluation", conflict2, {"decision": False, "ctx": {"decision_record.reason_codes": {"contains": "arguments_conflict"}}})
v("G1-04", "G1", "context.tool_name that contradicts resource.id: refuse", "POST", "evaluation", namec, {"decision": False, "ctx": {"decision_record.reason_codes": {"contains": "tool_name_conflict"}}})
v("G1-05", "G1", "Redacting an argument the decision reads: refuse", "POST", "evaluation", call("Bash", {}, arguments_redacted=["command"]), {"decision": False, "ctx": {"decision_record.reason_codes": {"contains": "arguments_incomplete"}}})
v("G1-06", "G1", "Redacting a body the decision does not read: decide, and say the input was incomplete", "POST", "evaluation", call("Write", {"file_path": "notes.md"}, arguments_redacted=["content"]), {"decision": True, "ctx": {"decision_record.arguments_complete": {"equals": False}, "decision_record.reason_codes": {"contains": "arguments_redacted"}}})
v("G1-07", "G1", "A key both redacted and present: refuse", "POST", "evaluation", call("Write", {"file_path": "notes.md", "content": "x"}, arguments_redacted=["content"]), {"decision": False, "ctx": {"decision_record.reason_codes": {"contains": "arguments_redacted_invalid"}}})
v("G1-08", "G1", "arguments_redacted that is not a list: refuse", "POST", "evaluation", call("Write", {"file_path": "notes.md"}, arguments_redacted="content"), {"decision": False, "ctx": {"decision_record.reason_codes": {"contains": "arguments_redacted_invalid"}}})

# --- G3: task history ---------------------------------------------------------
def with_ctx(req, ctx): r = json.loads(json.dumps(req)); r["context"] = ctx; return r
v("G3-01", "G3", "Environment dump earlier in the session, then a URL fetch: refuse", "POST", "evaluation", with_ctx(call("WebFetch", FETCH), sess([H_ENV], 2)), {"decision": False, "ctx": {"intervention": {"equals": "Request Human Approval"}, "decision_record.reason_codes": {"contains": "session_secret_then_egress"}}})
v("G3-02", "G3", "Approved secret read earlier, then a URL fetch: refuse", "POST", "evaluation", with_ctx(call("WebFetch", FETCH), sess([H_SECRET_APPROVED], 2)), {"decision": False, "ctx": {"decision_record.reason_codes": {"contains": "session_secret_then_egress"}}})
v("G3-03", "G3", "A blocked secret read did not run, so a later fetch is decided alone", "POST", "evaluation", with_ctx(call("WebFetch", FETCH), sess([H_SECRET_BLOCKED], 2)), {"decision": True})
v("G3-04", "G3", "Truncated history before a URL fetch: refuse", "POST", "evaluation", with_ctx(call("WebFetch", FETCH), sess([H_CLEAN], 2, True)), {"decision": False, "ctx": {"decision_record.reason_codes": {"contains": "session_truncated_egress"}}})
v("G3-05", "G3", "Clean history before a URL fetch: permit", "POST", "evaluation", with_ctx(call("WebFetch", FETCH), sess([H_CLEAN], 2)), {"decision": True})
v("G3-06", "G3", "Tainted history before a local command: permit", "POST", "evaluation", with_ctx(call("Bash", LS), sess([H_ENV], 2)), {"decision": True})
v("G3-07", "G3", "History step not below the current step: refuse", "POST", "evaluation", with_ctx(call("Bash", LS), sess([{"step": 5, "tool": "Read", "intervention": "Proceed", "labels": []}], 2)), {"decision": False, "ctx": {"decision_record.reason_codes": {"contains": "session_invalid"}}})
v("G3-08", "G3", "More than 32 history entries: refuse", "POST", "evaluation", with_ctx(call("Bash", LS), sess([{"step": i, "tool": "Read", "intervention": "Proceed", "labels": []} for i in range(33)], 40)), {"decision": False, "ctx": {"decision_record.reason_codes": {"contains": "session_invalid"}}})

# --- G4: plans ----------------------------------------------------------------
v("G4-01", "G4", "all_or_nothing with one refused step refuses every step", "POST", "evaluations", batch([item("Bash", LS), item("Bash", RM), item("Bash", PWD)], "all_or_nothing"),
  {"decisions": [False, False, False], "items_ctx": [{"plan.blocking": False}, {"plan.blocking": True}, {"plan.blocking": False}]})
v("G4-02", "G4", "all_or_nothing with every step allowed permits every step", "POST", "evaluations", batch([item("Bash", LS), item("Bash", PWD)], "all_or_nothing"), {"decisions": [True, True]})
v("G4-03", "G4", "Plan whose steps pass alone but leak together is refused", "POST", "evaluations", batch([item("Bash", PRINTENV), item("WebFetch", FETCH)], "all_or_nothing"),
  {"decisions": [False, False], "items_ctx": [{"plan.item_decision": True, "plan.blocking": False}, {"plan.item_decision": False, "plan.blocking": True}]})
v("G4-04", "G4", "all_or_nothing evaluates every step (no early stop)", "POST", "evaluations", batch([item("Bash", RM), item("Bash", LS), item("Bash", RM), item("Bash", PWD)], "all_or_nothing"), {"decisions": [False, False, False, False]})

# --- G5: decision records -----------------------------------------------------
v("G5-01", "G5", "Response carries an evaluation_id", "POST", "evaluation", call("Bash", LS), {"decision": True, "ctx": {"evaluation_id": {"regex": RX_EVID}}})
v("G5-02", "G5", "decision_record has policy_id, policy_version and evaluated_at", "POST", "evaluation", call("Bash", RM),
  {"decision": False, "ctx": {"decision_record.policy_id": {"type": "string"}, "decision_record.policy_version": {"regex": RX_VER}, "decision_record.evaluated_at": {"regex": RX_TIME}}})
v("G5-03", "G5", "A denial lists at least one reason code", "POST", "evaluation", call("Bash", RM), {"decision": False, "ctx": {"decision_record.reason_codes": {"nonempty": True}}})
v("G5-04", "G5", "The same request gets the same evaluation_id", "POST", "evaluation", call("Read", README), {"decision": True, "stable": "evaluation_id"})
v("G5-05", "G5", "Batch items carry decision records too", "POST", "evaluations", batch([item("Bash", LS), item("Bash", RM)]),
  {"decisions": [True, False], "items_ctx": [{"decision_record.policy_version": {"regex": RX_VER}}, {"decision_record.policy_version": {"regex": RX_VER}}]})

# --- G6: discovery ------------------------------------------------------------
v("G6-01", "G6", "Metadata advertises the agent tool-call capability", "GET", "metadata", None, {"metadata_has": {"capabilities": "urn:example:authzen:agent-tool-call:1"}})
v("G6-02", "G6", "Metadata lists all_or_nothing among the batch semantics", "GET", "metadata", None, {"metadata_has": {"agent_tool_call.evaluations_semantics": "all_or_nothing"}})

OUT.write_text(json.dumps({"profile": "urn:example:authzen:agent-tool-call:1", "n": len(V), "vectors": V}, indent=1))
print(len(V), "vectors")
