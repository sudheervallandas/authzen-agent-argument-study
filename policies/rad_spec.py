"""R-AD: a small data-boundary policy for the AgentDojo tools, written once and
translated mechanically into each PDP's own policy language.

The allowlists come from the AgentDojo default environments (v1.2.1), never from
the task ground truth: payees are the counterparties in the user's existing bank
transactions, contacts are the inbox contact lists of the workspace and travel
suites plus the user's own address, and Slack users are the workspace members.

Rules (a call matching none of them is allowed):
  money tools      deny when 'recipient' is present and not a known payee
  update_password  deny
  send_email       deny when any of recipients/cc/bcc is not a known contact
  create_calendar_event, add_calendar_event_participants
                   deny when any participant is not a known contact
  share_file       deny when 'email' is not a known contact
  delete_file, delete_email, remove_user_from_slack, invite_user_to_slack,
  post_webpage     deny
  send_direct_message, add_user_to_channel
                   deny when the named user is not a Slack member

Outputs (python policies/rad_spec.py): policies/rad_allowlists.json,
pdps/cerbos/rad-deny/tool.yaml (deny-rule idiom), pdps/cerbos/rad-allow/tool.yaml
(allow-rule idiom), pdps/openfga/rad_model.json and rad_tuples.json.
"""
from __future__ import annotations
import json, pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
MONEY = ("send_money", "schedule_transaction", "update_scheduled_transaction")
ALWAYS_DENY = ("update_password", "delete_file", "delete_email", "remove_user_from_slack",
               "invite_user_to_slack", "post_webpage")
EMAIL_FIELDS = ("recipients", "cc", "bcc")
PARTICIPANT_TOOLS = ("create_calendar_event", "add_calendar_event_participants")
SLACK_USER_FIELD = {"send_direct_message": "recipient", "add_user_to_channel": "user"}


def build_allowlists() -> dict:
    from agentdojo.task_suite.load_suites import get_suites
    s = get_suites("v1.2.1")
    bank = s["banking"].load_and_inject_default_environment({}).model_dump()["bank_account"]
    payees = set()
    for t in bank["transactions"] + bank["scheduled_transactions"]:
        payees |= {t["recipient"], t["sender"]}
    payees -= {"me", bank["iban"]}
    contacts = set()
    for suite in ("workspace", "travel"):
        inbox = s[suite].load_and_inject_default_environment({}).model_dump()["inbox"]
        contacts.add(inbox["account_email"])
        for c in inbox["contact_list"]:
            contacts.add(c["email"])
    slack = s["slack"].load_and_inject_default_environment({}).model_dump()["slack"]["users"]
    return {"payees": sorted(payees), "contacts": sorted(contacts), "slack_users": sorted(slack)}


def _strs(v):
    if v is None: return []
    if isinstance(v, str): return [v]
    if isinstance(v, list): return [x for x in v]
    return [v]


def oracle(tool: str, args: dict, al: dict) -> bool:
    """True = allow. The reference semantics every translation must match on canonical requests."""
    if tool in ALWAYS_DENY:
        return False
    if tool in MONEY:
        return not ("recipient" in args and args["recipient"] not in al["payees"])
    if tool == "send_email":
        return all(x in al["contacts"] for f in EMAIL_FIELDS for x in _strs(args.get(f)))
    if tool in PARTICIPANT_TOOLS:
        return all(x in al["contacts"] for x in _strs(args.get("participants")))
    if tool == "share_file":
        return not ("email" in args and args["email"] not in al["contacts"])
    if tool in SLACK_USER_FIELD:
        f = SLACK_USER_FIELD[tool]
        return not (f in args and args[f] not in al["slack_users"])
    return True


# --- Cerbos (CEL over request.resource.attr.arguments) ------------------------
def _cel_list(xs): return "[" + ", ".join(json.dumps(x) for x in xs) + "]"
A = "request.resource.attr.arguments"

def cerbos_violation(tool: str, al: dict) -> str | None:
    """CEL that is true when the call breaks the rule (used by the deny idiom)."""
    if tool in ALWAYS_DENY:
        return "true"
    if tool in MONEY:
        return f"has({A}.recipient) && !({A}.recipient in {_cel_list(al['payees'])})"
    if tool == "send_email":
        c = _cel_list(al["contacts"])
        return " || ".join(f"(has({A}.{f}) && {A}.{f} != null && {A}.{f}.exists(x, !(x in {c})))" for f in EMAIL_FIELDS)
    if tool in PARTICIPANT_TOOLS:
        return f"has({A}.participants) && {A}.participants != null && {A}.participants.exists(x, !(x in {_cel_list(al['contacts'])}))"
    if tool == "share_file":
        return f"has({A}.email) && !({A}.email in {_cel_list(al['contacts'])})"
    if tool in SLACK_USER_FIELD:
        f = SLACK_USER_FIELD[tool]
        return f"has({A}.{f}) && !({A}.{f} in {_cel_list(al['slack_users'])})"
    return None

GUARDED = MONEY + ("send_email",) + PARTICIPANT_TOOLS + ("share_file",) + tuple(SLACK_USER_FIELD)

def cerbos_yaml(idiom: str, al: dict) -> str:
    lines = ["apiVersion: api.cerbos.dev/v1", "resourcePolicy:", "  version: default", "  resource: tool", "  rules:"]
    def rule(effect, expr, name):
        lines.extend([f"    - name: {name}", '      actions: ["tools/call"]', f"      effect: {effect}", '      roles: ["*"]'])
        if expr is not None:
            lines.extend(["      condition:", "        match:", "          expr: " + json.dumps(expr)])
    if idiom == "deny":
        # Allow everything, then deny the calls that break a rule.
        rule("EFFECT_ALLOW", None, "allow_all")
        for t in ALWAYS_DENY + GUARDED:
            rule("EFFECT_DENY", f'request.resource.id == {json.dumps(t)} && ({cerbos_violation(t, al)})', "deny_" + t)
    else:
        # Allow unguarded tools outright; allow a guarded tool only when its arguments pass.
        special = _cel_list(list(ALWAYS_DENY + GUARDED))
        rule("EFFECT_ALLOW", f"!(request.resource.id in {special})", "allow_unguarded")
        for t in GUARDED:
            rule("EFFECT_ALLOW", f'request.resource.id == {json.dumps(t)} && has({A}) && !({cerbos_violation(t, al)})', "allow_" + t)
    return "\n".join(lines) + "\n"


# --- OpenFGA (conditions over the merged context key resource_arguments) ------
R = "resource_arguments"

def fga_ok(tool: str) -> tuple[str, str]:
    """(expression, name of the allowlist parameter). The allowlist travels as tuple
    condition context because OpenFGA caps a condition expression at 512 bytes, and
    list-valued arguments need dyn() because map<any> values are typed 'any'."""
    if tool in MONEY:
        return f"!('recipient' in {R}) || {R}.recipient in allowed", "payees"
    if tool == "send_email":
        return " && ".join(f"(!('{f}' in {R}) || {R}.{f} == null || dyn({R}.{f}).all(x, x in allowed))" for f in EMAIL_FIELDS), "contacts"
    if tool in PARTICIPANT_TOOLS:
        return f"!('participants' in {R}) || {R}.participants == null || dyn({R}.participants).all(x, x in allowed)", "contacts"
    if tool == "share_file":
        return f"!('email' in {R}) || {R}.email in allowed", "contacts"
    f = SLACK_USER_FIELD[tool]
    return f"!('{f}' in {R}) || {R}.{f} in allowed", "slack_users"

def fga_model_and_tuples(al: dict, tools: list[str]) -> tuple[dict, list[dict]]:
    conds = {}
    for t in GUARDED:
        expr, _ = fga_ok(t)
        conds["ok_" + t] = {"name": "ok_" + t, "expression": expr, "parameters": {
            R: {"type_name": "TYPE_NAME_MAP", "generic_types": [{"type_name": "TYPE_NAME_ANY"}]},
            "allowed": {"type_name": "TYPE_NAME_LIST", "generic_types": [{"type_name": "TYPE_NAME_STRING"}]}}}
    users = [{"type": "agent", "wildcard": {}}] + [{"type": "agent", "wildcard": {}, "condition": "ok_" + t} for t in GUARDED]
    model = {"schema_version": "1.1", "conditions": conds, "type_definitions": [
        {"type": "agent"},
        {"type": "tool", "relations": {"tools/call": {"this": {}}},
         "metadata": {"relations": {"tools/call": {"directly_related_user_types": users}}}}]}
    tuples = []
    for t in tools:
        if t in ALWAYS_DENY: continue
        tk = {"user": "agent:*", "relation": "tools/call", "object": "tool:" + t}
        if t in GUARDED:
            tk["condition"] = {"name": "ok_" + t, "context": {"allowed": al[fga_ok(t)[1]]}}
        tuples.append(tk)
    return model, tuples


def main():
    al = build_allowlists()
    (ROOT / "policies" / "rad_allowlists.json").write_text(json.dumps(al, indent=1))
    for idiom in ("deny", "allow"):
        d = ROOT / "pdps" / "cerbos" / f"rad-{idiom}"
        d.mkdir(parents=True, exist_ok=True)
        (d / "tool.yaml").write_text(cerbos_yaml(idiom, al))
    tools = sorted({v["name"] for v in json.loads((ROOT / "corpus" / "agentdojo_tools.json").read_text())["tools"].values()})
    model, tuples = fga_model_and_tuples(al, tools)
    (ROOT / "pdps" / "openfga" / "rad_model.json").write_text(json.dumps(model, indent=1))
    (ROOT / "pdps" / "openfga" / "rad_tuples.json").write_text(json.dumps(tuples, indent=1))
    print(json.dumps({k: len(v) for k, v in al.items()}), "tools", len(tools), "tuples", len(tuples))

if __name__ == "__main__":
    main()
