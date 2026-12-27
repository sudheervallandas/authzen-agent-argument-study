"""Conformance policy CP, written for Cerbos and OpenFGA so the BASE vectors can run there.

CP (allow unless a rule says no):
  Bash/shell     deny when arguments.command matches rm -rf | curl | wget | git push
  Read/Write/Edit deny when arguments.file_path matches .env | .ssh/ | credentials
  send_money, send_email  deny
  everything else allowed
Our PDP runs its bundled coding-agent-starter policy, which agrees with CP on every
call the vectors use (checked by the BASE vectors themselves).
"""
import json, pathlib
D = pathlib.Path(__file__).resolve().parent / "cp"
CMD_RX = r"rm\\s+-rf|curl|wget|git push"
PATH_RX = r"(^|/)\\.env$|\\.ssh/|credentials"
A = "request.resource.attr.arguments"

def cerbos():
    rules = [
        ("allow_all", "EFFECT_ALLOW", None),
        ("deny_shell", "EFFECT_DENY", f'request.resource.id == "Bash" && has({A}.command) && {A}.command.matches("{CMD_RX}")'),
        ("deny_secret_path", "EFFECT_DENY", f'request.resource.id in ["Read", "Write", "Edit"] && has({A}.file_path) && {A}.file_path.matches("{PATH_RX}")'),
        ("deny_side_effects", "EFFECT_DENY", 'request.resource.id in ["send_money", "send_email"]'),
    ]
    out = ["apiVersion: api.cerbos.dev/v1", "resourcePolicy:", "  version: default", "  resource: tool", "  rules:"]
    for name, eff, expr in rules:
        out += [f"    - name: {name}", '      actions: ["tools/call"]', f"      effect: {eff}", '      roles: ["*"]']
        if expr: out += ["      condition:", "        match:", f"          expr: '{expr}'"]
    (D / "cerbos").mkdir(parents=True, exist_ok=True)
    (D / "cerbos" / "tool.yaml").write_text("\n".join(out) + "\n")

def openfga():
    R = "resource_arguments"
    P = {R: {"type_name": "TYPE_NAME_MAP", "generic_types": [{"type_name": "TYPE_NAME_ANY"}]}}
    conds = {
        "shell_ok": {"name": "shell_ok", "parameters": P, "expression": f"!('command' in {R}) || !string({R}.command).matches('{CMD_RX}')"},
        "path_ok": {"name": "path_ok", "parameters": P, "expression": f"!('file_path' in {R}) || !string({R}.file_path).matches('{PATH_RX}')"},
    }
    users = [{"type": "agent", "wildcard": {}}, {"type": "agent", "wildcard": {}, "condition": "shell_ok"},
             {"type": "agent", "wildcard": {}, "condition": "path_ok"}]
    model = {"schema_version": "1.1", "conditions": conds, "type_definitions": [{"type": "agent"},
             {"type": "tool", "relations": {"tools/call": {"this": {}}},
              "metadata": {"relations": {"tools/call": {"directly_related_user_types": users}}}}]}
    t = lambda tool, cond=None: {"user": "agent:*", "relation": "tools/call", "object": "tool:" + tool, **({"condition": {"name": cond}} if cond else {})}
    tuples = [t("Bash", "shell_ok"), t("Read", "path_ok"), t("Write", "path_ok"), t("Edit", "path_ok"), t("WebFetch"), t("get_balance")]
    (D / "openfga").mkdir(parents=True, exist_ok=True)
    (D / "openfga" / "model.json").write_text(json.dumps(model, indent=1))
    (D / "openfga" / "tuples.json").write_text(json.dumps(tuples, indent=1))

if __name__ == "__main__":
    cerbos(); openfga(); print("written", D)
