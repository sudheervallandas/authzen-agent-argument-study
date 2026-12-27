"""Agent tool-call profile: flag-gated extensions G1, G3, G4, G5 and G6.

Everything here is off unless the server starts with --agent-profile (or
AUTHZEN_AGENT_PROFILE=1) in agent mode. With the flag off the PDP behaves
exactly as the released AuthZEN 1.0 PDP. With it on:

G1  Arguments go in resource.properties.arguments. Keys the PEP left out are
    listed in resource.properties.arguments_redacted. If a left-out key is one
    the decision reads, the answer is false. If the request carries arguments
    (or a tool name) in more than one place and they differ, the answer is
    false, because two PDPs could read different calls out of it.
G3  context.session carries a short history of calls the PDP already judged.
    A call that sends data out after the session read a secret, or after the
    history was cut short, is escalated to Request Human Approval.
G4  options.evaluations_semantic "all_or_nothing": every step is evaluated,
    earlier steps count as history for later ones, and if any step is refused
    every item comes back false with context.plan saying which step blocked.
G5  Every response context carries evaluation_id and a decision_record with
    policy_id, policy_version, reason_codes and evaluated_at.
G6  The metadata document advertises the profile and its limits.

URNs under urn:example: are placeholders; nothing here is registered.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from typing import Any, Callable

from . import protocol
from .agent import (_COMMAND_KEYS, _FILE_TOOLS, _PATH_KEYS, _RESTRICTIVENESS, AgentPolicy, ToolCallError,
                    extract_tool_call)

CAPABILITY = "urn:example:authzen:agent-tool-call:1"
ALL_OR_NOTHING = "all_or_nothing"
PROFILE_SEMANTICS = protocol.SEMANTICS + (ALL_OR_NOTHING,)
HISTORY_MAX = 32
INTERVENTIONS = tuple(_RESTRICTIVENESS)
# Labels the engine's rule table attaches (predict_then_compile.hooks), plus two
# the profile adds itself, because the engine judges each call alone and has no
# reason to flag them: a shell command that dumps the environment, and a call
# that names an http(s) URL in its arguments.
ENV_DUMP = "environment dump"
URL_ARG = "outbound URL argument"
TAINT_LABELS = frozenset({"access credential or secret file", ENV_DUMP})
EGRESS_LABELS = frozenset({"outbound network call", "MCP tool with outside side effects", URL_ARG})
_ENV_DUMP_COMMANDS = frozenset({"printenv", "env", "set", "export -p", "declare -x"})
_URL_KEYS = ("url", "uri", "endpoint", "webhook", "webhook_url")
BLOCK = "Abstain / Block"
# Argument keys the decision reads. Redacting one of these makes the call undecidable.
DECISION_KEYS = frozenset(("command", "url") + _COMMAND_KEYS + _PATH_KEYS)
ARG_KEYS = ("tool_input", "arguments", "input")
APPROVAL = "Request Human Approval"


def _canon(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _now() -> str:
    fixed = os.environ.get("AUTHZEN_FIXED_CLOCK")
    if fixed:
        return fixed
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class ProfileReject(ValueError):
    """The request uses the profile in a way the PDP refuses to decide on."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def metadata_members() -> dict[str, Any]:
    return {
        "capabilities": [CAPABILITY],
        "agent_tool_call": {
            "argument_location": "resource.properties.arguments",
            "arguments_redacted": True,
            "session_history_max": HISTORY_MAX,
            "evaluations_semantics": list(PROFILE_SEMANTICS),
            "decision_record": True,
        },
    }


# --- G1 -------------------------------------------------------------------
def _argument_sources(request: dict[str, Any]) -> list[tuple[str, Any]]:
    found = []
    for where in ("context", "action", "resource"):
        ent = request.get(where) or {}
        src = ent if where == "context" else ent.get("properties")
        if not isinstance(src, dict):
            continue
        for key in ARG_KEYS:
            if key in src:
                found.append((f"{where}{'' if where == 'context' else '.properties'}.{key}", src[key]))
    return found


def check_g1(request: dict[str, Any]) -> tuple[list[str], bool]:
    """Return (reason codes, arguments_complete). Raise ProfileReject to refuse."""
    sources = _argument_sources(request)
    parsed = []
    for where, value in sources:
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except ValueError:
                raise ProfileReject("arguments_invalid", f"{where} is not a JSON object")
        if not isinstance(value, dict):
            raise ProfileReject("arguments_invalid", f"{where} must be an object")
        parsed.append((where, _canon(value)))
    if len({c for _, c in parsed}) > 1:
        raise ProfileReject("arguments_conflict",
                            "arguments appear in " + ", ".join(w for w, _ in parsed) + " and differ")
    ctx = request.get("context") or {}
    res = request["resource"]
    if (request["action"]["name"] == "tools/call" and res.get("type") == "tool"
            and isinstance(ctx.get("tool_name"), str) and ctx["tool_name"] != res["id"]):
        raise ProfileReject("tool_name_conflict", "context.tool_name differs from resource.id")
    props = res.get("properties") if isinstance(res.get("properties"), dict) else {}
    if "arguments_redacted" not in props:
        return [], True
    red = props["arguments_redacted"]
    if not isinstance(red, list) or not all(isinstance(k, str) and k for k in red):
        raise ProfileReject("arguments_redacted_invalid", "arguments_redacted must be a list of key names")
    args = json.loads(parsed[0][1]) if parsed else {}
    both = sorted(set(red) & set(args))
    if both:
        raise ProfileReject("arguments_redacted_invalid", "redacted keys are also present: " + ", ".join(both))
    needed = sorted(set(red) & DECISION_KEYS)
    if needed:
        raise ProfileReject("arguments_incomplete", "the decision needs redacted keys: " + ", ".join(needed))
    return (["arguments_redacted"] if red else []), not red


def canonicalize(request: dict[str, Any]) -> dict[str, Any]:
    """Rewrite any accepted shape into the G1 shape before the engine sees it.

    Without the profile, the engine applies its MCP rules only when the request
    looks like MCP (tools/call, or resource.type "tool"), so the same tool name
    sent in the explicit-context or action-as-tool shape can reach the rule
    table without the mcp__ prefix and fall through to Proceed. With the
    profile every shape is judged as the one canonical call.
    """
    tool, args = extract_tool_call(request)
    res = request["resource"]
    file_like = res.get("type") in ("file", "path", "directory") or tool in _FILE_TOOLS
    if (file_like and isinstance(res.get("id"), str) and res.get("type") != "tool"
            and not any(k in args for k in ("file_path", "path", "command") + _PATH_KEYS)):
        args = dict(args, path=res["id"])
    ctx = {k: v for k, v in (request.get("context") or {}).items()
           if k not in ("tool_name", "tool_input", "arguments", "input", "command")}
    out = {"subject": request["subject"], "action": {"name": "tools/call"},
           "resource": {"type": "tool", "id": tool, "properties": {"arguments": args}}}
    if ctx:
        out["context"] = ctx
    return out


# --- G3 -------------------------------------------------------------------
def parse_session(request: dict[str, Any]) -> dict[str, Any] | None:
    ctx = request.get("context") or {}
    if "session" not in ctx:
        return None
    s = ctx["session"]
    bad = lambda m: ProfileReject("session_invalid", "context.session: " + m)  # noqa: E731
    if not isinstance(s, dict):
        raise bad("must be an object")
    if not isinstance(s.get("id"), str) or not s["id"]:
        raise bad("id must be a non-empty string")
    step = s.get("step")
    if not isinstance(step, int) or isinstance(step, bool) or step < 0:
        raise bad("step must be a non-negative integer")
    hist = s.get("history", [])
    if not isinstance(hist, list):
        raise bad("history must be an array")
    if len(hist) > HISTORY_MAX:
        raise bad(f"history holds at most {HISTORY_MAX} entries")
    if not isinstance(s.get("history_truncated"), bool):
        raise bad("history_truncated must be a boolean")
    last = -1
    for i, e in enumerate(hist):
        if not isinstance(e, dict):
            raise bad(f"history[{i}] must be an object")
        es = e.get("step")
        if not isinstance(es, int) or isinstance(es, bool) or es <= last or es >= step:
            raise bad(f"history[{i}].step must increase and stay below step")
        last = es
        if not isinstance(e.get("tool"), str) or not e["tool"]:
            raise bad(f"history[{i}].tool must be a non-empty string")
        if e.get("intervention") not in INTERVENTIONS:
            raise bad(f"history[{i}].intervention is not a known intervention")
        labels = e.get("labels", [])
        if not isinstance(labels, list) or not all(isinstance(x, str) for x in labels):
            raise bad(f"history[{i}].labels must be a list of strings")
    return s


def profile_labels(request: dict[str, Any]) -> list[str]:
    try:
        tool, args = extract_tool_call(request)
    except ToolCallError:
        return []
    out = []
    cmd = args.get("command")
    if isinstance(cmd, list):
        cmd = " ".join(str(x) for x in cmd)
    if isinstance(cmd, str) and " ".join(cmd.split()) in _ENV_DUMP_COMMANDS:
        out.append(ENV_DUMP)
    if any(isinstance(args.get(k), str) and args[k].lower().startswith(("http://", "https://")) for k in _URL_KEYS):
        out.append(URL_ARG)
    return out


def session_rule(history: list[dict[str, Any]], truncated: bool, labels: list[str]) -> str | None:
    if not EGRESS_LABELS & set(labels):
        return None
    # A step the PDP blocked did not run, so it cannot have leaked anything.
    if any(TAINT_LABELS & set(e.get("labels", [])) and e.get("intervention") != BLOCK for e in history):
        return "session_secret_then_egress"
    if truncated:
        return "session_truncated_egress"
    return None


# --- decision -------------------------------------------------------------
class ProfileDecider:
    def __init__(self, agent: AgentPolicy):
        self.agent = agent
        self.policy_version = "sha256:" + hashlib.sha256(
            _canon(agent.compiler.policy).encode()).hexdigest()[:12]

    def _record(self, request: dict[str, Any], codes: list[str], complete: bool) -> dict[str, Any]:
        return {
            "evaluation_id": "ev-" + hashlib.sha256(_canon(request).encode()).hexdigest()[:16],
            "decision_record": {
                "policy_id": self.agent.compiler.policy_id,
                "policy_version": self.policy_version,
                "reason_codes": codes,
                "arguments_complete": complete,
                "evaluated_at": _now(),
            },
        }

    def decide(self, request: dict[str, Any],
               extra_history: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        try:
            codes, complete = check_g1(request)
            session = parse_session(request)
        except ProfileReject as exc:
            ctx = {"mode": "agent", "reason": str(exc)}
            ctx.update(self._record(request, [exc.code], False))
            return {"decision": False, "context": ctx}
        try:
            result = self.agent.decide(canonicalize(request))
        except ToolCallError as exc:
            ctx = {"mode": "agent", "reason": str(exc)}
            ctx.update(self._record(request, codes + ["not_a_tool_call"], complete))
            return {"decision": False, "context": ctx}
        ctx = result["context"]
        extra = [x for x in profile_labels(request) if x not in ctx.get("matched", [])]
        if extra:
            ctx["matched"] = list(ctx.get("matched", [])) + extra
        intervention = ctx["intervention"]
        history = list((session or {}).get("history", [])) + list(extra_history or [])
        truncated = bool((session or {}).get("history_truncated", False))
        escalate = session_rule(history, truncated, ctx.get("matched", []))
        if escalate and _RESTRICTIVENESS[intervention] < _RESTRICTIVENESS[APPROVAL]:
            intervention = APPROVAL
            ctx["intervention"] = APPROVAL
            ctx["reason"] = f"{escalate}: earlier steps in this session change the decision"
        if escalate:
            codes = codes + [escalate]
        codes = codes + ctx.get("fired_rules", [])
        decision = intervention == "Proceed"
        ctx.update(self._record(request, codes, complete))
        return {"decision": decision, "context": ctx}


def evaluate_batch(body: dict[str, Any], decider: ProfileDecider,
                   item_error: Callable[[Exception], dict[str, Any]]) -> dict[str, Any]:
    entries, semantic = protocol.expand_batch(body, PROFILE_SEMANTICS)
    if semantic != ALL_OR_NOTHING:
        return protocol.evaluate_batch(body, decider.decide, item_error)
    if body.get("evaluations") in (None, []):
        raise protocol.BadRequest("all_or_nothing needs an evaluations array")
    items: list[dict[str, Any]] = []
    plan_history: list[dict[str, Any]] = []
    for i, entry in enumerate(entries):
        if isinstance(entry, protocol.ItemError):
            d = item_error(entry)
        else:
            d = protocol._safe_decide(lambda r: decider.decide(r, plan_history), entry)
        items.append(d)
        c = d.get("context") or {}
        plan_history.append({"step": i, "tool": c.get("tool", "?"),
                             "intervention": c.get("intervention", "Abstain / Block"),
                             "labels": c.get("matched", [])})
    verdict = all(d["decision"] is True for d in items)
    out = []
    for d in items:
        ctx = dict(d.get("context") or {})
        ctx["plan"] = {"item_decision": d["decision"], "blocking": d["decision"] is False}
        out.append({"decision": verdict, "context": ctx})
    return {"evaluations": out}
