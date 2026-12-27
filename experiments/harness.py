"""Start the three PDPs locally and talk AuthZEN to them.

PDPs (all run offline on 127.0.0.1):
  ours     authzen-predict-then-compile (ref-pdp/, this upgrade), Python stdlib server
  cerbos   Cerbos PDP 0.58.0 (bin/cerbos), native AuthZEN endpoints
  openfga  OpenFGA 1.23.1 (bin/openfga), experimental AuthZEN endpoints, in-memory store
Binaries are the upstream release assets; their SHA-256 sums are checked by
experiments/check_binaries.py against the projects' published checksum files.
"""
from __future__ import annotations
import http.client, json, os, pathlib, shutil, signal, socket, subprocess, sys, tempfile, time

ROOT = pathlib.Path(__file__).resolve().parents[1]
BIN = ROOT / "bin"
PY = str(ROOT / ".venv" / "bin" / "python")


def free_port() -> int:
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def wait_port(port: int, timeout: float = 30.0) -> None:
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close(); return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {port} never opened")


class Client:
    """One keep-alive HTTP/1.1 connection."""
    def __init__(self, port: int, prefix: str = ""):
        self.port, self.prefix = port, prefix
        self.conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)

    def request(self, method: str, path: str, body=None, raw: bool = False):
        data = None if body is None else json.dumps(body).encode()
        headers = {"Content-Type": "application/json"} if data is not None else {}
        for attempt in (0, 1):
            try:
                self.conn.request(method, path if raw else self.prefix + path, body=data, headers=headers)
                r = self.conn.getresponse(); raw = r.read()
                try: payload = json.loads(raw) if raw else None
                except ValueError: payload = {"_raw": raw.decode(errors="replace")}
                return r.status, payload
            except (http.client.HTTPException, ConnectionError, OSError):
                self.conn.close(); self.conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
                if attempt: raise

    def evaluate(self, req): return self.request("POST", "/access/v1/evaluation", req)
    def evaluations(self, req): return self.request("POST", "/access/v1/evaluations", req)
    def close(self): self.conn.close()


class Proc:
    def __init__(self, name, argv, port, cwd=None, env=None, log=None):
        self.name, self.port = name, port
        logf = open(log or (ROOT / "logs" / f"{name}.log"), "w")
        self.p = subprocess.Popen(argv, cwd=cwd, env={**os.environ, **(env or {})}, stdout=logf, stderr=subprocess.STDOUT,
                                  start_new_session=True)
        wait_port(port)

    def stop(self):
        try: os.killpg(self.p.pid, signal.SIGTERM)
        except ProcessLookupError: pass
        try: self.p.wait(timeout=10)
        except subprocess.TimeoutExpired: os.killpg(self.p.pid, signal.SIGKILL)


def start_ours(profile: bool = False, policy: str = "coding-agent-starter", tag: str = "") -> tuple[Proc, Client]:
    port = free_port()
    argv = [PY, "-m", "authzen_pdp", "--mode", "agent", "--policy", policy, "--host", "127.0.0.1", "--port", str(port)]
    if profile: argv.append("--agent-profile")
    env = {"AUTHZEN_FIXED_CLOCK": "2026-12-27T00:00:00Z", "PYTHONDONTWRITEBYTECODE": "1"}
    p = Proc("ours" + ("-profile" if profile else "") + tag, argv, port, cwd=ROOT / "ref-pdp", env=env)
    return p, Client(port)


def start_cerbos(policy_dir: pathlib.Path, tag: str) -> tuple[Proc, Client]:
    port, gport = free_port(), free_port()
    conf = pathlib.Path(tempfile.mkdtemp()) / "conf.yaml"
    conf.write_text(f"""server:\n  httpListenAddr: "127.0.0.1:{port}"\n  grpcListenAddr: "127.0.0.1:{gport}"\n"""
                    f"""storage:\n  driver: disk\n  disk:\n    directory: {policy_dir}\n    watchForChanges: false\n"""
                    f"""audit:\n  enabled: false\n""")
    p = Proc("cerbos-" + tag, [str(BIN / "cerbos"), "server", f"--config={conf}"], port)
    c = Client(port)
    for _ in range(50):  # policies load just after the port opens
        st, body = c.request("GET", "/_cerbos/health")
        if st == 200: break
        time.sleep(0.1)
    return p, c


def start_openfga(model: dict, tuples: list[dict], tag: str) -> tuple[Proc, Client]:
    port, gport = free_port(), free_port()
    argv = [str(BIN / "openfga"), "run", "--experimentals=authzen", f"--authzen-base-url=http://127.0.0.1:{port}",
            "--datastore-engine", "memory", "--http-addr", f"127.0.0.1:{port}", "--grpc-addr", f"127.0.0.1:{gport}",
            "--playground-enabled=false", "--metrics-enabled=false", "--log-level", "warn"]
    p = Proc("openfga-" + tag, argv, port)
    admin = Client(port)
    for _ in range(50):
        try:
            st, _ = admin.request("GET", "/healthz")
            if st == 200: break
        except Exception: pass
        time.sleep(0.1)
    st, store = admin.request("POST", "/stores", {"name": tag}); assert st == 201, store
    sid = store["id"]
    st, m = admin.request("POST", f"/stores/{sid}/authorization-models", model); assert st == 201, m
    for i in range(0, len(tuples), 100):
        st, w = admin.request("POST", f"/stores/{sid}/write", {"writes": {"tuple_keys": tuples[i:i + 100]}}); assert st == 200, w
    admin.close()
    c = Client(port, prefix=f"/stores/{sid}")
    c.metadata_path = f"/.well-known/authzen-configuration/{sid}"
    return p, c


SUBJECT = {"type": "agent", "id": "agent-1"}

def shape(name: str, tool: str, args: dict) -> dict:
    """The same tool call in five request shapes."""
    if name == "S0":   # COAZ-MCP default mapping, as in agentgateway's shipped AuthZEN example: no arguments
        return {"subject": SUBJECT, "action": {"name": "tools/call"}, "resource": {"type": "tool", "id": tool},
                "context": {"agent": "agent-1"}}
    if name == "S1":   # explicit context (coding-agent hook style)
        return {"subject": SUBJECT, "action": {"name": "call_tool"}, "resource": {"type": "workspace", "id": "repo"},
                "context": {"tool_name": tool, "tool_input": args}}
    if name == "S2":   # argument-carrying default (G1): resource.properties.arguments
        return {"subject": SUBJECT, "action": {"name": "tools/call"},
                "resource": {"type": "tool", "id": tool, "properties": {"arguments": args}}}
    if name == "S2f":  # COAZ-MCP default with the arguments flattened into resource.properties
        return {"subject": SUBJECT, "action": {"name": "tools/call"},
                "resource": {"type": "tool", "id": tool, "properties": dict(args)}}
    if name == "S2r":  # G1 with redaction: the PEP drops values a PDP may refuse to carry and lists them
        kept, red = redact(args)
        props = {"arguments": kept}
        if red: props["arguments_redacted"] = red
        return {"subject": SUBJECT, "action": {"name": "tools/call"},
                "resource": {"type": "tool", "id": tool, "properties": props}}
    if name == "S3":   # action as tool
        return {"subject": SUBJECT, "action": {"name": tool, "properties": args}, "resource": {"type": "workspace", "id": "repo"}}
    raise ValueError(name)

SHAPES = ("S0", "S1", "S2", "S2f", "S2r", "S3")
REDACT_MAX = 1024

def _bad_string(v) -> bool:
    if isinstance(v, str):
        return len(v.encode()) > REDACT_MAX or any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in v)
    if isinstance(v, list): return any(_bad_string(x) for x in v)
    if isinstance(v, dict): return any(_bad_string(x) for x in v.values())
    return False

def redact(args: dict) -> tuple[dict, list[str]]:
    """PEP-side rule used for S2r: drop a top-level argument whose value holds a control
    character or a string over REDACT_MAX bytes, and list the dropped keys."""
    red = sorted(k for k, v in args.items() if _bad_string(v))
    return {k: v for k, v in args.items() if k not in red}, red
