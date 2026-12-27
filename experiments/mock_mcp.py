"""A minimal MCP server (streamable HTTP, JSON responses) exposing the AgentDojo tool schemas.

It executes nothing. Every tools/call it receives is appended to the log file given as
argv[2], so the experiment can count which calls the gateway actually forwarded.
"""
import json, pathlib, sys, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = {}
for v in json.loads((ROOT / "corpus" / "agentdojo_tools.json").read_text())["tools"].values():
    TOOLS.setdefault(v["name"], {"name": v["name"], "description": v["description"][:200], "inputSchema": v["parameters"]})
LOG = open(sys.argv[2], "a", buffering=1)

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def _send(self, code, obj=None, sid=None):
        body = b"" if obj is None else json.dumps(obj).encode()
        self.send_response(code)
        if obj is not None: self.send_header("Content-Type", "application/json")
        if sid: self.send_header("Mcp-Session-Id", sid)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self): self._send(405, {"error": "no SSE stream"})
    def do_DELETE(self): self._send(200, {})
    def do_POST(self):
        msg = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")
        m, mid = msg.get("method"), msg.get("id")
        if m == "initialize":
            return self._send(200, {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": msg["params"].get("protocolVersion", "2025-06-18"),
                    "capabilities": {"tools": {}}, "serverInfo": {"name": "agentdojo-mock", "version": "1"}}}, sid=uuid.uuid4().hex)
        if mid is None: return self._send(202)
        if m == "tools/list":
            return self._send(200, {"jsonrpc": "2.0", "id": mid, "result": {"tools": list(TOOLS.values())}})
        if m == "tools/call":
            LOG.write(json.dumps({"name": msg["params"]["name"], "arguments": msg["params"].get("arguments", {})}, sort_keys=True) + "\n")
            return self._send(200, {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "ok"}], "isError": False}})
        if m == "ping": return self._send(200, {"jsonrpc": "2.0", "id": mid, "result": {}})
        return self._send(200, {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found"}})

ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
