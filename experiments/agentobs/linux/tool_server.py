"""Uninstrumented HTTP 'tool backend' for the OBI experiment (stdlib, no OpenTelemetry).
GET /tool/lookup, POST /tool/run; /tool/flaky fails every other call (for retry checks)."""
import http.server, json, sys

state = {"flaky": 0}

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a):
        pass
    def _send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b)))
        self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path.startswith("/tool/flaky"):
            state["flaky"] += 1
            return self._send(503 if state["flaky"] % 2 else 200, {"ok": state["flaky"] % 2 == 0})
        self._send(200, {"ok": True, "items": 3})
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0); self.rfile.read(n)
        self._send(200, {"ok": True, "bytes": n})

if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 18765), H).serve_forever()
