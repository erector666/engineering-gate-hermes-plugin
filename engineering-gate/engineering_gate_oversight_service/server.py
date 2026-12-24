"""Threaded loopback HTTP frontend for the local oversight read model."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from .api import DashboardAPI
from .operators import load_registry


def make_handler(api):
    class Handler(BaseHTTPRequestHandler):
        server_version = "EngineeringGateOversight/1"
        def _serve(self, head=False):
            parsed = urlsplit(self.path)
            status, body, headers, operator = api.handle(self.command, parsed.path, parsed.query, self.headers)
            if body is None and type(status) is int:
                if status == 200:
                    name = "index.html" if parsed.path in ("", "/") else parsed.path.lstrip("/")
                    target = Path(__import__("engineering_gate_oversight_service.api", fromlist=["__file__"]).__file__).parent / "static" / name
                    data = target.read_bytes(); content_type = {"index.html": "text/html; charset=utf-8", "app.css": "text/css; charset=utf-8", "app.js": "text/javascript; charset=utf-8"}[name]
                    headers = {"Content-Type": content_type, "Content-Length": str(len(data)), "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'self'; connect-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:"}
                    self.send_response(200)
                    for k, v in headers.items(): self.send_header(k, v)
                    self.end_headers()
                    if not head: self.wfile.write(data)
                    return
                body = {"error": "not_found"}; status = 404
            import json
            raw = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in headers.items(): self.send_header(k, v)
            self.end_headers()
            if not head: self.wfile.write(raw)
        def do_GET(self): self._serve()
        def do_HEAD(self): self._serve(True)
        def do_POST(self): self._serve()
        def do_PUT(self): self._serve()
        def do_PATCH(self): self._serve()
        def do_DELETE(self): self._serve()
        def do_OPTIONS(self): self._serve()
        def log_message(self, fmt, *args): pass
    return Handler


def main(argv=None):
    p = argparse.ArgumentParser(); p.add_argument("--state-dir", required=True); p.add_argument("--operator-registry", required=True); p.add_argument("--host", default="127.0.0.1"); p.add_argument("--port", type=int, default=8765); p.add_argument("--stale-after", type=float, default=30); p.add_argument("--rate-limit", type=int, default=300)
    a = p.parse_args(argv)
    if a.host not in ("127.0.0.1", "localhost"): p.error("only IPv4 loopback hosts are supported")
    if not 0 <= a.port <= 65535 or a.stale_after <= 0 or a.rate_limit <= 0: p.error("invalid server bounds")
    api = DashboardAPI(a.state_dir, load_registry(a.operator_registry), stale_after=a.stale_after, rate_limit=a.rate_limit)
    server = ThreadingHTTPServer((a.host, a.port), make_handler(api)); server.daemon_threads = True
    try: server.serve_forever(poll_interval=.25)
    except KeyboardInterrupt: pass
    finally: server.server_close()

if __name__ == "__main__": main()
