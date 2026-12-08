"""Pocket 0.3: read-only local agent directory; no model execution."""
import argparse
import hmac
import ipaddress
import os
import re
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

def agents(root):
    # The private project's own path registry is authoritative.
    registry = (root / "PERCORSI.md").read_text(encoding="utf-8-sig")
    result = []
    for name, relative in re.findall(r"\|\s*`AGENTE_([A-Z0-9_]+)`\s*\|\s*`([^`]+)`", registry):
        path = (root / relative).resolve()
        if not path.is_relative_to(root) or not path.is_file():
            raise ValueError("Invalid agent registry")
        result.append(name.lower().capitalize())
    if not result or len(result) > 24:
        raise ValueError("Invalid agent count")
    return list(dict.fromkeys(result))

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            self.reply(200, "ok")
            return
        if self.path != "/agents":
            self.reply(404, "Not found")
            return
        if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), ("Bearer " + self.server.token).encode()):
            self.reply(401, "Unauthorized")
            return
        try:
            self.reply(200, "\n".join(agents(self.server.root)))
        except (OSError, ValueError):
            self.reply(503, "Registry unavailable")
    def reply(self, status, value):
        body = value.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bind", required=True)
    parser.add_argument("--root", required=True, type=Path)
    args = parser.parse_args()
    ip = ipaddress.IPv4Address(args.bind)
    if not any(ip in ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        parser.error("Use a private LAN IPv4 address")
    token = os.environ.get("POCKET_TOKEN", "")
    if not re.fullmatch(r"[A-Za-z0-9]{16,64}", token):
        parser.error("Set POCKET_TOKEN to 16-64 alphanumeric characters")
    root = args.root.resolve()
    agents(root)
    with ThreadingHTTPServer((str(ip), 8765), Handler) as server:
        server.root, server.token = root, token
        print(f"Gateway read-only: http://{ip}:8765", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
