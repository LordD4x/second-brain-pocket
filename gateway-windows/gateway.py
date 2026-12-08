"""Second Brain Pocket 0.2: local connectivity test only."""
import argparse
import ipaddress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/health":
            self.send_error(404)
            return
        body = b'{"status":"ok","version":"0.2.0","mode":"health-only"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bind", required=True, help="Private IPv4 address of this PC")
    args = parser.parse_args()
    ip = ipaddress.IPv4Address(args.bind)
    if not any(ip in ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        parser.error("Use a private LAN IPv4 address")
    with ThreadingHTTPServer((str(ip), 8765), Handler) as server:
        print(f"Gateway health-only: http://{ip}:8765/health", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
