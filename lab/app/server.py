import json
import os
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

LOG_PATH = "/var/log/app/app.jsonl"
DEMO_USERS = {"alice": "LabPass2026!", "bob": "DevSecOps2026!"}


def log_event(event_type, **fields):
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "service": "demo-app",
        "event": event_type,
        **fields,
    }
    line = json.dumps(record)
    print(line, flush=True)
    with open(LOG_PATH, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")


class LabHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def _client_ip(self):
        return self.headers.get("X-Real-IP") or self.client_address[0]

    def _send_json(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        return len(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        src_ip = self._client_ip()
        ua = self.headers.get("User-Agent", "")

        if parsed.path == "/health":
            self._send_json(200, {"status": "ok"})
            return

        if parsed.path == "/search":
            q = params.get("q", [""])[0]
            size = self._send_json(200, {"query": q, "results": ["item-1", "item-2"]})
            log_event("search_query", src_ip=src_ip, path=parsed.path, query=q, status=200, bytes=size, user_agent=ua)
            return

        if parsed.path == "/export":
            try:
                rows = max(1, min(int(params.get("rows", ["5"])[0]), 5000))
            except ValueError:
                rows = 5
            data = [{"id": i, "account": f"demo-{i:04d}@example.test"} for i in range(1, rows + 1)]
            size = self._send_json(200, {"rows": rows, "records": data})
            log_event("data_export", src_ip=src_ip, path=parsed.path, rows=rows, status=200, bytes=size, user_agent=ua)
            return

        size = self._send_json(404, {"error": "not found"})
        log_event("http_not_found", src_ip=src_ip, path=parsed.path, status=404, bytes=size, user_agent=ua)

    def do_POST(self):
        parsed = urlparse(self.path)
        src_ip = self._client_ip()
        ua = self.headers.get("User-Agent", "")
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"

        if parsed.path == "/login":
            try:
                body = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError:
                body = {}
            username = str(body.get("username", ""))
            password = str(body.get("password", ""))
            if DEMO_USERS.get(username) == password:
                size = self._send_json(200, {"status": "authenticated", "user": username})
                log_event("auth_success", src_ip=src_ip, username=username, path=parsed.path, status=200, bytes=size, user_agent=ua)
            else:
                size = self._send_json(401, {"status": "denied"})
                log_event("auth_failure", src_ip=src_ip, username=username, path=parsed.path, status=401, bytes=size, user_agent=ua)
            return

        size = self._send_json(404, {"error": "not found"})
        log_event("http_not_found", src_ip=src_ip, path=parsed.path, status=404, bytes=size, user_agent=ua)


if __name__ == "__main__":
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    server = HTTPServer(("0.0.0.0", 5000), LabHandler)
    log_event("service_started", port=5000)
    server.serve_forever()
