"""Minimal local Jira + Slack webhook sink for zero-account OSS E2E notification testing."""

from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

_ISSUE_COUNTER = 0
_EVENTS: list[dict] = []


class WebhookSinkHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/events":
            body = json.dumps(_EVENTS, indent=2).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def do_POST(self) -> None:
        global _ISSUE_COUNTER
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8", errors="ignore")
        try:
            payload = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            payload = {"raw": raw}

        _EVENTS.append({"path": self.path, "payload": payload})
        print(f"[webhook-sink] POST {self.path} ({len(raw)} bytes)", flush=True)

        if "/rest/api/" in self.path and self.path.rstrip("/").endswith("/issue"):
            _ISSUE_COUNTER += 1
            proj = payload.get("fields", {}).get("project", {}).get("key", "DEMO")
            resp = json.dumps({"key": f"{proj}-{_ISSUE_COUNTER}"}).encode("utf-8")
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)
            return

        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format: str, *args: object) -> None:
        return


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 9099
    server = HTTPServer(("0.0.0.0", port), WebhookSinkHandler)
    print(f"[webhook-sink] Listening on 0.0.0.0:{port} (GET /events to inspect)", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
