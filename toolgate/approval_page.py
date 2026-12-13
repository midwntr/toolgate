"""A small human approval page (stdlib http.server, no framework).

Production would put this behind SSO.  It is intentionally minimal: list
pending approvals, approve or deny one, and show recent audit rows.
"""

from __future__ import annotations

import html
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from .db import Store


def _page(store: Store, message: str = "") -> str:
    rows = []
    for approval in store.list_approvals():
        if approval["status"] != "pending":
            continue
        args = html.escape(json.dumps(json.loads(approval["args_json"]), sort_keys=True))
        rows.append(
            f"<tr><td>{html.escape(approval['id'])}</td><td>{html.escape(approval['user'])}</td>"
            f"<td>{html.escape(approval['tool'])}</td><td><code>{args}</code></td>"
            f"<td>{html.escape(approval['reason'])}</td>"
            f"<td><form method='post'><input type='hidden' name='id' value='{html.escape(approval['id'])}'>"
            "<button name='decision' value='approved'>Approve</button>"
            "<button name='decision' value='denied'>Deny</button></form></td></tr>"
        )
    audit = "".join(
        f"<li>{html.escape(row['ts'])} {html.escape(row['actor'])} {html.escape(row['action'])} "
        f"{html.escape(row['decision'])} {html.escape(row['tool'] or '')}</li>"
        for row in store.list_audit()[-15:]
    )
    return f"""<!doctype html><html><head><title>ToolGate approvals</title>
<style>body{{font-family:system-ui;margin:2rem}}table{{border-collapse:collapse}}
td,th{{border:1px solid #ccc;padding:.4rem}}code{{font-size:.85em}}</style></head>
<body><h1>ToolGate approval queue</h1><p>{html.escape(message)}</p>
<table><tr><th>ID</th><th>User</th><th>Tool</th><th>Arguments</th><th>Reason</th><th>Decision</th></tr>
{''.join(rows) or '<tr><td colspan=6>No pending approvals</td></tr>'}</table>
<h2>Recent audit</h2><ul>{audit}</ul></body></html>"""


def make_handler(store: Store):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = _page(store).encode("utf-8")
            self.send_response(200)
            self.send_header("content-type", "text/html; charset=utf-8")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("content-length", 0))
            form = parse_qs(self.rfile.read(length).decode("utf-8"))
            approval_id = (form.get("id") or [""])[0]
            decision = (form.get("decision") or [""])[0]
            message = ""
            if approval_id and decision in ("approved", "denied"):
                if store.get_approval(approval_id) is None:
                    message = f"Unknown approval {approval_id}"
                else:
                    store.decide_approval(approval_id, decision)
                    message = f"{approval_id} {decision}"
            self.send_response(303)
            self.send_header("location", "/")
            self.send_header("content-length", "0")
            self.end_headers()

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

    return Handler


def serve(store: Store, host: str = "127.0.0.1", port: int = 8099) -> None:
    httpd = HTTPServer((host, port), make_handler(store))
    print(f"approval page on http://{host}:{port}")
    httpd.serve_forever()
