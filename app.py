#!/usr/bin/env python3
"""netscan-routerpanel (127.0.0.1:8765).

Phase 1: POST /api/scan      {start_ip, stop_ip, ports, timeout}
Phase 2: POST /api/ssid      {targets?, usernames, passwords, timeout}
Output : scan_result.txt + connected.txt written next to this file.
Scan only networks you own / are authorized to test.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from scanner import scan_range
from router_ssid import probe_all

HOST = "0.0.0.0"
PORT = 8765
ROOT = Path(__file__).resolve().parent
CONNECTED_FILE = ROOT / "connected.txt"
RESULT_FILE = ROOT / "scan_result.txt"

_state = {"connected": [], "results": []}
_lock = threading.Lock()


def _target_str(c):
    return f"{c['ip']}:{c['port']}"


def build_output_text(results) -> str:
    login_ok, no_login = [], []
    for r in results:
        ip_port = r.get("target") or f"{r.get('ip','')}:{r.get('port','')}"
        ssid = (r.get("ssid") or "").replace(",", " ")
        user = r.get("login_user") or ""
        pwd = r.get("login_password") or ""
        line = f"{ip_port}, {ssid}, {user}, {pwd}"
        if r.get("logged_in") or r.get("status") in ("OK", "OK_NO_SSID"):
            login_ok.append((line, r))
        else:
            no_login.append((line, r))

    lines = [
        "# netscan-routerpanel output",
        "# format: IP-ADDRESS:PORT, SSID, LOGIN_USERNAME, LOGIN_PASSWORD",
        "# empty SSID/username/password = unknown ; login-capable listed first",
        "",
        "# ==== connected + login ok ====",
    ]
    lines += [l for l, _ in login_ok] or ["# (none)"]
    lines += ["", "# connected but no login"]
    lines += [l for l, _ in no_login] or ["# (none)"]
    return "\n".join(lines) + "\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "netscan-routerpanel/1.0"

    def log_message(self, *a):
        pass

    # ---- helpers ----
    def _send_json(self, obj, code=200):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(data)

    def _send_file(self, path: Path, content_type="text/plain; charset=utf-8", download_name=None):
        if not path.exists():
            self._send_json({"ok": False, "error": "not found"}, 404)
            return
        data = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        if download_name:
            self.send_header("Content-Disposition", f'attachment; filename="{download_name}"')
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n).decode("utf-8")) if n else {}
        except Exception:
            return {}

    # ---- CORS preflight ----
    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    # ---- GET ----
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            self._send_file(ROOT / "index.html", "text/html; charset=utf-8")
        elif path == "/health":
            self._send_json({"ok": True})
        elif path == "/download/scan_result.txt":
            self._send_file(RESULT_FILE, download_name="scan_result.txt")
        elif path == "/download/connected.txt":
            self._send_file(CONNECTED_FILE, download_name="connected.txt")
        elif path == "/api/last":
            with _lock:
                self._send_json({"ok": True, "connected": _state["connected"], "results": _state["results"]})
        else:
            self._send_json({"ok": False, "error": "not found"}, 404)

    # ---- POST ----
    def do_POST(self):
        path = self.path.split("?", 1)[0]
        body = self._body()

        if path == "/api/scan":
            start_ip = (body.get("start_ip") or "").strip()
            stop_ip = (body.get("stop_ip") or "").strip()
            ports = body.get("ports") or [80, 8080]
            timeout = float(body.get("timeout") or 1.0)
            try:
                connected = scan_range(start_ip, stop_ip, ports=ports, timeout=timeout)
            except ValueError as e:
                self._send_json({"ok": False, "error": str(e)})
                return
            with _lock:
                _state["connected"] = connected
            CONNECTED_FILE.write_text(
                "\n".join(_target_str(c) for c in connected) + ("\n" if connected else ""),
                encoding="utf-8")
            self._send_json({"ok": True, "connected": connected,
                             "output_file": str(CONNECTED_FILE)})

        elif path == "/api/ssid":
            # keep blanks too (default try: blank user/pass; password-only routers)
            usernames = [str(u) for u in (body.get("usernames") or [])]
            passwords = [str(p) for p in (body.get("passwords") or [])]
            # keep user-supplied order; router_ssid appends blank fallbacks last
            timeout = float(body.get("timeout") or 6.0)
            targets = [str(t).strip() for t in (body.get("targets") or []) if str(t).strip()]
            if not targets:
                with _lock:
                    targets = [_target_str(c) for c in _state["connected"]]
            if not targets:
                self._send_json({"ok": False, "error": "no targets; run /api/scan first"})
                return
            results = probe_all(targets, usernames=usernames, passwords=passwords, timeout=timeout)
            with _lock:
                _state["results"] = results
            text = build_output_text(results)
            RESULT_FILE.write_text(text, encoding="utf-8")
            self._send_json({"ok": True, "results": results,
                             "output_file": str(RESULT_FILE),
                             "output_text": text})
        else:
            self._send_json({"ok": False, "error": "not found"}, 404)


def main():
    print(f"netscan-routerpanel -> http://{HOST}:{PORT}  (dir: {ROOT})")
    print("Scan only networks you own / are authorized to test.")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
