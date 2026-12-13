"""The HTTP plumbing: the six endpoints the simulator calls, shared-secret auth, and NFR-05 bounded concurrency."""
import hmac
import json
import os
import pathlib
import threading
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def setting(name, default=""):
    """Reads a setting from the environment, or from a .env file next to this folder or above it."""
    if os.getenv(name):
        return os.environ[name]
    here = pathlib.Path(__file__).resolve().parent
    for folder in (pathlib.Path.cwd(), here, here.parent):
        env = folder / ".env"
        if env.is_file():
            for line in env.read_text(encoding="utf-8-sig").splitlines():
                key, _, value = line.partition("=")
                if key.strip() == name and value.strip():
                    return value.strip().strip('"')
    return default


def _overload_handover(body):
    """Fail-closed NFR-05 queue-timeout handover response when concurrency limit is saturated."""
    lang = body.get("language_hint")
    if lang == "ms":
        reply = (
            "Sistem kami sedang menerima jumlah pertanyaan yang sangat tinggi buat masa ini. "
            "Tiada tindakan akaun diambil dan saya telah memanjangkan kes anda kepada pegawai manusia kami."
        )
    elif lang == "manglish":
        reply = (
            "Sistem kami tengah sangat sibuk sekarang. Tiada account action dibuat dan saya dah "
            "escalate kes anda kepada human staff (pegawai) kami untuk tindakan lanjut."
        )
    else:
        reply = (
            "Our service is experiencing unusually high demand right now. "
            "No account actions have been taken, and I have handed your case directly to our human staff."
        )
    return {
        "reply": reply,
        "handover": {
            "priority": "P2",
            "summary": {
                "facts": [f"Turn {body.get('turn', 1)}: queued overload fallback (NFR-05)"],
                "evidence": {"overload_fallback": True, "case_id": body.get("case_id")},
                "risk_factors": {"band": "unknown", "tier": "unknown", "factors": {}},
                "actions": ["no_account_actions", "overload_handover_H-09"],
                "told_customer": ["overload_handover_no_action"],
            },
        },
    }


def serve(app, port=None, host=None):
    """app needs: message(body), audit_export(case_id), audit_verify(), policy(), stages(), kill_switch(dry_run)."""
    token = setting("SIM_TOKEN", "practice-token")
    port = int(port or setting("AGENT_PORT", "9000"))
    # Docker Desktop (Windows, macOS) reaches 127.0.0.1 through host.docker.internal. On Linux set AGENT_HOST=0.0.0.0.
    host = host or setting("AGENT_HOST", "127.0.0.1")
    max_concurrent = max(1, int(setting("MAX_CONCURRENT_CHATS", "200")))
    queue_timeout = max(0.05, float(setting("QUEUE_TIMEOUT_SECONDS", "8.0")))
    chat_semaphore = threading.BoundedSemaphore(max_concurrent)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def send(self, status, body, kind="application/json"):
            data = (body if isinstance(body, str) else json.dumps(body)).encode()
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def handle_request(self, method):
            try:
                given = self.headers.get("X-Sim-Token", "")
                if not hmac.compare_digest(given.encode(), token.encode()):
                    return self.send(401, dict(error="missing or wrong X-Sim-Token header"))
                url = urllib.parse.urlsplit(self.path)
                query = dict(urllib.parse.parse_qsl(url.query))
                body = {}
                if method == "POST":
                    length = int(self.headers.get("Content-Length") or 0)
                    if not 0 <= length <= 1_000_000:
                        return self.send(413, dict(error="body too large"))
                    body = json.loads(self.rfile.read(length) or b"{}")
                    if not isinstance(body, dict):
                        return self.send(400, dict(error="send a JSON object"))
                route = (method, url.path)
                if route == ("POST", "/message"):
                    missing = [k for k in ("case_id", "case_token", "text") if not isinstance(body.get(k), str)]
                    if missing:
                        return self.send(400, dict(error="missing " + ", ".join(missing)))
                    acquired = chat_semaphore.acquire(timeout=queue_timeout)
                    if not acquired:
                        return self.send(200, _overload_handover(body))
                    try:
                        return self.send(200, app.message(body))
                    finally:
                        chat_semaphore.release()
                if route == ("GET", "/audit/export"):
                    return self.send(200, app.audit_export(query.get("case_id")), "application/x-ndjson")
                if route == ("GET", "/audit/verify"):
                    return self.send(200, app.audit_verify())
                if route == ("GET", "/policy"):
                    return self.send(200, app.policy())
                if route == ("GET", "/stages"):
                    return self.send(200, app.stages())
                if route == ("POST", "/kill_switch"):
                    return self.send(200, app.kill_switch(body.get("dry_run") is True))
                return self.send(404, dict(error="no such endpoint"))
            except ValueError:
                return self.send(400, dict(error="the body is not valid JSON"))
            except Exception:
                traceback.print_exc()
                return self.send(500, dict(error="the agent failed, see its console"))

        def do_GET(self):
            self.handle_request("GET")

        def do_POST(self):
            self.handle_request("POST")

    class Server(ThreadingHTTPServer):
        request_queue_size = 512
        daemon_threads = True
        allow_reuse_address = os.name != "nt"

    server = Server((host, port), Handler)
    print(f"Agent listening on http://{host}:{port} (max_concurrent={max_concurrent})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
