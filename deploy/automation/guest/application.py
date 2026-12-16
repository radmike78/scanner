"""Loopback SQLite workload for the disposable guest only. No external input paths."""
import http.client
import http.server
import json
import os
from pathlib import Path
import secrets
import signal
import sqlite3
import time


def validate_profile(profile):
    if (set(profile) != {"name", "expected", "max_ms"} or profile["name"] != "orders/v1"
            or type(profile["expected"]) != int or not 1 <= profile["expected"] <= 100
            or type(profile["max_ms"]) != int or not 1 <= profile["max_ms"] <= 30000):
        raise ValueError("invalid orders profile")
    return profile


def exercise(profile, stage):
    validate_profile(profile)
    # Persist the committed order in the overlay across reboot. A recovery
    # boot starts from the original disk and must recreate an empty database.
    db = Path("/var/lib/krino-orders")
    if stage in ("baseline", "recovery"):
        db.mkdir(mode=0o700)
        os.chown(db, 65534, 65534)
    if db.is_symlink() or db.stat().st_uid != 65534:
        raise ValueError("unexpected workload directory")
    writer, reader = secrets.token_hex(24), secrets.token_hex(24)

    class Orders(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def respond(self, status, body):
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(body).encode())

        def handle_order(self):
            token = self.headers.get("Authorization")
            if token not in (writer, reader):
                return self.respond(401, None)
            if self.command == "POST" and token != writer:
                return self.respond(403, None)
            if self.path != "/orders":
                return self.respond(404, None)
            with sqlite3.connect(db / "orders.db", timeout=1) as conn:
                conn.execute("CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY)")
                if self.command == "POST":
                    conn.execute("INSERT INTO orders DEFAULT VALUES")
                count = conn.execute("SELECT count(*) FROM orders").fetchone()[0]
                integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
            self.respond(200, {"count": count, "integrity": integrity})

        do_GET = do_POST = handle_order

    server = http.server.HTTPServer(("127.0.0.1", 0), Orders)
    pid = os.fork()
    if pid == 0:
        try:
            os.setgroups([])
            os.setgid(65534)
            os.setuid(65534)
            server.serve_forever()
        finally:
            os._exit(1)

    def call(method, token, status):
        client = http.client.HTTPConnection(*server.server_address, timeout=5)
        try:
            client.request(method, "/orders", headers={"Authorization": token})
            response = client.getresponse()
            if response.status != status:
                raise ValueError("unexpected API status")
            return json.loads(response.read(512))
        finally:
            client.close()

    try:
        start = time.monotonic()
        call("GET", "", 401)
        call("POST", reader, 403)
        if stage in ("baseline", "recovery"):
            if call("GET", reader, 200) != {"count": 0, "integrity": "ok"}:
                raise ValueError("unexpected initial data")
            call("POST", writer, 200)
        row = call("GET", reader, 200)
        elapsed = max(1, int(1000 * (time.monotonic() - start)))
        if row != {"count": profile["expected"], "integrity": "ok"} or elapsed > profile["max_ms"]:
            raise ValueError("orders contract failed")
        return elapsed
    finally:
        server.server_close()
        os.kill(pid, signal.SIGTERM)
        os.waitpid(pid, 0)
