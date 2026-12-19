#!/usr/bin/env python3
"""Lardhost Remote Panel - private device list for the Lardhost RustDesk server.

Design & development - Landy Dawood - lardhost.ca

Security design
- Python standard library only (no third-party code).
- Listens on 127.0.0.1 only; nginx in front adds HTTPS and the page password.
- Device endpoints (/api/heartbeat, /api/sysinfo, /api/sysinfo_ver) only RECEIVE data.
  The panel never sends commands or settings to devices: replies are always
  "{}" / "SYSINFO_UPDATED", never "strategy" or "disconnect".
- Admin endpoints (/_admin/...) accept changes only from the same origin.
- All data stays in one local SQLite file.
"""
import json
import os
import re
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = os.environ.get("PANEL_HOST", "127.0.0.1")
PORT = int(os.environ.get("PANEL_PORT", "21114"))
DB_PATH = os.environ.get("PANEL_DB", "/var/lib/lardhost-panel/panel.db")
ORIGIN = os.environ.get("PANEL_ORIGIN", "https://remote.lardhost.ca")
ENROLL_TOKEN = os.environ.get("PANEL_ENROLL_TOKEN", "")  # devices post their password with this
ONLINE_SECONDS = 45          # devices send a heartbeat about every 15 s
MAX_BODY = 64 * 1024
MAX_DEVICES = 5000

ID_RE = re.compile(r"^[A-Za-z0-9_-]{3,32}$")
_lock = threading.Lock()
_db = None


def db():
    global _db
    if _db is None:
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        _db = sqlite3.connect(DB_PATH, check_same_thread=False)
        _db.execute("""CREATE TABLE IF NOT EXISTS devices (
            id TEXT PRIMARY KEY, uuid TEXT, hostname TEXT, username TEXT, os TEXT,
            cpu TEXT, memory TEXT, version TEXT, ip TEXT, conns INTEGER DEFAULT 0,
            alias TEXT DEFAULT '', note TEXT DEFAULT '',
            first_seen INTEGER, last_seen INTEGER, info_at INTEGER)""")
        _db.execute("""CREATE TABLE IF NOT EXISTS groups (
            gid INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
            color TEXT DEFAULT '#38bdf8', sort INTEGER DEFAULT 0)""")
        cols = [r[1] for r in _db.execute("PRAGMA table_info(devices)")]
        if "group_id" not in cols:
            _db.execute("ALTER TABLE devices ADD COLUMN group_id INTEGER DEFAULT 0")
        if "password" not in cols:
            _db.execute("ALTER TABLE devices ADD COLUMN password TEXT DEFAULT ''")
            _db.execute("ALTER TABLE devices ADD COLUMN pw_at INTEGER DEFAULT 0")
        _db.commit()
    return _db


def clip(v, n=200):
    if v is None:
        return ""
    return str(v)[:n]


def now():
    return int(time.time())


def touch(dev_id, uuid, ip):
    """Create or update a device; refuses new devices past MAX_DEVICES."""
    c = db()
    t = now()
    row = c.execute("SELECT id FROM devices WHERE id=?", (dev_id,)).fetchone()
    if row is None:
        (count,) = c.execute("SELECT COUNT(*) FROM devices").fetchone()
        if count >= MAX_DEVICES:
            return False
        c.execute("INSERT INTO devices (id, uuid, ip, first_seen, last_seen) VALUES (?,?,?,?,?)",
                  (dev_id, uuid, ip, t, t))
    else:
        c.execute("UPDATE devices SET uuid=?, ip=?, last_seen=? WHERE id=?", (uuid, ip, t, dev_id))
    return True


class Handler(BaseHTTPRequestHandler):
    server_version = "LardhostPanel"
    sys_version = ""

    def log_message(self, fmt, *args):  # keep logs short; no request bodies
        pass

    # ---- helpers -------------------------------------------------------
    def client_ip(self):
        return clip(self.headers.get("X-Real-IP") or self.client_address[0], 64)

    def send(self, code, body, ctype="text/plain; charset=utf-8", extra=None):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def read_json(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return None
        if n <= 0 or n > MAX_BODY:
            return None
        try:
            v = json.loads(self.rfile.read(n).decode("utf-8", "replace"))
        except (ValueError, UnicodeDecodeError):
            return None
        return v if isinstance(v, dict) else None

    def same_origin(self):
        return (self.headers.get("Origin") == ORIGIN
                and self.headers.get("X-Lardhost") == "1")

    # ---- routes --------------------------------------------------------
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/_admin", "/_admin/"):
            return self.send(200, PAGE, "text/html; charset=utf-8", {
                "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'; "
                                           "style-src 'unsafe-inline'; img-src data:; "
                                           "connect-src 'self'; frame-ancestors 'none'"})
        if path == "/_admin/devices.json":
            t = now()
            with _lock:
                rows = db().execute(
                    "SELECT id, hostname, username, os, version, ip, conns, alias, note, "
                    "first_seen, last_seen, group_id, password FROM devices ORDER BY last_seen DESC").fetchall()
                grows = db().execute(
                    "SELECT gid, name, color FROM groups ORDER BY sort, name COLLATE NOCASE").fetchall()
            gids = {g[0] for g in grows}
            out = [{"id": r[0], "hostname": r[1], "username": r[2], "os": r[3],
                    "version": r[4], "ip": r[5], "conns": r[6], "alias": r[7], "note": r[8],
                    "first_seen": r[9], "last_seen": r[10],
                    "group_id": r[11] if r[11] in gids else 0, "password": r[12] or "",
                    "online": (t - (r[10] or 0)) <= ONLINE_SECONDS} for r in rows]
            groups = [{"gid": g[0], "name": g[1], "color": g[2]} for g in grows]
            return self.send(200, json.dumps({"now": t, "devices": out, "groups": groups}),
                             "application/json")
        if path == "/api/version" or path == "/api/health":
            return self.send(200, "OK")
        return self.send(404, "Not found")

    def do_POST(self):
        path = self.path.split("?", 1)[0]

        # ---- device endpoints: receive only ----
        if path == "/api/heartbeat":
            v = self.read_json()
            if not v or not ID_RE.match(str(v.get("id", ""))):
                return self.send(200, "{}", "application/json")
            conns = v.get("conns") or []
            need = None
            with _lock:
                if touch(str(v["id"]), clip(v.get("uuid"), 128), self.client_ip()):
                    db().execute("UPDATE devices SET conns=? WHERE id=?",
                                 (len(conns) if isinstance(conns, list) else 0, str(v["id"])))
                    need = db().execute("SELECT info_at FROM devices WHERE id=?",
                                        (str(v["id"]),)).fetchone()
                    db().commit()
            # Only ever ask for the device's own info; never send settings or commands.
            if need is not None and not need[0]:
                return self.send(200, '{"sysinfo":1}', "application/json")
            return self.send(200, "{}", "application/json")

        if path == "/api/sysinfo":
            v = self.read_json()
            if not v or not ID_RE.match(str(v.get("id", ""))):
                return self.send(200, "ID_NOT_FOUND")
            with _lock:
                if touch(str(v["id"]), clip(v.get("uuid"), 128), self.client_ip()):
                    db().execute(
                        "UPDATE devices SET hostname=?, username=?, os=?, cpu=?, memory=?, "
                        "version=?, info_at=? WHERE id=?",
                        (clip(v.get("hostname"), 120), clip(v.get("username"), 120),
                         clip(v.get("os"), 200), clip(v.get("cpu"), 200),
                         clip(v.get("memory"), 60), clip(v.get("version"), 40), now(),
                         str(v["id"])))
                    db().commit()
            return self.send(200, "SYSINFO_UPDATED")

        if path == "/api/sysinfo_ver":
            return self.send(200, "1")

        # device reports its own permanent password, authenticated by the enroll token
        if path == "/api/enroll":
            if not ENROLL_TOKEN:
                return self.send(403, "disabled")
            v = self.read_json()
            if not v or not ID_RE.match(str(v.get("id", ""))):
                return self.send(400, "bad id")
            if str(v.get("token", "")) != ENROLL_TOKEN:
                return self.send(403, "bad token")
            pw = clip(v.get("password"), 128)
            with _lock:
                if touch(str(v["id"]), clip(v.get("uuid"), 128), self.client_ip()):
                    db().execute("UPDATE devices SET password=?, pw_at=? WHERE id=?",
                                 (pw, now(), str(v["id"])))
                    db().commit()
            return self.send(200, '{"ok":true}', "application/json")

        # ---- admin endpoints (behind nginx password + same-origin check) ----
        m = re.match(r"^/_admin/devices/([A-Za-z0-9_-]{3,32})/(save|delete)$", path)
        if m:
            if not self.same_origin():
                return self.send(403, "Forbidden")
            dev_id, action = m.group(1), m.group(2)
            with _lock:
                if action == "delete":
                    db().execute("DELETE FROM devices WHERE id=?", (dev_id,))
                else:
                    v = self.read_json() or {}
                    db().execute("UPDATE devices SET alias=?, note=?, group_id=? WHERE id=?",
                                 (clip(v.get("alias"), 80), clip(v.get("note"), 500),
                                  self.valid_gid(v.get("group_id")), dev_id))
                db().commit()
            return self.send(200, '{"ok":true}', "application/json")

        # move many devices to one group
        if path == "/_admin/devices/move":
            if not self.same_origin():
                return self.send(403, "Forbidden")
            v = self.read_json() or {}
            ids = [str(x) for x in (v.get("ids") or []) if ID_RE.match(str(x))][:1000]
            with _lock:
                gid = self.valid_gid(v.get("group_id"))
                db().executemany("UPDATE devices SET group_id=? WHERE id=?", [(gid, i) for i in ids])
                db().commit()
            return self.send(200, '{"ok":true}', "application/json")

        # groups: create / save / delete
        if path == "/_admin/groups/create":
            if not self.same_origin():
                return self.send(403, "Forbidden")
            v = self.read_json() or {}
            name = clip(v.get("name"), 60).strip()
            if not name:
                return self.send(400, "Name required")
            with _lock:
                (count,) = db().execute("SELECT COUNT(*) FROM groups").fetchone()
                if count >= 200:
                    return self.send(400, "Too many groups")
                db().execute("INSERT INTO groups (name, color) VALUES (?,?)",
                             (name, self.valid_color(v.get("color"))))
                db().commit()
            return self.send(200, '{"ok":true}', "application/json")

        m = re.match(r"^/_admin/groups/(\d{1,9})/(save|delete)$", path)
        if m:
            if not self.same_origin():
                return self.send(403, "Forbidden")
            gid, action = int(m.group(1)), m.group(2)
            with _lock:
                if action == "delete":
                    db().execute("UPDATE devices SET group_id=0 WHERE group_id=?", (gid,))
                    db().execute("DELETE FROM groups WHERE gid=?", (gid,))
                else:
                    v = self.read_json() or {}
                    name = clip(v.get("name"), 60).strip()
                    if name:
                        db().execute("UPDATE groups SET name=?, color=? WHERE gid=?",
                                     (name, self.valid_color(v.get("color")), gid))
                db().commit()
            return self.send(200, '{"ok":true}', "application/json")

        return self.send(404, "Not found")

    def valid_gid(self, g):
        try:
            g = int(g or 0)
        except (TypeError, ValueError):
            return 0
        if g <= 0:
            return 0
        row = db().execute("SELECT gid FROM groups WHERE gid=?", (g,)).fetchone()
        return g if row else 0

    @staticmethod
    def valid_color(c):
        c = str(c or "")
        return c if re.match(r"^#[0-9a-fA-F]{6}$", c) else "#38bdf8"


PAGE = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "page.html"), encoding="utf-8").read()


def main():
    db()
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    srv.daemon_threads = True
    print(f"Lardhost panel listening on {HOST}:{PORT}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
