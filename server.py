#!/usr/bin/env python3
"""RIXXY AUTH - license server for RIXXY MODZ.

Speaks the small API that example_win32_directx11/src/auth/RixxyAuth.hpp calls:

    POST /api/v1/init       {app_id, app_secret}                  -> {ok, session_id}
    POST /api/v1/license    {session_id, license_key, hwid}       -> {ok, token, days_left}
    POST /api/v1/login      {session_id, username, password, hwid}-> {ok, token, days_left}
    POST /api/v1/heartbeat  {token}                               -> {ok, days_left}
    POST /api/v1/logout     {token}                               -> {ok}

All state lives in SQLite (rixxy_auth.db), so keys, users, sessions and
tokens survive a restart. Admin API and web panel are in admin_api.py and
admin.html.

No external packages. Python 3.10+.

    python server.py                          start on 127.0.0.1:3001
    python server.py --host 0.0.0.0 --port 3001
    python server.py addkey [KEY] [days]      create a key (random if no KEY)
    python server.py adduser NAME PASS [days]
    python server.py list | users | tokens | log
    python server.py revoke KEY | unrevoke KEY | reset-hwid KEY
    python server.py extend KEY DAYS
    python server.py token                    print the admin token
    python server.py backup                   copy the database file
"""

import argparse
import json
import os
import secrets
import shutil
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import admin_api
import authz
import db as D
import security as S

HERE = os.path.dirname(os.path.abspath(__file__))
ADMIN_HTML = os.path.join(HERE, "admin.html")
RESELLER_HTML = os.path.join(HERE, "reseller.html")

APP_ID = os.environ.get("RIXXY_APP_ID", "rixxy-modz")
APP_SECRET = os.environ.get("RIXXY_APP_SECRET") or __import__("secrets").token_urlsafe(32)

# Tunables (env overrides for deployment).
MAX_BODY = int(os.environ.get("RIXXY_MAX_BODY", str(64 * 1024)))
MAX_WORKERS = int(os.environ.get("RIXXY_MAX_WORKERS", "64"))
MAX_PER_MIN = int(os.environ.get("RIXXY_MAX_PER_MIN", "180"))
FAIL_WINDOW = 300
FAIL_MAX = 25
TRUST_CLOUDFLARE = os.environ.get("RIXXY_TRUST_CLOUDFLARE", "") == "1"
REQUIRE_CLOUDFLARE = os.environ.get("RIXXY_REQUIRE_CLOUDFLARE", "") == "1"
TRUST_PROXY = os.environ.get("RIXXY_TRUST_PROXY", "") == "1"
SECURE_COOKIES = os.environ.get("RIXXY_SECURE_COOKIES", "") == "1"

LIMITER = S.RateLimiter()


def note_fail(ip):
    LIMITER.allow("fail|" + ip, FAIL_MAX, FAIL_WINDOW)


def is_blocked(ip):
    return LIMITER.blocked("fail|" + ip, FAIL_MAX, FAIL_WINDOW)


def clear_fails(ip):
    LIMITER.reset("fail|" + ip)


def admin_token():
    return authz.admin_token()


class Handler(BaseHTTPRequestHandler):
    server_version = "RIXXYAUTH/2.0"
    protocol_version = "HTTP/1.1"

    # ---- plumbing ----
    timeout = 15

    def log_message(self, fmt, *args):
        sys.stderr.write("[%s] %s %s\n" % (time.strftime("%H:%M:%S"), self.client_ip(), fmt % args))

    def client_ip(self):
        return S.client_ip(self.headers, self.client_address[0], TRUST_CLOUDFLARE, TRUST_PROXY)

    def is_https(self):
        if self.headers.get("X-Forwarded-Proto", "").lower() == "https":
            return True
        return isinstance(self.connection, ssl.SSLSocket)

    def cookie(self, name, value, max_age, path="/"):
        secure = SECURE_COOKIES or self.is_https()
        return S.build_cookie(name, value, max_age, path=path, secure=secure)

    def reply_raw(self, code, body, ctype="application/json", extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in S.security_headers().items():
            self.send_header(k, v)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def reply(self, code, payload):
        self.reply_raw(code, json.dumps(payload))

    def read_json(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        if n > MAX_BODY:
            return None
        raw = self.rfile.read(n) if n > 0 else b"{}"
        try:
            data = json.loads(raw.decode("utf-8") or "{}")
        except Exception:
            data = {}
        return data if isinstance(data, dict) else {}

    def gate(self):
        """Cloudflare-only mode, then per-IP rate limit."""
        if REQUIRE_CLOUDFLARE and not S.is_cloudflare_ip(self.client_address[0]):
            self.reply(403, {"ok": False, "msg": "Forbidden"})
            return False
        if not LIMITER.allow("ok|" + self.client_ip(), MAX_PER_MIN, 60):
            self.reply(429, {"ok": False, "msg": "Too many requests"})
            return False
        return True

    def require_identity(self, query=None):
        who = authz.identify(self)
        if who is None:
            self.reply(401, {"ok": False, "msg": "Admin login required"})
            return None
        return who

    # ---- routes ----
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        if not self.gate():
            return
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = parse_qs(parsed.query)

        if path in ("/", "/api/v1/health"):
            self.reply(200, {"ok": True, "service": "RIXXY AUTH", "version": "2.1", "app_id": APP_ID})
        elif path.startswith("/enroll/"):
            self.handle_enroll(path[len("/enroll/"):])
        elif path in ("/admin", "/admin.html"):
            self.serve_admin_page()
        elif path in ("/reseller", "/reseller.html"):
            self.serve_page(RESELLER_HTML)
        elif path.startswith("/admin/api/"):
            who = self.require_identity(query)
            if who:
                admin_api.handle_get(self, path, query, who)
        else:
            self.reply(404, {"ok": False, "msg": "Not found"})

    def do_POST(self):
        if not self.gate():
            return
        path = urlparse(self.path).path.rstrip("/") or "/"
        data = self.read_json()
        if data is None:
            self.reply(413, {"ok": False, "msg": "Request too large"})
            return

        if path.startswith("/admin/api/"):
            if not authz.same_origin_ok(self):
                self.reply(403, {"ok": False, "msg": "Bad origin"})
                return
            who = self.require_identity()
            if who:
                admin_api.handle_post(self, path, data, who)
            return

        if path == "/reseller/api/login":
            if authz.same_origin_ok(self):
                self.reseller_login(data)
            else:
                self.reply(403, {"ok": False, "msg": "Bad origin"})
            return
        if path == "/reseller/api/logout":
            self.reseller_logout()
            return

        routes = {
            "/api/v1/init": self.api_init,
            "/api/v1/license": self.api_license,
            "/api/v1/login": self.api_login,
            "/api/v1/heartbeat": self.api_heartbeat,
            "/api/v1/logout": self.api_logout,
        }
        fn = routes.get(path)
        if fn is not None:
            if is_blocked(self.client_ip()):
                self.reply(429, {"ok": False, "msg": "Too many attempts. Wait 5 minutes."})
                return
            fn(data)
        else:
            self.reply(404, {"ok": False, "msg": "Not found"})

    def serve_page(self, filename, csp=None):
        try:
            with open(filename, "r", encoding="utf-8") as f:
                html = f.read()
        except OSError:
            self.reply(404, {"ok": False, "msg": "Not found"})
            return
        self.reply_raw(200, html, "text/html; charset=utf-8", {"Content-Security-Policy": csp or S.ADMIN_CSP})

    def serve_admin_page(self):
        """The owner page is invisible without an approved owner device cookie."""
        dev = authz.owner_device(self)
        if dev is None:
            self.reply(404, {"ok": False, "msg": "Not found"})
            return
        D.touch_device(dev["id"], self.client_ip())
        self.serve_page(ADMIN_HTML)

    def handle_enroll(self, code):
        row = D.consume_enroll_code(code.strip())
        if row is None or row["role"] != "owner":
            self.reply(404, {"ok": False, "msg": "Not found"})
            return
        label = row["label"] or "owner device"
        token, _dev = D.add_device(label, role="owner")
        D.audit("device.enroll", label, "ip=%s" % self.client_ip(), self.client_ip())
        cookie = self.cookie(authz.ADMIN_COOKIE, token, 30 * 86400)
        self.reply_raw(303, b"", "text/plain", {"Location": "/admin", "Set-Cookie": cookie})

    def reseller_login(self, data):
        username = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))
        with D.db() as conn:
            row = D.reseller_by_name(conn, username)
        if row is None or not D.verify_password(password, row["password_hash"]):
            note_fail(self.client_ip())
            self.reply(401, {"ok": False, "msg": "Wrong username or password"})
            return
        if row["revoked"]:
            self.reply(403, {"ok": False, "msg": "Account is disabled"})
            return
        token = D.new_reseller_session(row["id"], ip=self.client_ip())
        D.set_reseller_fields(row["id"], last_login_at=D.now())
        D.audit("reseller.login", username, "", self.client_ip())
        clear_fails(self.client_ip())
        cookie = self.cookie(authz.RES_COOKIE, token, 7 * 86400)
        self.reply_raw(200, json.dumps({"ok": True, "username": username}),
                       extra={"Set-Cookie": cookie})

    def reseller_logout(self):
        token = authz.cookie_value(self, authz.RES_COOKIE)
        if token:
            D.revoke_reseller_session(token)
        cookie = self.cookie(authz.RES_COOKIE, "", 0)
        self.reply_raw(200, json.dumps({"ok": True}), extra={"Set-Cookie": cookie})

    # ---- client API ----
    def api_init(self, data):
        if data.get("app_id") != APP_ID or data.get("app_secret") != APP_SECRET:
            note_fail(self.client_ip())
            self.reply(401, {"ok": False, "msg": "Bad app_id or app_secret"})
            return
        sid = D.new_session(self.client_ip(), self.headers.get("User-Agent", ""))
        self.reply(200, {"ok": True, "session_id": sid})

    def api_license(self, data):
        sid = str(data.get("session_id", ""))
        if not D.session_exists(sid):
            self.reply(401, {"ok": False, "msg": "Invalid session. Try again."})
            return
        key = str(data.get("license_key", "")).strip().upper()
        hwid = str(data.get("hwid", "")).strip()
        with D.db() as conn:
            row = D.license_row(conn, key)
        if row is None:
            note_fail(self.client_ip())
            self.reply(404, {"ok": False, "msg": "License key not found"})
            return
        if row["revoked"]:
            self.reply(403, {"ok": False, "msg": "License key is revoked"})
            return
        if int(row["expires_at"]) < D.now():
            self.reply(403, {"ok": False, "msg": "License key expired"})
            return
        if not hwid:
            self.reply(400, {"ok": False, "msg": "HWID is required"})
            return
        bound = row["hwid"] or ""
        if bound and bound != hwid:
            self.reply(403, {"ok": False, "msg": "License key is bound to another PC"})
            return
        if not bound and hwid:
            D.set_license_fields(key, hwid=hwid)
        token = D.new_token(license_id=row["id"], hwid=hwid, expires_at=row["expires_at"], ip=self.client_ip())
        D.set_license_fields(key, last_login_at=D.now())
        D.audit("license.login", key, "hwid=%s" % (hwid or "-"), self.client_ip())
        clear_fails(self.client_ip())
        self.reply(200, {"ok": True, "token": token,
                         "days_left": D.days_left(row["expires_at"]), "username": key})

    def api_login(self, data):
        sid = str(data.get("session_id", ""))
        if not D.session_exists(sid):
            self.reply(401, {"ok": False, "msg": "Invalid session. Try again."})
            return
        username = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))
        hwid = str(data.get("hwid", "")).strip()
        with D.db() as conn:
            row = D.user_row(conn, username)
        if row is None or not D.verify_password(password, row["password_hash"]):
            note_fail(self.client_ip())
            self.reply(401, {"ok": False, "msg": "Wrong username or password"})
            return
        if row["revoked"]:
            self.reply(403, {"ok": False, "msg": "Account is disabled"})
            return
        if int(row["expires_at"]) < D.now():
            self.reply(403, {"ok": False, "msg": "Account expired"})
            return
        if not hwid:
            self.reply(400, {"ok": False, "msg": "HWID is required"})
            return
        bound = row["hwid"] or ""
        if bound and bound != hwid:
            self.reply(403, {"ok": False, "msg": "Account is bound to another PC"})
            return
        if not bound and hwid:
            D.set_user_fields(username, hwid=hwid)
        token = D.new_token(user_id=row["id"], hwid=hwid, expires_at=row["expires_at"], ip=self.client_ip())
        D.set_user_fields(username, last_login_at=D.now())
        D.audit("user.login", username, "hwid=%s" % (hwid or "-"), self.client_ip())
        clear_fails(self.client_ip())
        self.reply(200, {"ok": True, "token": token,
                         "days_left": D.days_left(row["expires_at"]), "username": username})

    def api_heartbeat(self, data):
        token = str(data.get("token", "")).strip()
        row = D.token_row(token) if token else None
        if row is None or row["revoked"]:
            self.reply(401, {"ok": False, "msg": "Session expired. Log in again."})
            return
        if int(row["expires_at"]) < D.now():
            D.revoke_token(token)
            self.reply(403, {"ok": False, "msg": "License key expired"})
            return
        D.touch_token(token, row["expires_at"])
        self.reply(200, {"ok": True, "days_left": D.days_left(row["expires_at"])})

    def api_logout(self, data):
        token = str(data.get("token", "")).strip()
        if token:
            D.revoke_token(token)
        self.reply(200, {"ok": True, "msg": "Logged out"})


# ---------------- maintenance ----------------

def migrate_licenses_json():
    """Import keys from the old licenses.json once, if it is still around."""
    path = os.path.join(HERE, "licenses.json")
    if not os.path.exists(path):
        return 0
    try:
        with open(path, "r", encoding="utf-8") as f:
            old = json.load(f)
    except Exception as exc:
        print("[auth] cannot read licenses.json: %s" % exc)
        return 0
    imported = 0
    for key, entry in (old.get("licenses") or {}).items():
        key = str(key).strip().upper()
        with D.db() as conn:
            if D.license_row(conn, key):
                continue
            ts = int(entry.get("created") or D.now())
            conn.execute(
                "INSERT INTO licenses(license_key, days, created_at, expires_at, hwid, revoked, note)"
                " VALUES(?,?,?,?,?,?,?)",
                (key, max(1, int((int(entry.get("expires", ts)) - ts) // 86400) or 30), ts,
                 int(entry.get("expires") or ts + 30 * 86400), entry.get("hwid") or "",
                 1 if entry.get("revoked") else 0, "imported from licenses.json"),
            )
        imported += 1
    for user, rec in (old.get("users") or {}).items():
        with D.db() as conn:
            if D.user_row(conn, user):
                continue
            ts = D.now()
            conn.execute(
                "INSERT INTO users(username, password_hash, days, created_at, expires_at, note)"
                " VALUES(?,?,?,?,?,?)",
                (user, D.hash_password(str(rec.get("password", ""))), int(rec.get("days", 30) or 30),
                 ts, ts + int(rec.get("days", 30) or 30) * 86400, "imported from licenses.json"),
            )
        imported += 1
    if imported:
        print("[auth] imported %d record(s) from licenses.json" % imported)
    return imported


def maintenance_loop():
    while True:
        time.sleep(6 * 3600)
        try:
            D.purge_expired()
        except Exception as exc:
            print("[auth] maintenance: %s" % exc)


# ---------------- command line ----------------

def fmt(ts):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(int(ts)))


def cli(args):
    cmd = args.cmd
    rest = args.rest or []

    if cmd == "addkey":
        key = rest[0].strip().upper() if rest else None
        days = int(rest[1]) if len(rest) > 1 else 30
        try:
            row = D.create_license(key=key, days=days, note=args.note or "")
        except Exception as exc:
            print("Failed: %s" % exc)
            return 1
        print("Key:    %s" % row["license_key"])
        print("Days:   %d  (expires %s)" % (row["days"], fmt(row["expires_at"])))
        return 0

    if cmd == "adduser":
        if len(rest) < 2:
            print("Usage: python server.py adduser NAME PASSWORD [days]")
            return 2
        days = int(rest[2]) if len(rest) > 2 else 30
        try:
            row = D.create_user(rest[0], rest[1], days=days, note=args.note or "")
        except Exception as exc:
            print("Failed: %s" % exc)
            return 1
        print("User:   %s" % row["username"])
        print("Days:   %d  (expires %s)" % (row["days"], fmt(row["expires_at"])))
        return 0

    if cmd == "list":
        total, rows = D.list_licenses(limit=1000)
        if not rows:
            print("No keys yet. Create one: python server.py addkey")
            return 0
        for r in rows:
            print("%-24s %-8s days_left=%-4d hwid=%-28s %s" % (
                r["license_key"], D.state_of(r["expires_at"], r["revoked"]),
                D.days_left(r["expires_at"]), r["hwid"] or "-", r["note"] or ""))
        print("total: %d" % total)
        return 0

    if cmd == "users":
        total, rows = D.list_users(limit=1000)
        if not rows:
            print("No users yet. Create one: python server.py adduser NAME PASS 30")
            return 0
        for r in rows:
            print("%-20s %-8s days_left=%-4d hwid=%-28s %s" % (
                r["username"], D.state_of(r["expires_at"], r["revoked"]),
                D.days_left(r["expires_at"]), r["hwid"] or "-", r["note"] or ""))
        print("total: %d" % total)
        return 0

    if cmd == "tokens":
        rows = D.list_tokens(limit=200)
        for r in rows:
            who = r["license_key"] or r["username"] or "-"
            print("%s... %-24s expires=%s hwid=%s" % (r["token"][:12], who, fmt(r["expires_at"]), r["hwid"] or "-"))
        print("total: %d" % len(rows))
        return 0

    if cmd == "log":
        with D.db() as conn:
            rows = conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 40").fetchall()
        for r in rows:
            print("%s %-14s %-24s %s %s" % (fmt(r["ts"]), r["action"], r["target"], r["detail"], r["ip"]))
        return 0

    if cmd in ("revoke", "unrevoke", "reset-hwid", "extend"):
        if not rest:
            print("Usage: python server.py %s KEY [DAYS]" % cmd)
            return 2
        key = rest[0].strip().upper()
        with D.db() as conn:
            row = D.license_row(conn, key)
        if row is None:
            print("No such key: %s" % key)
            return 1
        if cmd == "revoke":
            D.set_license_fields(key, revoked=1)
        elif cmd == "unrevoke":
            D.set_license_fields(key, revoked=0)
        elif cmd == "reset-hwid":
            D.set_license_fields(key, hwid="")
        else:
            days = int(rest[1]) if len(rest) > 1 else 30
            D.set_license_fields(key, expires_at=int(row["expires_at"]) + days * 86400, days=int(row["days"]) + days)
        D.audit("cli." + cmd, key, "", "cli")
        print("Done: %s %s" % (cmd, key))
        return 0

    if cmd == "device":
        action = rest[0] if rest else "add"
        if action == "add":
            label = rest[1] if len(rest) > 1 else "owner device"
            code = D.create_enroll_code(label=label, role="owner")
            public = os.environ.get("RIXXY_PUBLIC_URL", "").strip().rstrip("/")
            if not public:
                domain = os.environ.get("RAILWAY_PUBLIC_DOMAIN", "").strip().rstrip("/")
                if domain:
                    public = "https://" + domain
            if public:
                link = "%s/enroll/%s" % (public, code)
            else:
                link = "http://127.0.0.1:%d/enroll/%s" % (args.port, code)
            print("One-time enroll link (15 minutes, single use):")
            print("  %s" % link)
            print("Open it on your device. That device becomes an owner device.")
            return 0
        if action == "list":
            rows = D.list_devices()
            if not rows:
                print("No devices yet. Run: python server.py device add \"My PC\"")
                return 0
            for r in rows:
                state = "revoked" if r["revoked"] else "active"
                print("#%-3d %-20s %-7s %-8s last=%s ip=%s" % (
                    r["id"], r["label"][:20], r["role"], state,
                    fmt(r["last_seen_at"]) if r["last_seen_at"] else "-", r["last_ip"] or "-"))
            return 0
        if action == "revoke":
            if len(rest) < 2:
                print("Usage: python server.py device revoke ID")
                return 2
            D.revoke_device(int(rest[1]))
            print("Device revoked: #%s" % rest[1])
            return 0
        print("Usage: python server.py device add|list|revoke")
        return 2

    if cmd == "reseller":
        action = rest[0] if rest else "list"
        if action == "add":
            if len(rest) < 3:
                print("Usage: python server.py reseller add NAME PASSWORD [max_days] [max_keys]")
                return 2
            max_days = int(rest[3]) if len(rest) > 3 else 30
            max_keys = int(rest[4]) if len(rest) > 4 else 20
            row = D.create_reseller(rest[1], rest[2], max_days=max_days, max_keys=max_keys)
            print("Reseller: %s (id %d) max_days=%d max_keys=%d" % (
                row["username"], row["id"], row["max_days"], row["max_keys"]))
            print("Panel: /reseller")
            return 0
        if action == "list":
            rows = D.list_resellers()
            if not rows:
                print("No resellers yet. Run: python server.py reseller add NAME PASS 30 20")
                return 0
            for r in rows:
                print("#%-3d %-18s %-8s max_days=%-4d max_keys=%-4d keys=%d" % (
                    r["id"], r["username"], "revoked" if r["revoked"] else "active",
                    r["max_days"], r["max_keys"], D.count_reseller_licenses(r["id"])))
            return 0
        print("Usage: python server.py reseller add|list")
        return 2

    if cmd == "token":
        print(admin_token())
        return 0

    if cmd == "backup":
        dest = D.DB_PATH + ".%s.bak" % time.strftime("%Y%m%d-%H%M%S")
        D.backup_to(dest)
        print("Backup: %s" % dest)
        return 0

    if cmd == "check":
        print("Database: %s" % D.DB_PATH)
        print("Integrity: %s" % D.check_integrity())
        print("Licenses: %s" % D.license_counts())
        print("Owner devices: %d" % D.owner_device_count())
        return 0

    print("Unknown command: %s" % cmd)
    return 2


def main():
    ap = argparse.ArgumentParser(description="RIXXY AUTH license server")
    ap.add_argument("cmd", nargs="?", default="serve")
    ap.add_argument("rest", nargs="*")
    default_host = os.environ.get("RIXXY_HOST") or ("0.0.0.0" if os.environ.get("PORT") else "127.0.0.1")
    default_port = os.environ.get("RIXXY_PORT") or os.environ.get("PORT") or "3001"
    ap.add_argument("--host", default=default_host)
    ap.add_argument("--port", type=int, default=int(default_port))
    ap.add_argument("--tls-cert", default=os.environ.get("RIXXY_TLS_CERT", ""))
    ap.add_argument("--tls-key", default=os.environ.get("RIXXY_TLS_KEY", ""))
    ap.add_argument("--note", default="")
    args = ap.parse_args()

    D.init_db()
    migrate_licenses_json()

    if args.cmd != "serve":
        return cli(args)

    try:
        D.purge_expired()
    except Exception as exc:
        print("[auth] purge: %s" % exc)
    admin_token()
    threading.Thread(target=maintenance_loop, daemon=True).start()

    srv = LimitedServer((args.host, args.port), Handler, max_workers=MAX_WORKERS)
    if args.tls_cert and args.tls_key:
        import ssl as _ssl
        ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(args.tls_cert, args.tls_key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        print("HTTPS enabled (TLS).")
    host_disp = "127.0.0.1" if args.host == "0.0.0.0" else args.host
    print("RIXXY AUTH listening on http://%s:%d" % (host_disp, args.port))
    print("Admin panel:  http://%s:%d/admin  (open the enroll link to unlock)" % (host_disp, args.port))
    print("Reseller panel: http://%s:%d/reseller" % (host_disp, args.port))
    print("Database:     %s" % D.DB_PATH)
    print("Admin token:  python server.py token")
    print("Owner devices: %d (create one: python server.py device add \"My PC\")" % D.owner_device_count())
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        srv.server_close()
    return 0


class LimitedServer(ThreadingHTTPServer):
    """ThreadingHTTPServer that caps concurrent requests (DDoS / overload guard)."""

    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128

    def __init__(self, *args, **kwargs):
        self.max_workers = kwargs.pop("max_workers", MAX_WORKERS)
        self._sem = threading.BoundedSemaphore(self.max_workers)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self._sem.acquire(blocking=False):
            try:
                request.close()
            except OSError:
                pass
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._sem.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._sem.release()


if __name__ == "__main__":
    sys.exit(main())
