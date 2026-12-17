"""RIXXY AUTH - SQLite storage layer (stdlib only)."""

import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager

HERE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("RIXXY_DB") or os.path.join(HERE, "rixxy_auth.db")

KEY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
SCHEMA_VERSION = 1


def now():
    return int(time.time())


def connect():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 15000")
    return conn


@contextmanager
def db():
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS licenses (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    license_key   TEXT    NOT NULL UNIQUE,
    days          INTEGER NOT NULL DEFAULT 30,
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    hwid          TEXT    NOT NULL DEFAULT '',
    revoked       INTEGER NOT NULL DEFAULT 0,
    note          TEXT    NOT NULL DEFAULT '',
    last_login_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    days          INTEGER NOT NULL DEFAULT 30,
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    hwid          TEXT    NOT NULL DEFAULT '',
    revoked       INTEGER NOT NULL DEFAULT 0,
    note          TEXT    NOT NULL DEFAULT '',
    last_login_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions (
    id         TEXT    PRIMARY KEY,
    created_at INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    ip         TEXT    NOT NULL DEFAULT '',
    user_agent TEXT    NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS tokens (
    token      TEXT    PRIMARY KEY,
    license_id INTEGER,
    user_id    INTEGER,
    hwid       TEXT    NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL DEFAULT 0,
    revoked    INTEGER NOT NULL DEFAULT 0,
    ip         TEXT    NOT NULL DEFAULT '',
    FOREIGN KEY (license_id) REFERENCES licenses(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id)    REFERENCES users(id)    ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS audit (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    ts     INTEGER NOT NULL,
    action TEXT    NOT NULL,
    target TEXT    NOT NULL DEFAULT '',
    detail TEXT    NOT NULL DEFAULT '',
    ip     TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_tokens_license ON tokens(license_id);
CREATE INDEX IF NOT EXISTS idx_tokens_user    ON tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_ts       ON audit(ts);
"""


def init_db():
    with db() as conn:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = FULL")
        conn.executescript(SCHEMA)
        conn.executescript(SCHEMA_EXTRA)
        conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES('schema', ?)", (str(SCHEMA_VERSION),))
    _ensure_columns()


SCHEMA_EXTRA = """
CREATE TABLE IF NOT EXISTS resellers (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    max_days      INTEGER NOT NULL DEFAULT 30,
    max_keys      INTEGER NOT NULL DEFAULT 20,
    created_at    INTEGER NOT NULL,
    revoked       INTEGER NOT NULL DEFAULT 0,
    note          TEXT    NOT NULL DEFAULT '',
    last_login_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS admin_devices (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    label         TEXT    NOT NULL DEFAULT '',
    token_hash    TEXT    NOT NULL UNIQUE,
    role          TEXT    NOT NULL DEFAULT 'owner',
    reseller_id   INTEGER,
    created_at    INTEGER NOT NULL,
    last_seen_at  INTEGER NOT NULL DEFAULT 0,
    last_ip       TEXT    NOT NULL DEFAULT '',
    revoked       INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (reseller_id) REFERENCES resellers(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS enroll_codes (
    code_hash   TEXT    PRIMARY KEY,
    label       TEXT    NOT NULL DEFAULT '',
    role        TEXT    NOT NULL DEFAULT 'owner',
    reseller_id INTEGER,
    created_at  INTEGER NOT NULL DEFAULT 0,
    expires_at  INTEGER NOT NULL,
    used_at     INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS reseller_sessions (
    token_hash  TEXT    PRIMARY KEY,
    reseller_id INTEGER NOT NULL,
    device_hash TEXT    NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    ip          TEXT    NOT NULL DEFAULT '',
    revoked     INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (reseller_id) REFERENCES resellers(id) ON DELETE CASCADE
);
"""


def _columns(conn, table):
    return {r["name"] for r in conn.execute("PRAGMA table_info(%s)" % table).fetchall()}


def _ensure_columns():
    with db() as conn:
        if "reseller_id" not in _columns(conn, "licenses"):
            conn.execute("ALTER TABLE licenses ADD COLUMN reseller_id INTEGER DEFAULT NULL")
        if "created_by" not in _columns(conn, "licenses"):
            conn.execute("ALTER TABLE licenses ADD COLUMN created_by TEXT NOT NULL DEFAULT 'owner'")


def meta_get(key, default=""):
    with db() as conn:
        row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def meta_set(key, value):
    with db() as conn:
        conn.execute(
            "INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, str(value)),
        )


def audit(action, target="", detail="", ip=""):
    with db() as conn:
        conn.execute(
            "INSERT INTO audit(ts, action, target, detail, ip) VALUES(?,?,?,?,?)",
            (now(), action, target, detail, ip),
        )


def gen_key():
    parts = ["".join(secrets.choice(KEY_ALPHABET) for _ in range(4)) for _ in range(3)]
    return "RIXXY-" + "-".join(parts)


def days_left(expires_at):
    return max(0, int((int(expires_at) - now()) // 86400))


def state_of(expires_at, revoked):
    if revoked:
        return "revoked"
    return "expired" if int(expires_at) < now() else "active"


def hash_password(password):
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000)
    return "pbkdf2_sha256$120000$%s$%s" % (salt, digest.hex())


def verify_password(password, stored):
    try:
        algo, rounds, salt, digest = stored.split("$")
    except (ValueError, AttributeError):
        return False
    if algo != "pbkdf2_sha256":
        return False
    calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), int(rounds))
    return hmac.compare_digest(calc.hex(), digest)


# ---------------- licenses ----------------

def license_row(conn, key):
    return conn.execute("SELECT * FROM licenses WHERE license_key = ?", (key,)).fetchone()


def license_by_id(conn, lid):
    return conn.execute("SELECT * FROM licenses WHERE id = ?", (lid,)).fetchone()


def create_license(key=None, days=30, note="", hwid="", reseller_id=None, created_by="owner"):
    key = (key or gen_key()).strip().upper()
    days = max(1, int(days))
    ts = now()
    with db() as conn:
        conn.execute(
            "INSERT INTO licenses(license_key, days, created_at, expires_at, hwid, note, reseller_id, created_by)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (key, days, ts, ts + days * 86400, hwid or "", note or "", reseller_id, created_by),
        )
        row = license_row(conn, key)
    return row


def create_licenses(count=1, days=30, note="", reseller_id=None, created_by="owner"):
    keys = []
    for _ in range(max(1, int(count))):
        for _attempt in range(10):
            try:
                keys.append(create_license(days=days, note=note, reseller_id=reseller_id,
                                           created_by=created_by)["license_key"])
                break
            except sqlite3.IntegrityError:
                continue
    return keys


def list_licenses(q="", limit=200, offset=0):
    where = ""
    args = []
    if q:
        like = "%" + q + "%"
        where = " WHERE license_key LIKE ? OR hwid LIKE ? OR note LIKE ?"
        args = [like, like, like]
    with db() as conn:
        total = conn.execute("SELECT COUNT(*) c FROM licenses" + where, args).fetchone()["c"]
        rows = conn.execute("SELECT * FROM licenses" + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
                            args + [int(limit), int(offset)]).fetchall()
    return total, rows


def license_counts():
    with db() as conn:
        rows = conn.execute("SELECT revoked, expires_at FROM licenses").fetchall()
    out = {"total": len(rows), "active": 0, "expired": 0, "revoked": 0}
    for r in rows:
        out[state_of(r["expires_at"], r["revoked"])] += 1
    return out


def set_license_fields(key, **fields):
    allowed = {"hwid", "revoked", "note", "expires_at", "days", "last_login_at"}
    sets = [(k, v) for k, v in fields.items() if k in allowed]
    if not sets:
        return None
    sql = "UPDATE licenses SET " + ", ".join(k + " = ?" for k, _ in sets) + " WHERE license_key = ?"
    with db() as conn:
        conn.execute(sql, [v for _, v in sets] + [key])
        return license_row(conn, key)


def delete_license(key):
    with db() as conn:
        cur = conn.execute("DELETE FROM licenses WHERE license_key = ?", (key,))
    return cur.rowcount > 0


# ---------------- users ----------------

def user_row(conn, username):
    return conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()


def create_user(username, password, days=30, note=""):
    username = username.strip()
    ts = now()
    with db() as conn:
        conn.execute(
            "INSERT INTO users(username, password_hash, days, created_at, expires_at, note)"
            " VALUES(?,?,?,?,?,?)",
            (username, hash_password(password), max(1, int(days)), ts, ts + int(days) * 86400, note or ""),
        )
        return user_row(conn, username)


def list_users(q="", limit=200, offset=0):
    where = ""
    args = []
    if q:
        where = " WHERE username LIKE ? OR hwid LIKE ? OR note LIKE ?"
        like = "%" + q + "%"
        args = [like, like, like]
    with db() as conn:
        total = conn.execute("SELECT COUNT(*) c FROM users" + where, args).fetchone()["c"]
        rows = conn.execute("SELECT * FROM users" + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
                            args + [int(limit), int(offset)]).fetchall()
    return total, rows


def set_user_fields(username, **fields):
    allowed = {"hwid", "revoked", "note", "expires_at", "days", "last_login_at", "password_hash"}
    sets = [(k, v) for k, v in fields.items() if k in allowed]
    if not sets:
        return None
    sql = "UPDATE users SET " + ", ".join(k + " = ?" for k, _ in sets) + " WHERE username = ?"
    with db() as conn:
        conn.execute(sql, [v for _, v in sets] + [username])
        return user_row(conn, username)


def delete_user(username):
    with db() as conn:
        cur = conn.execute("DELETE FROM users WHERE username = ?", (username,))
    return cur.rowcount > 0


# ---------------- sessions and tokens ----------------

def new_session(ip="", user_agent=""):
    sid = secrets.token_hex(16)
    ts = now()
    with db() as conn:
        conn.execute("INSERT INTO sessions(id, created_at, last_seen, ip, user_agent) VALUES(?,?,?,?,?)",
                     (sid, ts, ts, ip, user_agent[:200]))
    return sid


def session_exists(sid, ttl=7 * 86400):
    with db() as conn:
        row = conn.execute("SELECT created_at FROM sessions WHERE id = ?", (sid,)).fetchone()
        if not row:
            return False
        if now() - int(row["created_at"]) > ttl:
            conn.execute("DELETE FROM sessions WHERE id = ?", (sid,))
            return False
        conn.execute("UPDATE sessions SET last_seen = ? WHERE id = ?", (now(), sid))
    return True


def new_token(license_id=None, user_id=None, hwid="", expires_at=None, ip=""):
    token = secrets.token_hex(32)
    ts = now()
    with db() as conn:
        conn.execute(
            "INSERT INTO tokens(token, license_id, user_id, hwid, created_at, expires_at, last_seen, ip)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (token, license_id, user_id, hwid or "", ts, int(expires_at or ts + 86400), ts, ip),
        )
    return token


def token_row(token):
    with db() as conn:
        return conn.execute("SELECT * FROM tokens WHERE token = ?", (token,)).fetchone()


def touch_token(token, expires_at):
    with db() as conn:
        conn.execute("UPDATE tokens SET last_seen = ?, expires_at = ? WHERE token = ?",
                     (now(), int(expires_at), token))


def revoke_token(token):
    with db() as conn:
        conn.execute("UPDATE tokens SET revoked = 1 WHERE token = ?", (token,))


def list_tokens(limit=200):
    with db() as conn:
        return conn.execute(
            "SELECT t.*, l.license_key AS license_key, u.username AS username FROM tokens t"
            " LEFT JOIN licenses l ON l.id = t.license_id"
            " LEFT JOIN users u ON u.id = t.user_id"
            " ORDER BY t.created_at DESC LIMIT ?", (int(limit),)).fetchall()


def purge_expired():
    ts = now()
    with db() as conn:
        conn.execute("DELETE FROM tokens WHERE expires_at < ? OR revoked = 1", (ts - 86400,))
        conn.execute("DELETE FROM sessions WHERE created_at < ?", (ts - 7 * 86400,))
        conn.execute("DELETE FROM audit WHERE ts < ?", (ts - 90 * 86400,))
        conn.execute("DELETE FROM enroll_codes WHERE expires_at < ?", (ts - 86400,))
        conn.execute("DELETE FROM reseller_sessions WHERE expires_at < ? OR revoked = 1", (ts - 86400,))


# ---------------- resellers ----------------

def create_reseller(username, password, max_days=30, max_keys=20, note=""):
    with db() as conn:
        conn.execute(
            "INSERT INTO resellers(username, password_hash, max_days, max_keys, created_at, note)"
            " VALUES(?,?,?,?,?,?)",
            (username.strip(), hash_password(password), max(1, int(max_days)),
             max(1, int(max_keys)), now(), note or ""),
        )
        return reseller_by_name(conn, username.strip())


def reseller_by_name(conn, username):
    return conn.execute("SELECT * FROM resellers WHERE username = ?", (username,)).fetchone()


def reseller_by_id(rid):
    with db() as conn:
        return conn.execute("SELECT * FROM resellers WHERE id = ?", (int(rid),)).fetchone()


def list_resellers():
    with db() as conn:
        return conn.execute("SELECT * FROM resellers ORDER BY id DESC").fetchall()


def set_reseller_fields(rid, **fields):
    allowed = {"revoked", "password_hash", "max_days", "max_keys", "note", "last_login_at"}
    sets = [(k, v) for k, v in fields.items() if k in allowed]
    if not sets:
        return None
    doc = "UPDATE resellers SET " + ", ".join(k + " = ?" for k, _ in sets) + " WHERE id = ?"
    with db() as conn:
        conn.execute(doc, [v for _, v in sets] + [int(rid)])
        return conn.execute("SELECT * FROM resellers WHERE id = ?", (int(rid),)).fetchone()


def delete_reseller(rid):
    with db() as conn:
        cur = conn.execute("DELETE FROM resellers WHERE id = ?", (int(rid),))
    return cur.rowcount > 0


def count_reseller_licenses(rid, active_only=False):
    sql = "SELECT COUNT(*) c FROM licenses WHERE reseller_id = ?"
    args = [int(rid)]
    if active_only:
        sql += " AND expires_at > ?"
        args.append(now())
    with db() as conn:
        return conn.execute(sql, args).fetchone()["c"]


def list_reseller_licenses(rid, q=""):
    where = " WHERE reseller_id = ?"
    args = [int(rid)]
    if q:
        like = "%" + q + "%"
        where += " AND (license_key LIKE ? OR hwid LIKE ? OR note LIKE ?)"
        args += [like, like, like]
    with db() as conn:
        return conn.execute("SELECT * FROM licenses" + where + " ORDER BY id DESC LIMIT 500", args).fetchall()


# ---------------- admin devices ----------------

def create_enroll_code(label="", role="owner", reseller_id=None, ttl=900):
    code = secrets.token_urlsafe(24)
    code_hash = hashlib.sha256(code.encode("utf-8")).hexdigest()
    ts = now()
    with db() as conn:
        conn.execute(
            "INSERT INTO enroll_codes(code_hash, label, role, reseller_id, created_at, expires_at)"
            " VALUES(?,?,?,?,?,?)", (code_hash, label, role, reseller_id, ts, ts + int(ttl)),
        )
    return code


def consume_enroll_code(code):
    """Return (label, role, reseller_id) for a valid one-time code, else None."""
    code_hash = hashlib.sha256(code.encode("utf-8")).hexdigest()
    ts = now()
    with db() as conn:
        row = conn.execute("SELECT * FROM enroll_codes WHERE code_hash = ?", (code_hash,)).fetchone()
        if row is None or row["used_at"] or int(row["expires_at"]) < ts:
            return None
        conn.execute("UPDATE enroll_codes SET used_at = ? WHERE code_hash = ?", (ts, code_hash))
        return dict(row)


def add_device(label, role="owner", reseller_id=None):
    token = secrets.token_urlsafe(36)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    ts = now()
    with db() as conn:
        conn.execute(
            "INSERT INTO admin_devices(label, token_hash, role, reseller_id, created_at, last_seen_at)"
            " VALUES(?,?,?,?,?,?)", (label or "device", token_hash, role, reseller_id, ts, ts),
        )
    return token, device_by_token(token)


def device_by_token(token):
    if not token:
        return None
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with db() as conn:
        return conn.execute("SELECT * FROM admin_devices WHERE token_hash = ?", (token_hash,)).fetchone()


def touch_device(device_id, ip=""):
    with db() as conn:
        conn.execute("UPDATE admin_devices SET last_seen_at = ?, last_ip = ? WHERE id = ?",
                     (now(), ip or "", int(device_id)))


def list_devices():
    with db() as conn:
        return conn.execute(
            "SELECT d.*, r.username AS reseller FROM admin_devices d"
            " LEFT JOIN resellers r ON r.id = d.reseller_id ORDER BY d.id DESC").fetchall()


def revoke_device(device_id):
    with db() as conn:
        conn.execute("UPDATE admin_devices SET revoked = 1 WHERE id = ?", (int(device_id),))


def delete_device(device_id):
    with db() as conn:
        cur = conn.execute("DELETE FROM admin_devices WHERE id = ?", (int(device_id),))
    return cur.rowcount > 0


def owner_device_count():
    with db() as conn:
        return conn.execute("SELECT COUNT(*) c FROM admin_devices WHERE role = 'owner' AND revoked = 0"
                            ).fetchone()["c"]


def check_integrity():
    with db() as conn:
        row = conn.execute("PRAGMA integrity_check").fetchone()
    return row[0] if row else "unknown"


def backup_to(path):
    src = connect()
    dst = sqlite3.connect(path)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()


# ---------------- reseller sessions ----------------

def new_reseller_session(reseller_id, device_hash="", ttl=7 * 86400, ip=""):
    token = secrets.token_urlsafe(36)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    ts = now()
    with db() as conn:
        conn.execute(
            "INSERT INTO reseller_sessions(token_hash, reseller_id, device_hash, created_at, expires_at, ip)"
            " VALUES(?,?,?,?,?,?)",
            (token_hash, int(reseller_id), device_hash or "", ts, ts + int(ttl), ip or ""),
        )
    return token


def reseller_session(token):
    if not token:
        return None
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    ts = now()
    with db() as conn:
        row = conn.execute("SELECT * FROM reseller_sessions WHERE token_hash = ?", (token_hash,)).fetchone()
        if row is None or row["revoked"] or int(row["expires_at"]) < ts:
            return None
        conn.execute("UPDATE reseller_sessions SET expires_at = expires_at WHERE token_hash = ?", (token_hash,))
        return row


def revoke_reseller_session(token):
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with db() as conn:
        conn.execute("UPDATE reseller_sessions SET revoked = 1 WHERE token_hash = ?", (token_hash,))


def revoke_all_reseller_sessions(reseller_id):
    with db() as conn:
        conn.execute("UPDATE reseller_sessions SET revoked = 1 WHERE reseller_id = ?", (int(reseller_id),))
