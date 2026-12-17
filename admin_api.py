"""RIXXY AUTH - admin and reseller API. Auth comes from authz.identify()."""

import os

import db as D


def license_dict(r):
    d = {
        "id": r["id"],
        "key": r["license_key"],
        "days": r["days"],
        "created_at": r["created_at"],
        "expires_at": r["expires_at"],
        "days_left": D.days_left(r["expires_at"]),
        "hwid": r["hwid"],
        "revoked": bool(r["revoked"]),
        "state": D.state_of(r["expires_at"], r["revoked"]),
        "note": r["note"],
        "last_login_at": r["last_login_at"],
    }
    keys = r.keys()
    if "created_by" in keys:
        d["created_by"] = r["created_by"]
    return d


def user_dict(r):
    return {
        "id": r["id"],
        "username": r["username"],
        "days": r["days"],
        "created_at": r["created_at"],
        "expires_at": r["expires_at"],
        "days_left": D.days_left(r["expires_at"]),
        "hwid": r["hwid"],
        "revoked": bool(r["revoked"]),
        "state": D.state_of(r["expires_at"], r["revoked"]),
        "note": r["note"],
        "last_login_at": r["last_login_at"],
    }


def is_owner(who):
    return who.get("role") == "owner"


def deny(h, msg="Owner access required"):
    h.reply(403, {"ok": False, "msg": msg})


def handle_get(h, path, query, who):
    def q(name, default=""):
        return (query.get(name) or [default])[0]

    owner = is_owner(who)

    if path == "/admin/api/overview":
        if owner:
            counts = D.license_counts()
            with D.db() as conn:
                users = conn.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]
                tokens = conn.execute(
                    "SELECT COUNT(*) c FROM tokens WHERE revoked = 0 AND expires_at > ?",
                    (D.now(),)).fetchone()["c"]
                devices = conn.execute(
                    "SELECT COUNT(*) c FROM admin_devices WHERE revoked = 0").fetchone()["c"]
                resellers = conn.execute("SELECT COUNT(*) c FROM resellers").fetchone()["c"]
            h.reply(200, {"ok": True, "role": "owner", "licenses": counts, "users": users,
                          "tokens": tokens, "devices": devices, "resellers": resellers, "now": D.now()})
            return
        res = who.get("reseller")
        if res is None:
            h.reply(401, {"ok": False, "msg": "Login required"})
            return
        rows = D.list_reseller_licenses(res["id"])
        counts = {"total": len(rows), "active": 0, "expired": 0, "revoked": 0}
        for r in rows:
            counts[D.state_of(r["expires_at"], r["revoked"])] += 1
        h.reply(200, {"ok": True, "role": "reseller", "username": res["username"],
                      "licenses": counts, "max_days": res["max_days"],
                      "max_keys": res["max_keys"], "now": D.now()})
        return

    if path == "/admin/api/licenses":
        if owner:
            total, rows = D.list_licenses(q("q"), int(q("limit", "500") or 500), int(q("offset", "0") or 0))
        else:
            rows = D.list_reseller_licenses(who["reseller_id"], q("q"))
            total = len(rows)
        h.reply(200, {"ok": True, "total": total, "items": [license_dict(r) for r in rows]})
        return

    if path == "/admin/api/me":
        h.reply(200, {"ok": True, "role": who["role"], "label": who.get("label", ""),
                      "via": who.get("via", "")})
        return

    if not owner:
        deny(h)
        return

    if path == "/admin/api/users":
        total, rows = D.list_users(q("q"), int(q("limit", "500") or 500), int(q("offset", "0") or 0))
        h.reply(200, {"ok": True, "total": total, "items": [user_dict(r) for r in rows]})
        return

    if path == "/admin/api/tokens":
        items = []
        for r in D.list_tokens(limit=200):
            items.append({
                "token": r["token"][:16] + "...",
                "who": r["license_key"] or r["username"] or "-",
                "hwid": r["hwid"],
                "created_at": r["created_at"],
                "expires_at": r["expires_at"],
                "days_left": D.days_left(r["expires_at"]),
                "ip": r["ip"],
                "revoked": bool(r["revoked"]),
            })
        h.reply(200, {"ok": True, "items": items})
        return

    if path == "/admin/api/log":
        with D.db() as conn:
            rows = conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 100").fetchall()
        h.reply(200, {"ok": True, "items": [dict(r) for r in rows]})
        return

    if path == "/admin/api/devices":
        items = []
        for r in D.list_devices():
            items.append({"id": r["id"], "label": r["label"], "role": r["role"],
                          "reseller": r["reseller"] or "", "created_at": r["created_at"],
                          "last_seen_at": r["last_seen_at"], "last_ip": r["last_ip"],
                          "revoked": bool(r["revoked"]), "current": r["id"] == who.get("device_id")})
        h.reply(200, {"ok": True, "items": items})
        return

    if path == "/admin/api/resellers":
        items = []
        for r in D.list_resellers():
            items.append({
                "id": r["id"], "username": r["username"], "max_days": r["max_days"],
                "max_keys": r["max_keys"], "created_at": r["created_at"], "revoked": bool(r["revoked"]),
                "note": r["note"], "last_login_at": r["last_login_at"],
                "keys": D.count_reseller_licenses(r["id"]),
            })
        h.reply(200, {"ok": True, "items": items})
        return

    h.reply(404, {"ok": False, "msg": "Unknown admin endpoint"})


def handle_post(h, path, data, who):
    ip = h.client_ip()
    owner = is_owner(who)
    reseller = who.get("reseller")

    if path == "/admin/api/licenses":
        try:
            days = int(data.get("days") or 30)
            count = max(1, min(200, int(data.get("count") or 1)))
        except (TypeError, ValueError):
            h.reply(400, {"ok": False, "msg": "Bad count or days"})
            return
        note = str(data.get("note") or "")[:200]
        if owner:
            keys = D.create_licenses(count=count, days=days, note=note)
            D.audit("admin.create_keys", "%d key(s)" % len(keys), "days=%d" % days, ip)
            h.reply(200, {"ok": True, "keys": keys, "days": days})
            return
        if reseller is None:
            h.reply(401, {"ok": False, "msg": "Login required"})
            return
        if reseller["revoked"]:
            deny(h, "Account is disabled")
            return
        if days > int(reseller["max_days"]):
            h.reply(403, {"ok": False, "msg": "Max %d days per key" % reseller["max_days"]})
            return
        used = D.count_reseller_licenses(reseller["id"])
        left = int(reseller["max_keys"]) - used
        if left <= 0:
            h.reply(403, {"ok": False, "msg": "Key limit reached (%d)" % reseller["max_keys"]})
            return
        count = min(count, left)
        keys = D.create_licenses(count=count, days=days, note=note,
                                 reseller_id=reseller["id"], created_by=reseller["username"])
        D.audit("reseller.create_keys", "%d key(s)" % len(keys), "days=%d" % days, ip)
        h.reply(200, {"ok": True, "keys": keys, "days": days})
        return

    if path == "/admin/api/licenses/action":
        key = str(data.get("key") or "").strip().upper()
        action = str(data.get("action") or "")
        with D.db() as conn:
            row = D.license_row(conn, key)
        if row is None:
            h.reply(404, {"ok": False, "msg": "No such key"})
            return
        if not owner:
            if reseller is None:
                h.reply(401, {"ok": False, "msg": "Login required"})
                return
            if row["reseller_id"] != reseller["id"]:
                deny(h, "This key is not yours")
                return
        if action == "revoke":
            D.set_license_fields(key, revoked=1)
        elif action == "unrevoke":
            D.set_license_fields(key, revoked=0)
        elif action == "reset-hwid":
            D.set_license_fields(key, hwid="")
        elif action == "extend":
            try:
                days = int(data.get("days") or 30)
            except (TypeError, ValueError):
                days = 30
            if not owner and days > int(reseller["max_days"]):
                h.reply(403, {"ok": False, "msg": "Max %d days" % reseller["max_days"]})
                return
            D.set_license_fields(key, expires_at=int(row["expires_at"]) + days * 86400,
                                 days=int(row["days"]) + days)
        elif action == "delete":
            D.delete_license(key)
            D.audit("admin.delete_key", key, "by=%s" % who.get("label", ""), ip)
            h.reply(200, {"ok": True, "msg": "Deleted"})
            return
        else:
            h.reply(400, {"ok": False, "msg": "Unknown action"})
            return
        D.audit("admin." + action, key, "by=%s" % who.get("label", ""), ip)
        with D.db() as conn:
            row = D.license_row(conn, key)
        h.reply(200, {"ok": True, "item": license_dict(row) if row else None})
        return

    if path == "/admin/api/reseller/password":
        if reseller is None:
            deny(h)
            return
        old = str(data.get("old") or "")
        new = str(data.get("new") or "")
        if len(new) < 6:
            h.reply(400, {"ok": False, "msg": "New password must be 6+ chars"})
            return
        if not D.verify_password(old, reseller["password_hash"]):
            h.reply(403, {"ok": False, "msg": "Old password is wrong"})
            return
        D.set_reseller_fields(reseller["id"], password_hash=D.hash_password(new))
        D.audit("reseller.password", reseller["username"], "", ip)
        h.reply(200, {"ok": True, "msg": "Password changed"})
        return

    if not owner:
        deny(h)
        return

    _owner_post(h, path, data, ip)


def _clean_host(value):
    host = (value or "").split(",")[0].strip()
    return "".join(c for c in host if c.isalnum() or c in ".:-[]")[:120]


def _owner_post(h, path, data, ip):
    if path == "/admin/api/devices/enroll":
        label = str(data.get("label") or "owner device")[:60]
        code = D.create_enroll_code(label=label, role="owner")
        host = _clean_host(h.headers.get("Host")) or "127.0.0.1:3001"
        scheme = "https" if h.is_https() else "http"
        D.audit("admin.device_link", label, "", ip)
        h.reply(200, {"ok": True, "url": "%s://%s/enroll/%s" % (scheme, host, code),
                      "expires_min": 15})
        return

    if path == "/admin/api/devices/action":
        try:
            did = int(data.get("id") or 0)
        except (TypeError, ValueError):
            h.reply(400, {"ok": False, "msg": "Bad device id"})
            return
        action = str(data.get("action") or "")
        if action == "revoke":
            D.revoke_device(did)
        elif action == "delete":
            D.delete_device(did)
        else:
            h.reply(400, {"ok": False, "msg": "Unknown action"})
            return
        D.audit("admin.device_" + action, str(did), "", ip)
        h.reply(200, {"ok": True, "msg": "Done"})
        return

    if path == "/admin/api/users":
        username = str(data.get("username") or "").strip()
        password = str(data.get("password") or "")
        if not username or len(password) < 6:
            h.reply(400, {"ok": False, "msg": "Username and a password (6+ chars) are required"})
            return
        try:
            row = D.create_user(username, password, days=int(data.get("days") or 30),
                                note=str(data.get("note") or "")[:200])
        except Exception as exc:
            h.reply(400, {"ok": False, "msg": "Cannot create user: %s" % exc})
            return
        D.audit("admin.create_user", username, "", ip)
        h.reply(200, {"ok": True, "item": user_dict(row)})
        return

    if path == "/admin/api/users/action":
        username = str(data.get("username") or "").strip()
        action = str(data.get("action") or "")
        with D.db() as conn:
            row = D.user_row(conn, username)
        if row is None:
            h.reply(404, {"ok": False, "msg": "No such user"})
            return
        if action == "revoke":
            D.set_user_fields(username, revoked=1)
        elif action == "unrevoke":
            D.set_user_fields(username, revoked=0)
        elif action == "reset-hwid":
            D.set_user_fields(username, hwid="")
        elif action == "password":
            password = str(data.get("password") or "")
            if len(password) < 6:
                h.reply(400, {"ok": False, "msg": "Password must be 6+ chars"})
                return
            D.set_user_fields(username, password_hash=D.hash_password(password))
        elif action == "extend":
            days = int(data.get("days") or 30)
            D.set_user_fields(username, expires_at=int(row["expires_at"]) + days * 86400,
                              days=int(row["days"]) + days)
        elif action == "delete":
            D.delete_user(username)
            D.audit("admin.delete_user", username, "", ip)
            h.reply(200, {"ok": True, "msg": "Deleted"})
            return
        else:
            h.reply(400, {"ok": False, "msg": "Unknown action"})
            return
        D.audit("admin.user_" + action, username, "", ip)
        with D.db() as conn:
            row = D.user_row(conn, username)
        h.reply(200, {"ok": True, "item": user_dict(row) if row else None})
        return

    if path == "/admin/api/resellers":
        username = str(data.get("username") or "").strip()
        password = str(data.get("password") or "")
        if not username or len(password) < 6:
            h.reply(400, {"ok": False, "msg": "Username and a password (6+ chars) are required"})
            return
        try:
            row = D.create_reseller(username, password,
                                    max_days=int(data.get("max_days") or 30),
                                    max_keys=int(data.get("max_keys") or 20),
                                    note=str(data.get("note") or "")[:200])
        except Exception as exc:
            h.reply(400, {"ok": False, "msg": "Cannot create reseller: %s" % exc})
            return
        D.audit("admin.create_reseller", username, "", ip)
        h.reply(200, {"ok": True, "id": row["id"], "username": row["username"]})
        return

    if path == "/admin/api/resellers/action":
        try:
            rid = int(data.get("id") or 0)
        except (TypeError, ValueError):
            h.reply(400, {"ok": False, "msg": "Bad reseller id"})
            return
        row = D.reseller_by_id(rid)
        if row is None:
            h.reply(404, {"ok": False, "msg": "No such reseller"})
            return
        action = str(data.get("action") or "")
        if action == "revoke":
            D.set_reseller_fields(rid, revoked=1)
            D.revoke_all_reseller_sessions(rid)
        elif action == "unrevoke":
            D.set_reseller_fields(rid, revoked=0)
        elif action == "password":
            password = str(data.get("password") or "")
            if len(password) < 6:
                h.reply(400, {"ok": False, "msg": "Password must be 6+ chars"})
                return
            D.set_reseller_fields(rid, password_hash=D.hash_password(password))
        elif action == "limits":
            D.set_reseller_fields(rid, max_days=int(data.get("max_days") or 30),
                                  max_keys=int(data.get("max_keys") or 20))
        elif action == "delete":
            D.delete_reseller(rid)
            D.audit("admin.delete_reseller", row["username"], "", ip)
            h.reply(200, {"ok": True, "msg": "Deleted"})
            return
        else:
            h.reply(400, {"ok": False, "msg": "Unknown action"})
            return
        D.audit("admin.reseller_" + action, row["username"], "", ip)
        h.reply(200, {"ok": True, "msg": "Done"})
        return

    if path == "/admin/api/tokens/revoke":
        if data.get("all"):
            with D.db() as conn:
                conn.execute("UPDATE tokens SET revoked = 1")
            D.audit("admin.revoke_all_tokens", "", "", ip)
            h.reply(200, {"ok": True, "msg": "All tokens revoked"})
            return
        token = str(data.get("token") or "").strip().rstrip(".")
        if len(token) < 8:
            h.reply(400, {"ok": False, "msg": "Token required"})
            return
        with D.db() as conn:
            conn.execute("UPDATE tokens SET revoked = 1 WHERE token = ? OR (? AND substr(token, 1, ?) = ?)",
                         (token, len(token) <= 16, len(token), token))
        D.audit("admin.revoke_token", token[:12], "", ip)
        h.reply(200, {"ok": True, "msg": "Token revoked"})
        return

    if path == "/admin/api/backup":
        import time as _t
        dest = D.DB_PATH + ".%s.bak" % _t.strftime("%Y%m%d-%H%M%S")
        D.backup_to(dest)
        D.audit("admin.backup", os.path.basename(dest), "", ip)
        h.reply(200, {"ok": True, "path": dest})
        return

    if path == "/admin/api/purge":
        D.purge_expired()
        D.audit("admin.purge", "", "", ip)
        h.reply(200, {"ok": True, "msg": "Expired rows removed"})
        return

    h.reply(404, {"ok": False, "msg": "Unknown admin endpoint"})
