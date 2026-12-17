"""RIXXY AUTH - authorization: owner device cookies, reseller sessions."""

import os
import secrets
from urllib.parse import urlparse

import db as D
import security as S

ADMIN_COOKIE = "rx_owner"
RES_COOKIE = "rx_res"


def admin_token():
    env = os.environ.get("RIXXY_ADMIN_TOKEN", "").strip()
    if env:
        return env
    tok = D.meta_get("admin_token", "")
    if not tok:
        tok = secrets.token_urlsafe(24)
        D.meta_set("admin_token", tok)
    return tok


def cookie_value(h, name):
    header = h.headers.get("Cookie") or ""
    return S.parse_cookies(header).get(name, "")


def owner_device(h):
    """Valid owner device from the rx_owner cookie, or None."""
    row = D.device_by_token(cookie_value(h, ADMIN_COOKIE))
    if row is None or row["revoked"] or row["role"] != "owner":
        return None
    return row


def reseller_session(h):
    """(reseller_row, session_row) for a valid rx_res cookie, or None."""
    sess = D.reseller_session(cookie_value(h, RES_COOKIE))
    if sess is None:
        return None
    res = D.reseller_by_id(sess["reseller_id"])
    if res is None or res["revoked"]:
        return None
    return res, sess


def identify(h):
    """Who calls the admin/reseller API? Returns a dict or None."""
    given = (h.headers.get("X-Admin-Token") or "").strip()
    if given and S.constant_eq(given, admin_token()):
        return {"role": "owner", "via": "token", "label": "cli", "device_id": None, "reseller_id": None}
    dev = owner_device(h)
    if dev:
        D.touch_device(dev["id"], h.client_ip())
        return {"role": "owner", "via": "device", "label": dev["label"], "device_id": dev["id"], "reseller_id": None}
    rf = reseller_session(h)
    if rf:
        res, sess = rf
        return {"role": "reseller", "via": "session", "label": res["username"],
                "device_id": None, "reseller_id": res["id"], "reseller": res}
    return None


def same_origin_ok(h):
    """CSRF guard: a browser Origin header must match the Host we serve."""
    origin = h.headers.get("Origin") or ""
    if not origin:
        return True
    host = (h.headers.get("X-Forwarded-Host") or h.headers.get("Host") or "")
    host = host.split(",")[0].strip().lower()
    try:
        return urlparse(origin).netloc.lower() == host
    except Exception:
        return False
