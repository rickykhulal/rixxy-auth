"""RIXXY AUTH - request security helpers (stdlib only)."""

import hashlib
import hmac
import ipaddress
import threading
import time
from collections import defaultdict, deque

# Cloudflare edge ranges (https://www.cloudflare.com/ips/).
CF_V4 = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]
CF_V6 = [
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
    "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
]
_CF_NETS = [ipaddress.ip_network(n) for n in CF_V4 + CF_V6]


def is_cloudflare_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _CF_NETS)


def client_ip(headers, peer, trust_cloudflare=False, trust_proxy=False):
    """Return the real client IP. Only proxy headers from a trusted source count."""
    peer = (peer or "").strip()
    if trust_cloudflare or trust_proxy:
        if trust_cloudflare and not is_cloudflare_ip(peer):
            return peer
        cf = (headers.get("CF-Connecting-IP") or "").strip()
        if cf:
            return cf
        if trust_proxy:
            xff = (headers.get("X-Forwarded-For") or "").split(",")
            if xff and xff[0].strip():
                return xff[0].strip()
    return peer


def constant_eq(a, b):
    return hmac.compare_digest((a or "").encode("utf-8"), (b or "").encode("utf-8"))


def sha256_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class RateLimiter:
    """Sliding-window limiter: N hits per window seconds, per key."""

    def __init__(self):
        self._hits = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key, limit, window):
        now = time.time()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > window:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            if len(self._hits) > 20000:
                self._prune(now, window)
            return True

    def blocked(self, key, limit, window):
        """Check without recording a hit."""
        now = time.time()
        with self._lock:
            q = self._hits.get(key)
            if not q:
                return False
            while q and now - q[0] > window:
                q.popleft()
            return len(q) >= limit

    def reset(self, key):
        with self._lock:
            self._hits.pop(key, None)

    def _prune(self, now, window):
        for k in list(self._hits):
            q = self._hits[k]
            if not q or now - q[-1] > window:
                self._hits.pop(k, None)


def parse_cookies(header):
    out = {}
    for part in (header or "").split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def build_cookie(name, value, max_age, path="/", secure=False, http_only=True, same_site="Strict"):
    bits = ["%s=%s" % (name, value), "Path=" + path, "Max-Age=%d" % int(max_age)]
    if http_only:
        bits.append("HttpOnly")
    if secure:
        bits.append("Secure")
    if same_site:
        bits.append("SameSite=" + same_site)
    return "; ".join(bits)


def security_headers(csp=None):
    h = {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cache-Control": "no-store, no-cache, must-revalidate",
        "Pragma": "no-cache",
        "Server": "RIXXY-AUTH",
    }
    if csp:
        h["Content-Security-Policy"] = csp
    return h


ADMIN_CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
             "img-src 'self' data:; connect-src 'self'; form-action 'none'; "
             "base-uri 'none'; frame-ancestors 'none'")
