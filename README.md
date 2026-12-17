# RIXXY AUTH server

License server for **RIXXY MODZ**. All data is in a SQLite database, so keys,
users, sessions and tokens survive a restart. The server is hardened for
public use: rate limits, request size caps, concurrency caps, security
headers, TLS support and Cloudflare mode.

Python 3.10+. No external packages.

## Files

| File | What it is |
| --- | --- |
| `server.py` | HTTP server, client API, command line, device enrollment, reseller login |
| `db.py` | SQLite schema and queries |
| `admin_api.py` | Admin and reseller JSON API |
| `security.py` | Rate limiter, Cloudflare IP checks, cookie helpers, security headers |
| `authz.py` | Who is calling: owner device cookie or reseller session |
| `admin.html` | Owner admin panel. Only served to an approved owner device. |
| `reseller.html` | Reseller panel. Login with reseller username and password. |
| `rixxy_auth.db` | Database (created on first start; never commit). |

## Start

```bash
cd auth
python server.py
```

Default: `http://127.0.0.1:3001`.

Options:

```bash
python server.py --host 0.0.0.0 --port 3001
python server.py --tls-cert cert.pem --tls-key key.pem   # HTTPS
RIXXY_TRUST_CLOUDFLARE=1 RIXXY_REQUIRE_CLOUDFLARE=1 python server.py  # behind Cloudflare only
RIXXY_MAX_BODY=65536 RIXXY_MAX_WORKERS=64 python server.py      # limit body to 64 KiB and 64 concurrent requests
```

Environment variables (all optional):

| Variable | Default |
| --- | --- |
| `RIXXY_HOST` / `RIXXY_PORT` | `127.0.0.1` / `3001` |
| `RIXXY_DB` | `auth/rixxy_auth.db` |
| `RIXXY_APP_ID` / `RIXXY_APP_SECRET` | `rixxy-modz` / built-in secret |
| `RIXXY_ADMIN_TOKEN` | generated and stored in the database |
| `RIXXY_TRUST_CLOUDFLARE` / `RIXXY_REQUIRE_CLOUDFLARE` | off / off |
| `RIXXY_TRUST_PROXY` | off |
| `RIXXY_SECURE_COOKIES` | off |

## Admin panel (owner only)

The admin page is hidden. A different device can not see it.

Create an owner device link:

```bash
python server.py device add "My PC"
```

The command prints a one-time link, valid for 15 minutes. Open it on your
device. That device gets a cookie. From that device you can open
`http://127.0.0.1:3001/admin`.

The link is one-time and expires. You can create more links from the admin
panel with the "New device link" button, or with:

```bash
python server.py device list
python server.py device revoke ID
```

More owner devices can be managed in the admin panel under Devices.

The admin token (for scripts only) is printed by:

```bash
python server.py token
```

## Resellers

The owner creates reseller accounts:

```bash
python server.py reseller add alice secret123 30 20
```

or in the admin panel (Resellers section).

A reseller logs in at `http://127.0.0.1:3001/reseller` with username and
password. The reseller sees only its own keys. It can create, extend,
revoke and delete only its own keys. It can not see users, devices,
resellers or the activity log.

A reseller can change its own password from the panel.

## Command line

```bash
python server.py addkey                       # random key, 30 days
python server.py addkey KEY [days]
python server.py adduser NAME PASS [days]
python server.py list
python server.py users
python server.py tokens
python server.py log
python server.py revoke KEY
python server.py unrevoke KEY
python server.py reset-hwid KEY
python server.py extend KEY 30
python server.py device add|list|revoke ...
python server.py reseller add|list
python server.py token
python server.py backup
python server.py check
```

## Client API

The mod (`../bypass/.../RixxyAuth.hpp`) calls:

```
POST /api/v1/init       {app_id, app_secret}                   -> {ok, session_id}
POST /api/v1/license    {session_id, license_key, hwid}        -> {ok, token, days_left}
POST /api/v1/login      {session_id, username, password, hwid} -> {ok, token, days_left}
POST /api/v1/heartbeat  {token}                                -> {ok, days_left}
POST /api/v1/logout     {token}                                -> {ok}
GET  /api/v1/health
```

Sessions and tokens are stored in the database. A token keeps working after
a restart until the license expires or it is revoked.

Security measures:

- Per-IP rate limit (180 requests per minute per IP).
- Failed login attempts are limited (25 in 5 minutes) per IP.
- Request body is capped at 64 KiB.
- Concurrent requests are capped at 64 (extra connections are dropped).
- Security headers on every response (nosniff, X-Frame-Options, CSP, no-store).
- Admin and reseller API calls from a browser must send a matching Origin.
- Passwords are hashed with PBKDF2 (SHA-256, 120000 rounds).

## Admin API

Every call needs an owner device cookie (rx_owner) or the admin token header.

```
GET  /admin/api/overview
GET  /admin/api/licenses?q=&limit=&offset=
POST /admin/api/licenses                 {count, days, note}
POST /admin/api/licenses/action          {key, action: revoke|unrevoke|reset-hwid|extend|delete, days}
GET  /admin/api/users
POST /admin/api/users                    {username, password, days, note}
POST /admin/api/users/action             {username, action: revoke|unrevoke|reset-hwid|password|extend|delete, days, password}
GET  /admin/api/tokens
POST /admin/api/tokens/revoke            {token} or {all: true}
GET  /admin/api/log
GET  /admin/api/devices
POST /admin/api/devices/enroll          {label}
POST /admin/api/devices/action          {id, action: revoke|delete}
GET  /admin/api/resellers
POST /admin/api/resellers               {username, password, max_days, max_keys, note}
POST /admin/api/resellers/action        {id, action: revoke|unrevoke|password|limits|delete, password, max_days, max_keys}
POST /admin/api/reseller/password       {old, new}
POST /admin/api/purge
```

Resellers only see and change their own keys.

## Data kept in SQLite

| Table | Content |
| --- | --- |
| `licenses` | key, days, expiry, HWID, revoked, note, owner, last login |
| `users` | username, PBKDF2 password hash, expiry, HWID, revoked |
| `resellers` | username, PBKDF2 password hash, max_days, max_keys, revoked |
| `admin_devices` | owner devices and reseller-bound devices (token is the secret) |
| `enroll_codes` | one-time links to enroll a device (hashed, 15 min) |
| `sessions` | handshake sessions (7 days) |
| `tokens` | login tokens and their expiry |
| `reseller_sessions` | reseller login tokens |
| `audit` | every login, revoke and admin action (90 days) |
| `meta` | schema version, admin token |

## Deployment on Railway (free, no credit card)

1. Go to `https://railway.com/new` and deploy from GitHub repo `rixxykhulal/rixxy-auth`.
2. Add a volume named `data` and mount it at `/data`.
3. Set these variables:

```
RIXXY_APP_SECRET=<new long random secret>
RIXXY_ADMIN_TOKEN=<new long random token>
RIXXY_DB=/data/rixxy_auth.db
RIXXY_APP_ID=rixxy-modz
RIXXY_TRUST_PROXY=1
RIXXY_SECURE_COOKIES=1
```

4. The server uses Railway's `PORT` automatically. HTTPS is provided by Railway.
5. Set the Railway URL and the same `RIXXY_APP_SECRET` in `../panel/rixxy_auth.ini`.

## Manual deployment

1. Copy the `auth` folder to the server.
2. Set `RIXXY_APP_ID`, `RIXXY_APP_SECRET`, `RIXXY_ADMIN_TOKEN`.
3. Put the public URL in `../panel/rixxy_auth.ini` (`url=` and app secret).
4. Put nginx or Caddy in front. Example nginx TLS config:

```nginx
server {
  listen 443 ssl;
  server_name auth.example.com;
  ssl_certificate     /etc/letsencrypt/live/auth.example.com/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/auth.example.com/privkey.pem;
  location / {
    proxy_pass http://127.0.0.1:3001;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
  }
}
```

5. Enable Cloudflare. Set `RIXXY_TRUST_CLOUDFLARE=1 RIXXY_REQUIRE_CLOUDFLARE=1` on the server.
6. Keep the `.db` on a persistent disk. Back it up with `python server.py backup`.

No third party is needed. Cloudflare is optional and only handles traffic; the
server itself has the limits above.
