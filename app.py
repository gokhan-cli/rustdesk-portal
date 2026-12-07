"""RustDesk portal authentication service.

Runs on loopback behind nginx. nginx calls /auth/verify (auth_request) before
serving any protected file, so the portal content never leaves the server
without a valid session.
"""
import hashlib
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from urllib.parse import urlparse

import notify
import tg

import pyotp
import segno
import webauthn
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import FastAPI, HTTPException, Request, Response
from pydantic import BaseModel, Field
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

DB_PATH = os.environ.get("PORTAL_DB", "/var/lib/rustdesk-portal/portal.db")
# Required for the web service (checked at startup, so manage.py runs without it):
# the portal's public origin(s), e.g. "https://rd.example.com", comma-separated.
ALLOWED_ORIGINS = {
    o.strip() for o in os.environ.get("PORTAL_ORIGINS", "").split(",") if o.strip()
}

# __Host- makes browsers refuse the cookie unless it is Secure, Path=/ and
# has no Domain, so a sibling subdomain cannot overwrite it.
COOKIE = "__Host-rd_session"
SESSION_ABSOLUTE = 12 * 3600
SESSION_IDLE = 2 * 3600
LAST_SEEN_RESOLUTION = 60

PENDING_COOKIE = "__Host-rd_pending"
PENDING_TTL = 5 * 60
TOTP_ISSUER = "RustDesk Portal"
RECOVERY_COUNT = 10
RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
RECOVERY_LENGTH = 16

# WebAuthn relying party: the portal's domain unless PORTAL_RP_ID says otherwise.
RP_ID = os.environ.get("PORTAL_RP_ID") or (
    urlparse(min(ALLOWED_ORIGINS)).hostname if ALLOWED_ORIGINS else ""
)
RP_NAME = "RustDesk Portal"
WEBAUTHN_COOKIE = "__Host-rd_webauthn"
WEBAUTHN_TTL = 5 * 60
WEBAUTHN_TIMEOUT_MS = 120_000
MAX_PASSKEYS = 10
MAX_CHALLENGES_PER_IP = 20
# Failed logins with a credential we do not know have no user to count against.
UNKNOWN_PASSKEY_USER = "(passkey)"
VERIFY_ERRORS = (WebAuthnException, ValueError, TypeError, KeyError, AttributeError)

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,31}$")
MIN_PASSWORD = 12
MAX_AUDIT_ROWS = 500

RATE_WINDOW = 15 * 60
TELEGRAM_LINK_TTL = 10 * 60
TELEGRAM_APPROVAL_TTL = 2 * 60
MAX_TELEGRAM_REQUESTS = 5
MAX_FAIL_USER_IP = 5
MAX_FAIL_IP = 20
MAX_FAIL_USER = 20

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  is_admin INTEGER NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  ip TEXT,
  user_agent TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS login_failures (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL,
  ip TEXT NOT NULL,
  at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_failures_at ON login_failures(at);
CREATE TABLE IF NOT EXISTS pending_logins (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  totp_secret TEXT,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS recovery_codes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  used_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_recovery_user ON recovery_codes(user_id);
CREATE TABLE IF NOT EXISTS passkeys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  credential_id TEXT NOT NULL UNIQUE,
  public_key BLOB NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  name TEXT NOT NULL,
  backed_up INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_id);
CREATE TABLE IF NOT EXISTS webauthn_challenges (
  token_hash TEXT PRIMARY KEY,
  challenge TEXT NOT NULL,
  kind TEXT NOT NULL,
  user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
  ip TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS telegram_links (
  code_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS telegram_approvals (
  id TEXT PRIMARY KEY,
  pending_hash TEXT NOT NULL,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  chat_id TEXT NOT NULL,
  number INTEGER NOT NULL,
  message_id INTEGER,
  status TEXT NOT NULL DEFAULT 'pending',
  ip TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tg_approvals_pending ON telegram_approvals(pending_hash);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL,
  event TEXT NOT NULL,
  username TEXT,
  ip TEXT,
  detail TEXT
);
"""

hasher = PasswordHasher()
# Verified for unknown users so that response time does not reveal which
# usernames exist.
DUMMY_HASH = hasher.hash(secrets.token_hex(16))


@contextmanager
def db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def init_db():
    with db() as c:
        c.execute("PRAGMA journal_mode = WAL")
        c.executescript(SCHEMA)
        existing = {r["name"] for r in c.execute("PRAGMA table_info(users)")}
        for column, ddl in (
            ("totp_secret", "TEXT"),
            ("totp_confirmed_at", "INTEGER"),
            ("totp_last_step", "INTEGER NOT NULL DEFAULT 0"),
            ("totp_pending_secret", "TEXT"),
            ("webauthn_handle", "TEXT"),
            ("telegram_chat_id", "TEXT"),
            ("telegram_name", "TEXT"),
            ("telegram_linked_at", "INTEGER"),
        ):
            if column not in existing:
                c.execute(f"ALTER TABLE users ADD COLUMN {column} {ddl}")


def audit(c, event, username=None, ip=None, detail=None):
    try:
        notify.security_event(c, event, username, ip, detail)
    except Exception:  # notifications must never break the audited action
        pass
    c.execute(
        "INSERT INTO audit_log (at, event, username, ip, detail) VALUES (?,?,?,?,?)",
        (int(time.time()), event, username, ip, detail),
    )


def token_digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def client_ip(request):
    return request.headers.get("x-real-ip") or request.client.host


def check_origin(request):
    if request.headers.get("origin") not in ALLOWED_ORIGINS:
        raise HTTPException(status_code=403, detail="origin")


def is_rate_limited(c, username, ip, now):
    since = now - RATE_WINDOW
    def count(where, *args):
        return c.execute(
            f"SELECT COUNT(*) FROM login_failures WHERE at > ? AND {where}",
            (since, *args),
        ).fetchone()[0]

    return (
        count("username = ? AND ip = ?", username, ip) >= MAX_FAIL_USER_IP
        or count("ip = ?", ip) >= MAX_FAIL_IP
        or count("username = ?", username) >= MAX_FAIL_USER
    )


def current_user(c, request, now):
    token = request.cookies.get(COOKIE)
    if not token:
        return None
    row = c.execute(
        """SELECT s.token_hash, s.last_seen, s.expires_at,
                  u.id, u.username, u.is_admin, u.active, u.totp_confirmed_at
           FROM sessions s JOIN users u ON u.id = s.user_id
           WHERE s.token_hash = ?""",
        (token_digest(token),),
    ).fetchone()
    if (
        row is None
        or not row["active"]
        # Enforced here, not only at login, so sessions of users promoted to
        # admin (or admins whose OTP was reset) stop working immediately.
        or (row["is_admin"] and not row["totp_confirmed_at"])
        or row["expires_at"] <= now
        or row["last_seen"] + SESSION_IDLE <= now
    ):
        return None
    if now - row["last_seen"] >= LAST_SEEN_RESOLUTION:
        c.execute(
            "UPDATE sessions SET last_seen = ? WHERE token_hash = ?",
            (now, row["token_hash"]),
        )
    return row


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=1024)


class CodeIn(BaseModel):
    code: str = Field(min_length=1, max_length=32)


class PasswordConfirmIn(BaseModel):
    password: str = Field(min_length=1, max_length=1024)


class PasswordCodeIn(BaseModel):
    password: str = Field(min_length=1, max_length=1024)
    code: str = Field(min_length=1, max_length=32)


def totp_setup_payload(username, secret):
    uri = pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=TOTP_ISSUER)
    return {
        "secret": secret,
        "qr": segno.make(uri, error="m").svg_data_uri(scale=6, border=4),
    }


def totp_step(secret, code, now):
    """Return the 30-second step `code` belongs to, allowing one step of drift."""
    totp = pyotp.TOTP(secret)
    for offset in (-1, 0, 1):
        moment = now + offset * 30
        if secrets.compare_digest(totp.at(moment), code):
            return moment // 30
    return None


def normalize_code(code):
    return "".join(ch for ch in code if ch not in " -").upper()


def verify_second_factor(c, user_id, code, now):
    """Consume a TOTP or recovery code; each one is accepted only once."""
    code = normalize_code(code)
    if code.isdigit() and len(code) == 6:
        secret = c.execute(
            "SELECT totp_secret FROM users WHERE id = ?", (user_id,)
        ).fetchone()[0]
        step = totp_step(secret, code, now) if secret else None
        if step is None:
            return None
        used = c.execute(
            "UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?",
            (step, user_id, step),
        ).rowcount
        return "totp" if used else None
    used = c.execute(
        """UPDATE recovery_codes SET used_at = ?
           WHERE user_id = ? AND code_hash = ? AND used_at IS NULL""",
        (now, user_id, hashlib.sha256(code.encode()).hexdigest()),
    ).rowcount
    return "recovery" if used else None


def issue_recovery_codes(c, user_id):
    c.execute("DELETE FROM recovery_codes WHERE user_id = ?", (user_id,))
    shown = []
    for _ in range(RECOVERY_COUNT):
        raw = "".join(
            secrets.choice(RECOVERY_ALPHABET) for _ in range(RECOVERY_LENGTH)
        )
        c.execute(
            "INSERT INTO recovery_codes (user_id, code_hash) VALUES (?,?)",
            (user_id, hashlib.sha256(raw.encode()).hexdigest()),
        )
        shown.append("-".join(raw[i:i + 4] for i in range(0, RECOVERY_LENGTH, 4)))
    return shown


def record_failure(username, ip, now, event):
    with db() as c:
        c.execute(
            "INSERT INTO login_failures (username, ip, at) VALUES (?,?,?)",
            (username, ip, now),
        )
        audit(c, event, username, ip)


def set_cookie(response, name, value, max_age):
    response.set_cookie(
        name, value, max_age=max_age, path="/",
        secure=True, httponly=True, samesite="lax",
    )


def clear_cookie(response, name):
    response.delete_cookie(name, path="/", secure=True, httponly=True, samesite="lax")


def create_session(c, user_id, username, request, response, now, method):
    token = secrets.token_urlsafe(32)
    ip = client_ip(request)
    # Failures are cleared only here: clearing them after the password step
    # would let someone holding the password reset the OTP attempt limit.
    c.execute("DELETE FROM login_failures WHERE username = ? AND ip = ?", (username, ip))
    c.execute(
        """INSERT INTO sessions
           (token_hash, user_id, created_at, last_seen, expires_at, ip, user_agent)
           VALUES (?,?,?,?,?,?,?)""",
        (
            token_digest(token), user_id, now, now, now + SESSION_ABSOLUTE, ip,
            request.headers.get("user-agent", "")[:256],
        ),
    )
    audit(c, "login_ok", username, ip, f"method={method}")
    set_cookie(response, COOKIE, token, SESSION_ABSOLUTE)


def get_pending(c, request, now, kind):
    token = request.cookies.get(PENDING_COOKIE)
    row = None
    if token:
        row = c.execute(
            """SELECT p.token_hash, p.user_id, p.kind, p.totp_secret, p.expires_at,
                      u.username, u.active
               FROM pending_logins p JOIN users u ON u.id = p.user_id
               WHERE p.token_hash = ?""",
            (token_digest(token),),
        ).fetchone()
    if row is None or row["kind"] != kind or row["expires_at"] <= now or not row["active"]:
        raise HTTPException(status_code=401, detail="pending_expired")
    return row


def verify_current_password(request, user, password, failure_event):
    """Re-check the password before a sensitive change to the account."""
    ip = client_ip(request)
    now = int(time.time())
    with db() as c:
        stored = c.execute(
            "SELECT password_hash FROM users WHERE id = ?", (user["id"],)
        ).fetchone()[0]
        limited = is_rate_limited(c, user["username"], ip, now)
    if limited:
        raise HTTPException(status_code=429, detail="rate_limited")
    try:
        hasher.verify(stored, password)
    except (VerificationError, InvalidHashError):
        record_failure(user["username"], ip, now, failure_event)
        raise HTTPException(status_code=403, detail="wrong_password")


def clear_totp(c, user_id):
    c.execute(
        """UPDATE users SET totp_secret = NULL, totp_confirmed_at = NULL,
           totp_last_step = 0, totp_pending_secret = NULL WHERE id = ?""",
        (user_id,),
    )
    c.execute("DELETE FROM recovery_codes WHERE user_id = ?", (user_id,))


class ChangePasswordIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=1, max_length=1024)


class NewUserIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=1024)
    is_admin: bool = False


class PatchUserIn(BaseModel):
    active: bool | None = None
    is_admin: bool | None = None


class ResetPasswordIn(BaseModel):
    password: str = Field(min_length=1, max_length=1024)


def require_user(c, request):
    user = current_user(c, request, int(time.time()))
    if not user:
        raise HTTPException(status_code=401, detail="unauthenticated")
    return user


def require_admin(c, request):
    user = require_user(c, request)
    if not user["is_admin"]:
        raise HTTPException(status_code=403, detail="forbidden")
    return user


@contextmanager
def admin_tx(request):
    """Write transaction with the caller's admin rights checked inside it.

    An admin can never change their own role or status, so the caller always
    remains as an active admin; together with the write lock taken here that
    guarantees the last admin cannot be removed, even by concurrent requests.
    """
    check_origin(request)
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        yield c, require_admin(c, request)


def admin_gate(request):
    """Cheap auth check to run before spending CPU on password hashing."""
    check_origin(request)
    with db() as c:
        require_admin(c, request)


def check_new_password(password, username):
    if len(password) < MIN_PASSWORD:
        raise HTTPException(status_code=422, detail="weak_password")
    if username in password.lower():
        raise HTTPException(status_code=422, detail="password_contains_username")


def find_user(c, username):
    row = c.execute(
        "SELECT id, username, is_admin, active FROM users WHERE username = ?",
        (username.strip().lower(),),
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="not_found")
    return row


def reject_self(admin, target):
    if admin["id"] == target["id"]:
        raise HTTPException(status_code=409, detail="self_action")


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@app.on_event("startup")
def startup():
    if not ALLOWED_ORIGINS or not RP_ID:
        raise RuntimeError("Set PORTAL_ORIGINS (e.g. https://rd.example.com) for the portal")
    init_db()
    if tg.token():
        threading.Thread(target=telegram_bot_loop, name="telegram-bot", daemon=True).start()


@app.post("/auth/login")
def login(body: LoginIn, request: Request, response: Response):
    check_origin(request)
    username = body.username.strip().lower()
    ip = client_ip(request)
    now = int(time.time())

    with db() as c:
        c.execute("DELETE FROM login_failures WHERE at <= ?", (now - RATE_WINDOW,))
        c.execute(
            "DELETE FROM sessions WHERE expires_at <= ? OR last_seen <= ?",
            (now, now - SESSION_IDLE),
        )
        limited = is_rate_limited(c, username, ip, now)
        if limited:
            audit(c, "login_rate_limited", username, ip)
        user = c.execute(
            """SELECT id, password_hash, active, is_admin, totp_confirmed_at,
                      telegram_chat_id
               FROM users WHERE username = ?""",
            (username,),
        ).fetchone()
    if limited:
        raise HTTPException(status_code=429, detail="rate_limited")

    # Hashing happens outside the transaction so a slow verify never holds
    # the SQLite write lock.
    stored = user["password_hash"] if user else DUMMY_HASH
    try:
        hasher.verify(stored, body.password)
        password_ok = user is not None
    except (VerificationError, InvalidHashError):
        password_ok = False

    if not password_ok or not user["active"]:
        record_failure(username, ip, now, "login_failed")
        raise HTTPException(status_code=401, detail="invalid_credentials")

    new_hash = (
        hasher.hash(body.password) if hasher.check_needs_rehash(stored) else None
    )
    # Admins must have TOTP; Telegram approval is an extra choice for them.
    # For other users a linked Telegram account alone is a second factor.
    if user["totp_confirmed_at"]:
        kind = "verify"
    elif user["is_admin"]:
        kind = "setup"
    elif user["telegram_chat_id"] and tg.token():
        kind = "verify"
    else:
        kind = None
    methods = []
    if user["totp_confirmed_at"]:
        methods.append("totp")
    if user["telegram_chat_id"] and tg.token():
        methods.append("telegram")

    with db() as c:
        if new_hash:
            c.execute(
                "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
                (new_hash, now, user["id"]),
            )
        c.execute("DELETE FROM pending_logins WHERE expires_at <= ?", (now,))
        if kind is None:
            create_session(c, user["id"], username, request, response, now, "password")
            return {"status": "ok"}
        token = secrets.token_urlsafe(32)
        c.execute("DELETE FROM pending_logins WHERE user_id = ?", (user["id"],))
        c.execute(
            """INSERT INTO pending_logins (token_hash, user_id, kind, expires_at)
               VALUES (?,?,?,?)""",
            (token_digest(token), user["id"], kind, now + PENDING_TTL),
        )
        audit(c, "login_password_ok", username, ip, f"next={kind}")
    set_cookie(response, PENDING_COOKIE, token, PENDING_TTL)
    if kind == "verify":
        return {"status": "totp_required", "methods": methods}
    return {"status": "totp_setup_required"}


@app.post("/auth/login/totp")
def login_totp(body: CodeIn, request: Request, response: Response):
    check_origin(request)
    ip = client_ip(request)
    now = int(time.time())
    with db() as c:
        pending = get_pending(c, request, now, "verify")
        username = pending["username"]
        limited = is_rate_limited(c, username, ip, now)
        if limited:
            audit(c, "login_rate_limited", username, ip, "second_factor")
            method = None
        else:
            method = verify_second_factor(c, pending["user_id"], body.code, now)
            if method:
                c.execute(
                    "DELETE FROM pending_logins WHERE token_hash = ?",
                    (pending["token_hash"],),
                )
                create_session(
                    c, pending["user_id"], username, request, response, now, method
                )
                if method == "recovery":
                    audit(c, "recovery_code_used", username, ip)
    if limited:
        raise HTTPException(status_code=429, detail="rate_limited")
    if not method:
        record_failure(username, ip, now, "login_otp_failed")
        raise HTTPException(status_code=401, detail="invalid_code")
    clear_cookie(response, PENDING_COOKIE)
    return {"status": "ok"}


@app.post("/auth/login/setup")
def login_setup(request: Request):
    check_origin(request)
    now = int(time.time())
    with db() as c:
        pending = get_pending(c, request, now, "setup")
        secret = pending["totp_secret"]
        if not secret:
            secret = pyotp.random_base32()
            c.execute(
                "UPDATE pending_logins SET totp_secret = ? WHERE token_hash = ?",
                (secret, pending["token_hash"]),
            )
    return totp_setup_payload(pending["username"], secret)


@app.post("/auth/login/setup/confirm")
def login_setup_confirm(body: CodeIn, request: Request, response: Response):
    check_origin(request)
    ip = client_ip(request)
    now = int(time.time())
    codes = None
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        pending = get_pending(c, request, now, "setup")
        username = pending["username"]
        limited = is_rate_limited(c, username, ip, now)
        secret = pending["totp_secret"]
        step = None
        if not limited and secret:
            step = totp_step(secret, normalize_code(body.code), now)
        if step is not None:
            activated = c.execute(
                """UPDATE users SET totp_secret = ?, totp_confirmed_at = ?,
                   totp_last_step = ?, totp_pending_secret = NULL
                   WHERE id = ? AND totp_confirmed_at IS NULL""",
                (secret, now, step, pending["user_id"]),
            ).rowcount
            if not activated:
                raise HTTPException(status_code=409, detail="already_enabled")
            codes = issue_recovery_codes(c, pending["user_id"])
            c.execute(
                "DELETE FROM pending_logins WHERE token_hash = ?",
                (pending["token_hash"],),
            )
            audit(c, "totp_enabled", username, ip, "login_setup")
            create_session(
                c, pending["user_id"], username, request, response, now, "totp"
            )
    if limited:
        raise HTTPException(status_code=429, detail="rate_limited")
    if codes is None:
        record_failure(username, ip, now, "totp_setup_failed")
        raise HTTPException(status_code=401, detail="invalid_code")
    clear_cookie(response, PENDING_COOKIE)
    return {"status": "ok", "recovery_codes": codes}


@app.post("/auth/logout")
def logout(request: Request, response: Response):
    check_origin(request)
    token = request.cookies.get(COOKIE)
    if token:
        with db() as c:
            row = c.execute(
                """SELECT u.username FROM sessions s JOIN users u ON u.id = s.user_id
                   WHERE s.token_hash = ?""",
                (token_digest(token),),
            ).fetchone()
            c.execute(
                "DELETE FROM sessions WHERE token_hash = ?", (token_digest(token),)
            )
            if row:
                audit(c, "logout", row["username"], client_ip(request))
    response.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="lax")
    return {"ok": True}


@app.get("/auth/verify")
def verify(request: Request):
    with db() as c:
        user = current_user(c, request, int(time.time()))
    return Response(status_code=204 if user else 401)


@app.get("/auth/me")
def me(request: Request):
    with db() as c:
        user = current_user(c, request, int(time.time()))
    if not user:
        raise HTTPException(status_code=401, detail="unauthenticated")
    return {"username": user["username"], "is_admin": bool(user["is_admin"])}


@app.post("/auth/password")
def change_own_password(body: ChangePasswordIn, request: Request):
    check_origin(request)
    ip = client_ip(request)
    now = int(time.time())
    with db() as c:
        user = require_user(c, request)
    username, user_id = user["username"], user["id"]
    session = user["token_hash"]
    verify_current_password(
        request, user, body.current_password, "password_change_failed"
    )
    check_new_password(body.new_password, username)
    digest = hasher.hash(body.new_password)
    with db() as c:
        c.execute(
            "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
            (digest, now, user_id),
        )
        c.execute(
            "DELETE FROM sessions WHERE user_id = ? AND token_hash != ?",
            (user_id, session),
        )
        audit(c, "password_changed", username, ip)
    return {"ok": True}


def session_user(request):
    with db() as c:
        return require_user(c, request)


def consume_code_or_fail(request, user, code, now, failure_event):
    """Validate a second factor for an account change, under the rate limit."""
    ip = client_ip(request)
    with db() as c:
        limited = is_rate_limited(c, user["username"], ip, now)
        method = None if limited else verify_second_factor(c, user["id"], code, now)
    if limited:
        raise HTTPException(status_code=429, detail="rate_limited")
    if not method:
        record_failure(user["username"], ip, now, failure_event)
        raise HTTPException(status_code=403, detail="invalid_code")


@app.get("/auth/totp")
def totp_status(request: Request):
    with db() as c:
        user = require_user(c, request)
        remaining = c.execute(
            "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
            (user["id"],),
        ).fetchone()[0]
    return {
        "enabled": bool(user["totp_confirmed_at"]),
        "required": bool(user["is_admin"]),
        "recovery_remaining": remaining,
    }


@app.post("/auth/totp/setup")
def totp_setup(body: PasswordConfirmIn, request: Request):
    check_origin(request)
    user = session_user(request)
    verify_current_password(request, user, body.password, "totp_setup_failed")
    if user["totp_confirmed_at"]:
        raise HTTPException(status_code=409, detail="already_enabled")
    secret = pyotp.random_base32()
    with db() as c:
        c.execute(
            "UPDATE users SET totp_pending_secret = ? WHERE id = ?",
            (secret, user["id"]),
        )
    return totp_setup_payload(user["username"], secret)


@app.post("/auth/totp/confirm")
def totp_confirm(body: CodeIn, request: Request):
    check_origin(request)
    ip = client_ip(request)
    now = int(time.time())
    user = session_user(request)
    codes = None
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        limited = is_rate_limited(c, user["username"], ip, now)
        secret = c.execute(
            "SELECT totp_pending_secret FROM users WHERE id = ?", (user["id"],)
        ).fetchone()[0]
        if not secret:
            raise HTTPException(status_code=409, detail="setup_not_started")
        step = None if limited else totp_step(secret, normalize_code(body.code), now)
        if step is not None:
            c.execute(
                """UPDATE users SET totp_secret = ?, totp_confirmed_at = ?,
                   totp_last_step = ?, totp_pending_secret = NULL WHERE id = ?""",
                (secret, now, step, user["id"]),
            )
            codes = issue_recovery_codes(c, user["id"])
            c.execute(
                "DELETE FROM sessions WHERE user_id = ? AND token_hash != ?",
                (user["id"], user["token_hash"]),
            )
            audit(c, "totp_enabled", user["username"], ip, "account")
    if limited:
        raise HTTPException(status_code=429, detail="rate_limited")
    if codes is None:
        record_failure(user["username"], ip, now, "totp_setup_failed")
        raise HTTPException(status_code=403, detail="invalid_code")
    return {"recovery_codes": codes}


@app.post("/auth/totp/disable")
def totp_disable(body: PasswordCodeIn, request: Request):
    check_origin(request)
    now = int(time.time())
    user = session_user(request)
    if user["is_admin"]:
        raise HTTPException(status_code=409, detail="required_for_admin")
    if not user["totp_confirmed_at"]:
        raise HTTPException(status_code=409, detail="not_enabled")
    verify_current_password(request, user, body.password, "totp_disable_failed")
    consume_code_or_fail(request, user, body.code, now, "totp_disable_failed")
    with db() as c:
        clear_totp(c, user["id"])
        c.execute(
            "DELETE FROM sessions WHERE user_id = ? AND token_hash != ?",
            (user["id"], user["token_hash"]),
        )
        audit(c, "totp_disabled", user["username"], client_ip(request))
    return {"ok": True}


@app.post("/auth/totp/recovery")
def totp_new_recovery(body: PasswordCodeIn, request: Request):
    check_origin(request)
    now = int(time.time())
    user = session_user(request)
    if not user["totp_confirmed_at"]:
        raise HTTPException(status_code=409, detail="not_enabled")
    verify_current_password(request, user, body.password, "totp_recovery_failed")
    consume_code_or_fail(request, user, body.code, now, "totp_recovery_failed")
    with db() as c:
        codes = issue_recovery_codes(c, user["id"])
        audit(c, "recovery_codes_regenerated", user["username"], client_ip(request))
    return {"recovery_codes": codes}


@app.delete("/auth/admin/users/{username}/totp")
def admin_reset_totp(username: str, request: Request):
    with admin_tx(request) as (c, admin):
        target = find_user(c, username)
        reject_self(admin, target)
        clear_totp(c, target["id"])
        c.execute("DELETE FROM sessions WHERE user_id = ?", (target["id"],))
        c.execute("DELETE FROM pending_logins WHERE user_id = ?", (target["id"],))
        audit(
            c, "totp_reset", target["username"], client_ip(request),
            f"by={admin['username']}",
        )
    return {"ok": True}


class PasskeyFinishIn(BaseModel):
    credential: dict


class PasskeyRegisterFinishIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    credential: dict


def store_challenge(c, response, challenge, kind, user_id, ip, now):
    c.execute("DELETE FROM webauthn_challenges WHERE expires_at <= ?", (now,))
    active = c.execute(
        "SELECT COUNT(*) FROM webauthn_challenges WHERE ip = ?", (ip,)
    ).fetchone()[0]
    if active >= MAX_CHALLENGES_PER_IP:
        raise HTTPException(status_code=429, detail="rate_limited")
    token = secrets.token_urlsafe(32)
    c.execute(
        """INSERT INTO webauthn_challenges
           (token_hash, challenge, kind, user_id, ip, expires_at)
           VALUES (?,?,?,?,?,?)""",
        (token_digest(token), bytes_to_base64url(challenge), kind, user_id, ip,
         now + WEBAUTHN_TTL),
    )
    set_cookie(response, WEBAUTHN_COOKIE, token, WEBAUTHN_TTL)


def take_challenge(request, now, kind):
    """Fetch and delete a challenge, so a response can never be replayed."""
    token = request.cookies.get(WEBAUTHN_COOKIE)
    row = None
    if token:
        with db() as c:
            digest = token_digest(token)
            row = c.execute(
                "SELECT * FROM webauthn_challenges WHERE token_hash = ?", (digest,)
            ).fetchone()
            c.execute("DELETE FROM webauthn_challenges WHERE token_hash = ?", (digest,))
    if row is None or row["kind"] != kind or row["expires_at"] <= now:
        raise HTTPException(status_code=401, detail="challenge_expired")
    return row


def user_handle_matches(credential, stored):
    response = credential.get("response")
    handle = response.get("userHandle") if isinstance(response, dict) else None
    if not handle:
        return True
    try:
        return bytes_to_base64url(base64url_to_bytes(handle)) == stored
    except VERIFY_ERRORS:
        return False


@app.post("/auth/passkey/login/begin")
def passkey_login_begin(request: Request, response: Response):
    check_origin(request)
    options = webauthn.generate_authentication_options(
        rp_id=RP_ID,
        timeout=WEBAUTHN_TIMEOUT_MS,
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    with db() as c:
        store_challenge(
            c, response, options.challenge, "login", None, client_ip(request),
            int(time.time()),
        )
    return json.loads(webauthn.options_to_json(options))


@app.post("/auth/passkey/login/finish")
def passkey_login_finish(body: PasskeyFinishIn, request: Request, response: Response):
    check_origin(request)
    ip = client_ip(request)
    now = int(time.time())
    challenge = take_challenge(request, now, "login")
    credential_id = body.credential.get("id")
    with db() as c:
        row = None
        if isinstance(credential_id, str):
            row = c.execute(
                """SELECT p.id, p.user_id, p.public_key, p.sign_count, u.username,
                          u.active, u.is_admin, u.totp_confirmed_at, u.webauthn_handle
                   FROM passkeys p JOIN users u ON u.id = p.user_id
                   WHERE p.credential_id = ?""",
                (credential_id,),
            ).fetchone()
        username = row["username"] if row else UNKNOWN_PASSKEY_USER
        limited = is_rate_limited(c, username, ip, now)
    if limited:
        raise HTTPException(status_code=429, detail="rate_limited")

    def fail():
        record_failure(username, ip, now, "login_passkey_failed")
        raise HTTPException(status_code=401, detail="invalid_passkey")

    if row is None or not row["active"]:
        fail()
    if not user_handle_matches(body.credential, row["webauthn_handle"]):
        fail()
    try:
        verified = webauthn.verify_authentication_response(
            credential=body.credential,
            expected_challenge=base64url_to_bytes(challenge["challenge"]),
            expected_rp_id=RP_ID,
            expected_origin=sorted(ALLOWED_ORIGINS),
            credential_public_key=row["public_key"],
            credential_current_sign_count=row["sign_count"],
            require_user_verification=True,
        )
    except VERIFY_ERRORS:
        fail()
    if row["is_admin"] and not row["totp_confirmed_at"]:
        # An OTP reset must not be bypassed: the admin has to re-enrol first.
        with db() as c:
            audit(c, "login_passkey_blocked", username, ip, "totp_setup_required")
        raise HTTPException(status_code=403, detail="totp_setup_required")
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        updated = c.execute(
            "UPDATE passkeys SET sign_count = ?, last_used_at = ?"
            " WHERE id = ? AND sign_count = ?",
            (verified.new_sign_count, now, row["id"], row["sign_count"]),
        ).rowcount
        if updated:
            create_session(c, row["user_id"], username, request, response, now, "passkey")
    if not updated:
        fail()
    clear_cookie(response, WEBAUTHN_COOKIE)
    return {"status": "ok"}


@app.get("/auth/passkeys")
def list_passkeys(request: Request):
    with db() as c:
        user = require_user(c, request)
        rows = c.execute(
            """SELECT id, name, backed_up, created_at, last_used_at FROM passkeys
               WHERE user_id = ? ORDER BY created_at""",
            (user["id"],),
        ).fetchall()
    return {
        "passkeys": [{**dict(r), "backed_up": bool(r["backed_up"])} for r in rows]
    }


@app.post("/auth/passkeys/register/begin")
def passkey_register_begin(
    body: PasswordConfirmIn, request: Request, response: Response
):
    check_origin(request)
    user = session_user(request)
    verify_current_password(request, user, body.password, "passkey_add_failed")
    now = int(time.time())
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        existing = c.execute(
            "SELECT credential_id FROM passkeys WHERE user_id = ?", (user["id"],)
        ).fetchall()
        if len(existing) >= MAX_PASSKEYS:
            raise HTTPException(status_code=409, detail="too_many_passkeys")
        handle = c.execute(
            "SELECT webauthn_handle FROM users WHERE id = ?", (user["id"],)
        ).fetchone()[0]
        if not handle:
            handle = bytes_to_base64url(secrets.token_bytes(32))
            c.execute(
                "UPDATE users SET webauthn_handle = ? WHERE id = ?",
                (handle, user["id"]),
            )
        options = webauthn.generate_registration_options(
            rp_id=RP_ID,
            rp_name=RP_NAME,
            user_name=user["username"],
            user_display_name=user["username"],
            user_id=base64url_to_bytes(handle),
            timeout=WEBAUTHN_TIMEOUT_MS,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
            exclude_credentials=[
                PublicKeyCredentialDescriptor(
                    id=base64url_to_bytes(r["credential_id"])
                )
                for r in existing
            ],
        )
        store_challenge(
            c, response, options.challenge, "register", user["id"],
            client_ip(request), now,
        )
    return json.loads(webauthn.options_to_json(options))


@app.post("/auth/passkeys/register/finish")
def passkey_register_finish(
    body: PasskeyRegisterFinishIn, request: Request, response: Response
):
    check_origin(request)
    ip = client_ip(request)
    now = int(time.time())
    user = session_user(request)
    challenge = take_challenge(request, now, "register")
    if challenge["user_id"] != user["id"]:
        raise HTTPException(status_code=401, detail="challenge_expired")
    name = body.name.strip()
    if not name:
        raise HTTPException(status_code=422, detail="bad_passkey_name")
    try:
        verified = webauthn.verify_registration_response(
            credential=body.credential,
            expected_challenge=base64url_to_bytes(challenge["challenge"]),
            expected_rp_id=RP_ID,
            expected_origin=sorted(ALLOWED_ORIGINS),
            require_user_verification=True,
        )
    except VERIFY_ERRORS:
        with db() as c:
            audit(c, "passkey_add_failed", user["username"], ip, "verification")
        raise HTTPException(status_code=400, detail="invalid_passkey")
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        credential_id = bytes_to_base64url(verified.credential_id)
        if c.execute(
            "SELECT 1 FROM passkeys WHERE credential_id = ?", (credential_id,)
        ).fetchone():
            raise HTTPException(status_code=409, detail="passkey_exists")
        if (
            c.execute(
                "SELECT COUNT(*) FROM passkeys WHERE user_id = ?", (user["id"],)
            ).fetchone()[0]
            >= MAX_PASSKEYS
        ):
            raise HTTPException(status_code=409, detail="too_many_passkeys")
        c.execute(
            """INSERT INTO passkeys
               (user_id, credential_id, public_key, sign_count, name, backed_up, created_at)
               VALUES (?,?,?,?,?,?,?)""",
            (user["id"], credential_id, verified.credential_public_key,
             verified.sign_count, name, int(verified.credential_backed_up), now),
        )
        audit(c, "passkey_added", user["username"], ip, f"name={name}")
    clear_cookie(response, WEBAUTHN_COOKIE)
    return {"ok": True}


@app.post("/auth/passkeys/{passkey_id}/delete")
def passkey_delete(passkey_id: int, body: PasswordConfirmIn, request: Request):
    check_origin(request)
    user = session_user(request)
    verify_current_password(request, user, body.password, "passkey_delete_failed")
    with db() as c:
        deleted = c.execute(
            "DELETE FROM passkeys WHERE id = ? AND user_id = ?",
            (passkey_id, user["id"]),
        ).rowcount
        if not deleted:
            raise HTTPException(status_code=404, detail="not_found")
        audit(c, "passkey_deleted", user["username"], client_ip(request))
    return {"ok": True}


@app.delete("/auth/admin/users/{username}/passkeys")
def admin_delete_passkeys(username: str, request: Request):
    with admin_tx(request) as (c, admin):
        target = find_user(c, username)
        reject_self(admin, target)
        cur = c.execute("DELETE FROM passkeys WHERE user_id = ?", (target["id"],))
        c.execute("DELETE FROM sessions WHERE user_id = ?", (target["id"],))
        audit(
            c, "passkeys_reset", target["username"], client_ip(request),
            f"by={admin['username']} count={cur.rowcount}",
        )
    return {"ok": True}


@app.get("/auth/admin/users")
def list_users(request: Request):
    now = int(time.time())
    with db() as c:
        admin = require_admin(c, request)
        rows = c.execute(
            """SELECT u.username, u.is_admin, u.active, u.created_at,
                 u.totp_confirmed_at IS NOT NULL AS totp,
                 u.telegram_chat_id IS NOT NULL AS telegram,
                 (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id) AS passkeys,
                 (SELECT MAX(at) FROM audit_log a
                   WHERE a.event = 'login_ok' AND a.username = u.username) AS last_login,
                 (SELECT COUNT(*) FROM sessions s
                   WHERE s.user_id = u.id AND s.expires_at > ? AND s.last_seen > ?)
                   AS sessions
               FROM users u ORDER BY u.username""",
            (now, now - SESSION_IDLE),
        ).fetchall()
    return {
        "me": admin["username"],
        "users": [
            {
                **dict(r),
                "is_admin": bool(r["is_admin"]),
                "active": bool(r["active"]),
                "totp": bool(r["totp"]),
                "telegram": bool(r["telegram"]),
            }
            for r in rows
        ],
    }


@app.post("/auth/admin/users", status_code=201)
def create_user(body: NewUserIn, request: Request):
    username = body.username.strip().lower()
    admin_gate(request)
    if not USERNAME_RE.match(username):
        raise HTTPException(status_code=422, detail="bad_username")
    check_new_password(body.password, username)
    digest = hasher.hash(body.password)
    now = int(time.time())
    with admin_tx(request) as (c, admin):
        if c.execute(
            "SELECT 1 FROM users WHERE username = ?", (username,)
        ).fetchone():
            raise HTTPException(status_code=409, detail="exists")
        c.execute(
            """INSERT INTO users
               (username, password_hash, is_admin, created_at, updated_at)
               VALUES (?,?,?,?,?)""",
            (username, digest, int(body.is_admin), now, now),
        )
        audit(
            c, "user_created", username, client_ip(request),
            f"by={admin['username']} admin={int(body.is_admin)}",
        )
    return {"ok": True}


@app.patch("/auth/admin/users/{username}")
def patch_user(username: str, body: PatchUserIn, request: Request):
    now = int(time.time())
    with admin_tx(request) as (c, admin):
        target = find_user(c, username)
        reject_self(admin, target)
        ip = client_ip(request)
        if body.active is not None and bool(target["active"]) != body.active:
            c.execute(
                "UPDATE users SET active = ?, updated_at = ? WHERE id = ?",
                (int(body.active), now, target["id"]),
            )
            if not body.active:
                c.execute("DELETE FROM sessions WHERE user_id = ?", (target["id"],))
            audit(
                c, "user_enabled" if body.active else "user_disabled",
                target["username"], ip, f"by={admin['username']}",
            )
        if body.is_admin is not None and bool(target["is_admin"]) != body.is_admin:
            c.execute(
                "UPDATE users SET is_admin = ?, updated_at = ? WHERE id = ?",
                (int(body.is_admin), now, target["id"]),
            )
            audit(
                c, "user_promoted" if body.is_admin else "user_demoted",
                target["username"], ip, f"by={admin['username']}",
            )
    return {"ok": True}


@app.post("/auth/admin/users/{username}/password")
def reset_password(username: str, body: ResetPasswordIn, request: Request):
    admin_gate(request)
    normalized = username.strip().lower()
    check_new_password(body.password, normalized)
    digest = hasher.hash(body.password)
    with admin_tx(request) as (c, admin):
        target = find_user(c, normalized)
        reject_self(admin, target)
        c.execute(
            "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
            (digest, int(time.time()), target["id"]),
        )
        c.execute("DELETE FROM sessions WHERE user_id = ?", (target["id"],))
        c.execute(
            "DELETE FROM login_failures WHERE username = ?", (target["username"],)
        )
        audit(
            c, "password_reset", target["username"], client_ip(request),
            f"by={admin['username']}",
        )
    return {"ok": True}


@app.delete("/auth/admin/users/{username}/sessions")
def revoke_sessions(username: str, request: Request):
    with admin_tx(request) as (c, admin):
        target = find_user(c, username)
        # An admin may close their other devices but keeps the current session.
        cur = c.execute(
            "DELETE FROM sessions WHERE user_id = ? AND token_hash != ?",
            (target["id"], admin["token_hash"]),
        )
        audit(
            c, "sessions_revoked", target["username"], client_ip(request),
            f"by={admin['username']} count={cur.rowcount}",
        )
    return {"ok": True, "revoked": cur.rowcount}


@app.delete("/auth/admin/users/{username}")
def delete_user(username: str, request: Request):
    with admin_tx(request) as (c, admin):
        target = find_user(c, username)
        reject_self(admin, target)
        c.execute("DELETE FROM users WHERE id = ?", (target["id"],))
        audit(
            c, "user_deleted", target["username"], client_ip(request),
            f"by={admin['username']}",
        )
    return {"ok": True}


@app.get("/auth/admin/audit")
def audit_entries(request: Request, limit: int = 100):
    limit = max(1, min(limit, MAX_AUDIT_ROWS))
    with db() as c:
        require_admin(c, request)
        rows = c.execute(
            """SELECT at, event, username, ip, detail FROM audit_log
               ORDER BY id DESC LIMIT ?""",
            (limit,),
        ).fetchall()
    return {"entries": [dict(r) for r in rows]}


# --- Telegram: account linking and login approval --------------------------

_bot_username = None


def bot_username():
    global _bot_username
    if _bot_username is None and tg.token():
        result = tg.call("getMe", {})
        if result and result.get("ok"):
            _bot_username = result["result"].get("username")
    return _bot_username


def short_agent(agent):
    agent = agent or ""
    for name in ("Edg", "OPR", "Firefox", "Chrome", "Safari"):
        if name in agent:
            browser = {"Edg": "Edge", "OPR": "Opera"}.get(name, name)
            break
    else:
        browser = "Bilinmeyen tarayıcı"
    for key, os_name in (("Windows", "Windows"), ("Android", "Android"),
                         ("iPhone", "iPhone"), ("iPad", "iPad"),
                         ("Mac OS", "macOS"), ("Linux", "Linux")):
        if key in agent:
            return f"{browser} / {os_name}"
    return browser


def telegram_reply(chat_id, text):
    tg.send(text, chat_id=str(chat_id))


def handle_telegram_message(message):
    chat = message.get("chat") or {}
    text = (message.get("text") or "").strip()
    if chat.get("type") != "private" or not text.startswith("/start"):
        return
    parts = text.split(maxsplit=1)
    code = parts[1].strip() if len(parts) > 1 else ""
    if not code:
        telegram_reply(chat["id"], "Bu bot RustDesk portalının bildirim ve giriş onayı botudur. "
                                   "Hesabınızı bağlamak için portalda Hesabım sayfasını kullanın.")
        return
    now = int(time.time())
    name = chat.get("username") or chat.get("first_name") or str(chat["id"])
    with db() as c:
        row = c.execute(
            """SELECT l.user_id, u.username FROM telegram_links l
               JOIN users u ON u.id = l.user_id
               WHERE l.code_hash = ? AND l.expires_at > ? AND u.active = 1""",
            (token_digest(code[:64]), now),
        ).fetchone()
        if row:
            c.execute("DELETE FROM telegram_links WHERE user_id = ?", (row["user_id"],))
            c.execute(
                """UPDATE users SET telegram_chat_id = ?, telegram_name = ?,
                   telegram_linked_at = ? WHERE id = ?""",
                (str(chat["id"]), name[:64], now, row["user_id"]),
            )
            audit(c, "telegram_linked", row["username"], None, f"telegram={name[:64]}")
    if row:
        telegram_reply(chat["id"], f"✅ Telegram hesabınız portal kullanıcısı {row['username']} ile "
                                   "bağlandı. Giriş onay istekleri buraya gelecek.")
    else:
        telegram_reply(chat["id"], "❌ Bağlantı kodu geçersiz veya süresi dolmuş. "
                                   "Hesabım sayfasından yeni bir bağlantı oluşturun.")


def handle_telegram_callback(query):
    data = query.get("data") or ""
    sender = str((query.get("from") or {}).get("id", ""))
    answer = "Bu istek artık geçerli değil."
    final_text = None
    row = None
    parts = data.split(":")
    if len(parts) == 3 and parts[0] == "t":
        approval_id, choice = parts[1], parts[2]
        now = int(time.time())
        with db() as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute(
                """SELECT a.*, u.username, u.telegram_chat_id AS current_chat
                   FROM telegram_approvals a JOIN users u ON u.id = a.user_id
                   WHERE a.id = ?""",
                (approval_id,),
            ).fetchone()
            # Only the chat the request was sent to may answer it.
            if row and row["chat_id"] == sender == row["current_chat"]:
                if row["status"] != "pending" or row["expires_at"] <= now:
                    final_text = "⌛ Bu giriş isteğinin süresi doldu veya kullanıldı."
                elif choice == str(row["number"]):
                    c.execute("UPDATE telegram_approvals SET status = 'approved' WHERE id = ?",
                              (approval_id,))
                    answer = "Giriş onaylandı."
                    final_text = (f"✅ Giriş onaylandı\nKullanıcı: {row['username']}\n"
                                  f"IP: {row['ip']}")
                else:
                    c.execute("UPDATE telegram_approvals SET status = 'denied' WHERE id = ?",
                              (approval_id,))
                    c.execute("DELETE FROM pending_logins WHERE token_hash = ?",
                              (row["pending_hash"],))
                    c.execute("INSERT INTO login_failures (username, ip, at) VALUES (?,?,?)",
                              (row["username"], row["ip"] or "", now))
                    reason = "reddedildi" if choice == "x" else "yanlış sayı seçildi"
                    audit(c, "telegram_login_denied", row["username"], row["ip"], reason)
                    answer = "Giriş reddedildi."
                    final_text = (f"⛔ Giriş reddedildi ({reason})\nKullanıcı: {row['username']}\n"
                                  f"IP: {row['ip']}\nSiz değilseniz şifrenizi değiştirin.")
        if final_text and row:
            tg.call("editMessageText", {
                "chat_id": row["chat_id"], "message_id": row["message_id"], "text": final_text,
            })
    tg.call("answerCallbackQuery", {"callback_query_id": query.get("id"), "text": answer})


def telegram_bot_loop():
    """Single getUpdates consumer for the bot (the portal runs one worker)."""
    offset = None
    while True:
        payload = {"timeout": 25, "allowed_updates": ["message", "callback_query"]}
        if offset is not None:
            payload["offset"] = offset
        result = tg.call("getUpdates", payload, timeout=35)
        if not result or not result.get("ok"):
            time.sleep(5)
            continue
        for update in result.get("result") or []:
            offset = update["update_id"] + 1
            try:
                if "callback_query" in update:
                    handle_telegram_callback(update["callback_query"])
                elif "message" in update:
                    handle_telegram_message(update["message"])
            except Exception as e:  # one bad update must not stop the bot
                print(f"telegram update failed: {type(e).__name__}: {e}", flush=True)


@app.post("/auth/login/telegram")
def login_telegram_begin(request: Request):
    check_origin(request)
    ip = client_ip(request)
    now = int(time.time())
    if not tg.token():
        raise HTTPException(status_code=503, detail="telegram_unavailable")
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        pending = get_pending(c, request, now, "verify")
        username = pending["username"]
        chat_id = c.execute(
            "SELECT telegram_chat_id FROM users WHERE id = ?", (pending["user_id"],)
        ).fetchone()[0]
        if not chat_id:
            raise HTTPException(status_code=409, detail="telegram_not_linked")
        recent = c.execute(
            "SELECT COUNT(*) FROM telegram_approvals WHERE user_id = ? AND created_at > ?",
            (pending["user_id"], now - RATE_WINDOW),
        ).fetchone()[0]
        if recent >= MAX_TELEGRAM_REQUESTS or is_rate_limited(c, username, ip, now):
            audit(c, "login_rate_limited", username, ip, "telegram")
            limited = True
        else:
            limited = False
            c.execute("DELETE FROM telegram_approvals WHERE expires_at <= ?", (now - 86400,))
            c.execute(
                "UPDATE telegram_approvals SET status = 'superseded' "
                "WHERE pending_hash = ? AND status = 'pending'",
                (pending["token_hash"],),
            )
            number = 10 + secrets.randbelow(90)
            choices = {number}
            while len(choices) < 3:
                choices.add(10 + secrets.randbelow(90))
            choices = sorted(choices, key=lambda _: secrets.randbelow(1000))
            approval_id = secrets.token_urlsafe(12)
            c.execute(
                """INSERT INTO telegram_approvals
                   (id, pending_hash, user_id, chat_id, number, ip, created_at, expires_at)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (approval_id, pending["token_hash"], pending["user_id"], chat_id,
                 number, ip, now, now + TELEGRAM_APPROVAL_TTL),
            )
    if limited:
        raise HTTPException(status_code=429, detail="rate_limited")

    text = (
        "🔐 RustDesk Portal giriş isteği\n"
        f"Kullanıcı: {username}\nIP: {ip}\n"
        f"Tarayıcı: {short_agent(request.headers.get('user-agent'))}\n"
        f"Zaman: {time.strftime('%d.%m.%Y %H:%M:%S')}\n\n"
        "Onaylamak için giriş ekranında gördüğünüz sayıya dokunun. "
        "Bu giriş size ait değilse Reddet'e basın."
    )
    keyboard = {"inline_keyboard": [
        [{"text": str(n), "callback_data": f"t:{approval_id}:{n}"} for n in choices],
        [{"text": "⛔ Reddet", "callback_data": f"t:{approval_id}:x"}],
    ]}
    sent = tg.send(text, chat_id=chat_id, reply_markup=keyboard)
    with db() as c:
        if sent and sent.get("ok"):
            c.execute("UPDATE telegram_approvals SET message_id = ? WHERE id = ?",
                      (sent["result"].get("message_id"), approval_id))
        else:
            c.execute("UPDATE telegram_approvals SET status = 'failed' WHERE id = ?",
                      (approval_id,))
    if not sent or not sent.get("ok"):
        raise HTTPException(status_code=502, detail="telegram_failed")
    return {"number": number, "expires_in": TELEGRAM_APPROVAL_TTL}


@app.post("/auth/login/telegram/status")
def login_telegram_status(request: Request, response: Response):
    check_origin(request)
    now = int(time.time())
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        token = request.cookies.get(PENDING_COOKIE)
        pending_hash = token_digest(token) if token else ""
        row = c.execute(
            """SELECT id, status, expires_at FROM telegram_approvals
               WHERE pending_hash = ? ORDER BY created_at DESC, rowid DESC LIMIT 1""",
            (pending_hash,),
        ).fetchone()
        # A denial deletes the pending login, so check the approval first.
        if row and row["status"] == "denied":
            raise HTTPException(status_code=403, detail="telegram_denied")
        pending = get_pending(c, request, now, "verify")
        if row is None:
            raise HTTPException(status_code=404, detail="no_request")
        if row["status"] == "approved":
            c.execute("UPDATE telegram_approvals SET status = 'used' WHERE id = ?", (row["id"],))
            c.execute("DELETE FROM pending_logins WHERE token_hash = ?", (pending["token_hash"],))
            create_session(c, pending["user_id"], pending["username"], request, response,
                           now, "telegram")
            status = "ok"
        elif row["status"] == "pending" and row["expires_at"] > now:
            status = "waiting"
        else:
            status = "expired"
    if status == "ok":
        clear_cookie(response, PENDING_COOKIE)
    return {"status": status}


@app.get("/auth/telegram")
def telegram_status(request: Request):
    with db() as c:
        user = require_user(c, request)
        row = c.execute(
            "SELECT telegram_chat_id, telegram_name, telegram_linked_at FROM users WHERE id = ?",
            (user["id"],),
        ).fetchone()
    return {
        "available": bool(tg.token()),
        "linked": bool(row["telegram_chat_id"]),
        "name": row["telegram_name"],
        "linked_at": row["telegram_linked_at"],
    }


@app.post("/auth/telegram/link")
def telegram_link(body: PasswordConfirmIn, request: Request):
    check_origin(request)
    user = session_user(request)
    verify_current_password(request, user, body.password, "telegram_link_failed")
    bot = bot_username()
    if not bot:
        raise HTTPException(status_code=503, detail="telegram_unavailable")
    code = secrets.token_urlsafe(24)
    now = int(time.time())
    with db() as c:
        c.execute("DELETE FROM telegram_links WHERE user_id = ? OR expires_at <= ?",
                  (user["id"], now))
        c.execute("INSERT INTO telegram_links (code_hash, user_id, expires_at) VALUES (?,?,?)",
                  (token_digest(code), user["id"], now + TELEGRAM_LINK_TTL))
    return {"url": f"https://t.me/{bot}?start={code}", "expires_in": TELEGRAM_LINK_TTL}


def clear_telegram(c, user_id):
    c.execute(
        """UPDATE users SET telegram_chat_id = NULL, telegram_name = NULL,
           telegram_linked_at = NULL WHERE id = ?""",
        (user_id,),
    )
    c.execute("DELETE FROM telegram_links WHERE user_id = ?", (user_id,))
    c.execute("UPDATE telegram_approvals SET status = 'revoked' "
              "WHERE user_id = ? AND status IN ('pending', 'approved')", (user_id,))


@app.post("/auth/telegram/unlink")
def telegram_unlink(body: PasswordConfirmIn, request: Request):
    check_origin(request)
    user = session_user(request)
    verify_current_password(request, user, body.password, "telegram_unlink_failed")
    with db() as c:
        clear_telegram(c, user["id"])
        audit(c, "telegram_unlinked", user["username"], client_ip(request))
    return {"ok": True}


@app.delete("/auth/admin/users/{username}/telegram")
def admin_reset_telegram(username: str, request: Request):
    with admin_tx(request) as (c, admin):
        target = find_user(c, username)
        reject_self(admin, target)
        clear_telegram(c, target["id"])
        c.execute("DELETE FROM sessions WHERE user_id = ?", (target["id"],))
        audit(c, "telegram_reset", target["username"], client_ip(request),
              f"by={admin['username']}")
    return {"ok": True}
