"""Sign-in: password hashing, signed session tokens, the current user, and LDAP / Active
Directory binds. Standard library only (plus ldap3 for AD).

Enforcement starts once the first user exists: a fresh install shows the setup screen to
create the admin; until then the API is open, as it always was.
"""

import base64
import contextvars
import hashlib
import hmac
import json
import os
import secrets
import time

from sqlalchemy.orm import Session

from app.models.user import EXTERNAL_ROLES, User

TOKEN_TTL_SECONDS = 12 * 3600
_SECRET_KEY = "auth_secret_key"
LDAP_SETTINGS_KEY = "ldap_settings"

current_user: contextvars.ContextVar[User | None] = contextvars.ContextVar("current_user", default=None)


def actor_name(default: str = "user") -> str:
    """Who to record on an event: the signed-in user's name, else `default`."""
    user = current_user.get()
    return user.name if user is not None else default


# --- passwords -------------------------------------------------------------------------

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    return "pbkdf2$200000$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(digest).decode()


def verify_password(password: str, stored: str | None) -> bool:
    if not stored or not stored.startswith("pbkdf2$"):
        return False
    _, rounds, salt, digest = stored.split("$")
    check = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(salt), int(rounds))
    return hmac.compare_digest(check, base64.b64decode(digest))


def password_problem(password: str) -> str | None:
    if len(password) < 10:
        return "Use at least 10 characters."
    if password.lower() == password or password.upper() == password or not any(c.isdigit() for c in password):
        return "Use upper and lower case letters and a number."
    return None


# --- tokens ----------------------------------------------------------------------------

def _secret(db: Session) -> bytes:
    env = os.environ.get("AUTH_SECRET")
    if env:
        return env.encode()
    from app.models.app_setting import AppSetting
    from app.settings_store import set_setting

    row = db.get(AppSetting, _SECRET_KEY)
    if row is None or not row.value:
        set_setting(db, _SECRET_KEY, secrets.token_hex(32))
        row = db.get(AppSetting, _SECRET_KEY)
    return str(row.value).encode()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def issue_token(db: Session, user: User) -> str:
    payload = _b64(json.dumps({"sub": str(user.id), "exp": int(time.time()) + TOKEN_TTL_SECONDS}).encode())
    sig = _b64(hmac.new(_secret(db), payload.encode(), hashlib.sha256).digest())
    return f"{payload}.{sig}"


def user_from_token(db: Session, token: str) -> User | None:
    try:
        payload, sig = token.split(".")
        good = _b64(hmac.new(_secret(db), payload.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(good, sig):
            return None
        data = json.loads(_unb64(payload))
        if data.get("exp", 0) < time.time():
            return None
        user = db.get(User, __import__("uuid").UUID(data["sub"]))
        return user if user is not None and user.is_active else None
    except Exception:  # noqa: BLE001 - any malformed token is simply "not signed in"
        return None


def auth_enabled(db: Session) -> bool:
    if os.environ.get("AUTH_DISABLED", "").lower() in ("1", "true", "yes"):
        return False
    return db.query(User.id).first() is not None


def is_external(user: User | None) -> bool:
    return user is not None and user.role in EXTERNAL_ROLES


# --- LDAP / Active Directory -----------------------------------------------------------

def get_ldap_settings(db: Session) -> dict:
    from app.settings_store import get_setting_json

    stored = get_setting_json(db, LDAP_SETTINGS_KEY) or {}
    return {
        "enabled": bool(stored.get("enabled", False)),
        "server_url": stored.get("server_url", ""),          # ldaps://dc01.corp.local:636
        "bind_template": stored.get("bind_template", "{username}@corp.local"),  # UPN or a DN
        "default_role": stored.get("default_role", "viewer"),
        "allowed_domain": stored.get("allowed_domain", ""),  # e.g. corp.local - empty = any
        "verify_tls": bool(stored.get("verify_tls", True)),
    }


def ldap_authenticate(db: Session, username: str, password: str) -> tuple[bool, str]:
    """Bind to AD as the user. (ok, message). The password is never stored or logged."""
    cfg = get_ldap_settings(db)
    if not cfg["enabled"] or not cfg["server_url"]:
        return False, "Active Directory sign-in is not set up."
    if not password:
        return False, "Enter your password."
    try:
        import ssl

        from ldap3 import Connection, Server, Tls

        tls = Tls(validate=ssl.CERT_REQUIRED if cfg["verify_tls"] else ssl.CERT_NONE)
        server = Server(cfg["server_url"], use_ssl=cfg["server_url"].startswith("ldaps://"), tls=tls, connect_timeout=8)
        principal = cfg["bind_template"].replace("{username}", username.split("@")[0])
        conn = Connection(server, user=principal, password=password, receive_timeout=8)
        if not conn.bind():
            return False, "Active Directory rejected the user name or password."
        conn.unbind()
        return True, "ok"
    except Exception as exc:  # noqa: BLE001
        return False, f"Could not reach Active Directory ({type(exc).__name__})."
