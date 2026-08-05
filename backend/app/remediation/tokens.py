"""Single-ticket, expiring, HMAC-signed tokens carried in the mailto reply subject.
Format base64url `<payload>.<sig>`, payload=`<ticket_hex>:<exp_epoch>`,
sig=HMAC-SHA256(payload, secret)[:16]. A leaked link is one ticket, useless after expiry;
forging needs the server secret."""

import base64
import hashlib
import hmac
import time
import uuid

from app.config import settings

_SIG_BYTES = 16


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _sign(payload: bytes) -> bytes:
    return hmac.new(settings.remediation_token_secret.encode(), payload, hashlib.sha256).digest()[:_SIG_BYTES]


def sign_ticket_token(ticket_id: uuid.UUID, ttl_days: int = 30) -> str:
    payload = f"{ticket_id.hex}:{int(time.time()) + ttl_days * 86400}".encode()
    return f"{_b64(payload)}.{_b64(_sign(payload))}"


def verify_ticket_token(token: str) -> uuid.UUID | None:
    try:
        payload_b64, sig_b64 = token.split(".", 1)
        payload = _unb64(payload_b64)
        if not hmac.compare_digest(_unb64(sig_b64), _sign(payload)):
            return None
        ticket_hex, exp_str = payload.decode().split(":", 1)
        if int(exp_str) < int(time.time()):
            return None
        return uuid.UUID(hex=ticket_hex)
    except (ValueError, AttributeError):
        return None
