import uuid

from app.remediation.tokens import sign_ticket_token, verify_ticket_token


def test_roundtrip():
    tid = uuid.uuid4()
    assert verify_ticket_token(sign_ticket_token(tid)) == tid


def test_tampered_rejected():
    tid = uuid.uuid4()
    tok = sign_ticket_token(tid)
    assert verify_ticket_token(tok[:-2] + ("aa" if not tok.endswith("aa") else "bb")) is None


def test_expired_rejected():
    assert verify_ticket_token(sign_ticket_token(uuid.uuid4(), ttl_days=-1)) is None


def test_garbage_rejected():
    assert verify_ticket_token("not-a-token") is None
