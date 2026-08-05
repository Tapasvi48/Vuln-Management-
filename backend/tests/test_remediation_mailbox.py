import pytest

from app.remediation import mailbox as mbx
from app.remediation.mailbox import GraphMailboxReader, ImapMailboxReader, get_mailbox_reader, parse_from_header


@pytest.mark.parametrize("raw,exp", [
    ("Alice <alice@vendor.com>", "alice@vendor.com"),
    ("bob@lob.com", "bob@lob.com"),
    ("  <carol@x.com> ", "carol@x.com")])
def test_parse(raw, exp):
    assert parse_from_header(raw) == exp


def test_factory(monkeypatch):
    monkeypatch.setattr(mbx.settings, "remediation_mailbox_kind", "imap")
    assert isinstance(get_mailbox_reader(), ImapMailboxReader)
    monkeypatch.setattr(mbx.settings, "remediation_mailbox_kind", "graph")
    assert isinstance(get_mailbox_reader(), GraphMailboxReader)
