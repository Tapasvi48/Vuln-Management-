"""Read reply mail outbound — no inbound port. Two backends behind one Protocol: IMAP (any
host) and Microsoft Graph (M365, app-only auth), chosen by settings.remediation_mailbox_kind.
Only the header parser and factory are unit-tested; live fetch is exercised against a real
mailbox."""

import email
import imaplib
from dataclasses import dataclass
from email.utils import parseaddr
from typing import Protocol

import httpx

from app.config import settings


@dataclass
class InboundMail:
    message_id: str
    from_address: str
    subject: str
    body_text: str


def parse_from_header(raw: str) -> str:
    return parseaddr(raw)[1].strip().lower()


class MailboxReader(Protocol):
    def fetch_unread(self) -> list["InboundMail"]: ...
    def mark_processed(self, message_id: str) -> None: ...


def _plain_body(msg: email.message.Message) -> str:
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                return part.get_payload(decode=True).decode(part.get_content_charset() or "utf-8", "replace")
        return ""
    return msg.get_payload(decode=True).decode(msg.get_content_charset() or "utf-8", "replace")


class ImapMailboxReader:
    def fetch_unread(self) -> list[InboundMail]:
        out: list[InboundMail] = []
        with imaplib.IMAP4_SSL(settings.remediation_imap_host) as conn:
            conn.login(settings.remediation_imap_user, settings.remediation_imap_password)
            conn.select("INBOX")
            _, data = conn.search(None, "UNSEEN")
            for num in data[0].split():
                _, raw = conn.fetch(num, "(RFC822)")
                msg = email.message_from_bytes(raw[0][1])
                out.append(InboundMail(
                    message_id=(msg.get("Message-ID") or num.decode()).strip(),
                    from_address=parse_from_header(msg.get("From", "")),
                    subject=msg.get("Subject", ""), body_text=_plain_body(msg)))
        return out

    def mark_processed(self, message_id: str) -> None:
        return None


class GraphMailboxReader:
    _TOKEN = "https://login.microsoftonline.com/{t}/oauth2/v2.0/token"
    _GRAPH = "https://graph.microsoft.com/v1.0"

    def _access_token(self) -> str:
        r = httpx.post(self._TOKEN.format(t=settings.remediation_graph_tenant_id), data={
            "client_id": settings.remediation_graph_client_id,
            "client_secret": settings.remediation_graph_client_secret,
            "scope": "https://graph.microsoft.com/.default", "grant_type": "client_credentials"}, timeout=30)
        r.raise_for_status()
        return r.json()["access_token"]

    def fetch_unread(self) -> list[InboundMail]:
        token = self._access_token()
        r = httpx.get(f"{self._GRAPH}/users/{settings.remediation_graph_mailbox}/mailFolders/inbox/messages",
                      params={"$filter": "isRead eq false",
                              "$select": "id,subject,from,body,internetMessageId"},
                      headers={"Authorization": f"Bearer {token}"}, timeout=30)
        r.raise_for_status()
        out: list[InboundMail] = []
        for m in r.json().get("value", []):
            out.append(InboundMail(
                message_id=m.get("internetMessageId") or m["id"],
                from_address=(m.get("from", {}).get("emailAddress", {}).get("address", "") or "").lower(),
                subject=m.get("subject", ""), body_text=m.get("body", {}).get("content", "")))
        return out

    def mark_processed(self, message_id: str) -> None:
        return None


def get_mailbox_reader() -> MailboxReader:
    return GraphMailboxReader() if settings.remediation_mailbox_kind == "graph" else ImapMailboxReader()
