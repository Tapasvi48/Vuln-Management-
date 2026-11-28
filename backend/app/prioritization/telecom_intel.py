"""Telecom-specific threat intelligence: two things the general feeds do not say.

1. Campaign CVEs - vulnerabilities reported as used in intrusions against telecom operators.
   Held in telecom_intel_entry so the team can add to it; SEED below is the starting list,
   loaded once. A match earns the telecom_campaign evidence tier.

2. Weak-configuration patterns - findings with no CVE that are nonetheless how network
   elements are actually broken into: default credentials, SNMP with a default community,
   telnet, exposed signalling. CrowdStrike, EPSS and KEV say nothing about these because
   they have no CVE, so without this they are ranked on CVSS alone. A match earns the
   telecom_weakness tier.

The seed list is taken from public reporting and is a starting point to be checked against
the source documents, not an authoritative feed - which is why every entry carries its source
and can be switched off.
"""

import csv
import io
import re
from dataclasses import dataclass

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models.risk_context import TelecomIntelEntry

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

_SALT = "Salt Typhoon / OPERATOR PANDA"
_AA25 = "CISA advisory AA25-239A"
_AA25_URL = "https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-239a"
_ESTRIES = "Trend Micro, Earth Estries (2024)"

# (cve, campaign, source, url, note)
SEED: tuple[tuple[str, str, str, str | None, str], ...] = (
    ("CVE-2023-20198", _SALT, _AA25, _AA25_URL, "Cisco IOS XE web UI - creates a privileged account."),
    ("CVE-2023-20273", _SALT, _AA25, _AA25_URL, "Cisco IOS XE web UI - command injection, chained with CVE-2023-20198."),
    ("CVE-2018-0171", _SALT, _AA25, _AA25_URL, "Cisco IOS / IOS XE Smart Install remote code execution."),
    ("CVE-2024-21887", _SALT, _AA25, _AA25_URL, "Ivanti Connect Secure command injection."),
    ("CVE-2023-46805", _SALT, _AA25, _AA25_URL, "Ivanti Connect Secure authentication bypass."),
    ("CVE-2024-3400", _SALT, _AA25, _AA25_URL, "Palo Alto PAN-OS GlobalProtect command injection."),
    ("CVE-2021-26855", "Earth Estries", _ESTRIES, None, "Microsoft Exchange ProxyLogon."),
    ("CVE-2022-3236", "Earth Estries", _ESTRIES, None, "Sophos Firewall code injection."),
    ("CVE-2023-48788", "Earth Estries", _ESTRIES, None, "Fortinet FortiClient EMS SQL injection."),
)


def ensure_seeded(db: Session) -> int:
    """Inserts seed entries that are not present and returns how many it added. Never
    overwrites a row: an entry the team edited or switched off stays as they left it."""
    present = {row[0] for row in db.query(TelecomIntelEntry.cve_id).all()}
    missing = [
        {"cve_id": cve, "campaign": campaign, "source": source, "url": url,
         "note": note, "origin": "seed", "is_active": True}
        for cve, campaign, source, url, note in SEED
        if cve not in present
    ]
    if missing:
        db.execute(
            insert(TelecomIntelEntry).values(missing).on_conflict_do_nothing(
                index_elements=["cve_id"]
            )
        )
        db.commit()
    return len(missing)


def campaign_hits(db: Session, cve_ids: list[str]) -> list[TelecomIntelEntry]:
    unique = sorted({c.strip().upper() for c in cve_ids if c and c.strip()})
    if not unique:
        return []
    return (
        db.query(TelecomIntelEntry)
        .filter(TelecomIntelEntry.cve_id.in_(unique), TelecomIntelEntry.is_active.is_(True))
        .order_by(TelecomIntelEntry.cve_id)
        .all()
    )


def import_csv(db: Session, content: bytes | str) -> int:
    """Loads entries from a CSV with a CVE column and optional campaign / source / url / note
    columns. An existing CVE is updated. Returns how many CVEs were written."""
    text = content.decode("utf-8-sig", errors="replace") if isinstance(content, bytes) else content
    reader = csv.DictReader(io.StringIO(text))
    norm = {re.sub(r"[^a-z0-9]", "", (h or "").lower()): h for h in (reader.fieldnames or [])}

    def col(*names: str) -> str | None:
        return next((norm[n] for n in names if n in norm), None)

    cve_col = col("cve", "cveid", "cves")
    if cve_col is None:
        raise ValueError("No CVE column found (expected a header such as 'CVE').")
    fields = {
        "campaign": col("campaign", "actor", "adversary", "threatactor"),
        "source": col("source", "reference", "advisory", "bulletin"),
        "url": col("url", "link"),
        "note": col("note", "notes", "description", "comment"),
    }
    rows: dict[str, dict] = {}
    for row in reader:
        for match in _CVE_RE.finditer(str(row.get(cve_col) or "")):
            cve = match.group(0).upper()
            rows[cve] = {
                "cve_id": cve,
                **{k: (str(row.get(c) or "").strip() or None) if c else None
                   for k, c in fields.items()},
                "origin": "import",
                "is_active": True,
            }
    if not rows:
        raise ValueError("The file contained no CVE identifiers.")
    stmt = insert(TelecomIntelEntry).values(list(rows.values()))
    stmt = stmt.on_conflict_do_update(
        index_elements=["cve_id"],
        set_={k: getattr(stmt.excluded, k) for k in ("campaign", "source", "url", "note",
                                                     "origin", "is_active")},
    )
    db.execute(stmt)
    db.commit()
    return len(rows)


@dataclass(frozen=True)
class WeaknessPattern:
    id: str
    label: str
    why: str
    regex: re.Pattern


def _p(id: str, label: str, why: str, pattern: str) -> WeaknessPattern:
    return WeaknessPattern(id, label, why, re.compile(pattern, re.IGNORECASE))


# Matched against the scanner's finding name. Deliberately narrow: each pattern is a weakness
# that gives access by itself, not a hardening recommendation.
WEAKNESS_PATTERNS: tuple[WeaknessPattern, ...] = (
    _p("default_credentials", "Default or blank credentials",
       "Logs straight in - the first thing tried against a network element.",
       r"default (credential|password|account|login)|blank password|no password|"
       r"well[- ]known (credential|password)|factory (password|credential)"),
    _p("snmp_default", "SNMP default community",
       "Reads (or writes) device configuration with 'public' / 'private'.",
       r"snmp.*(default community|community name|public|private)|"
       r"(default|guessable).*snmp"),
    _p("cleartext_admin", "Cleartext management (Telnet / rsh / FTP)",
       "Administrator credentials cross the network unencrypted.",
       r"\btelnet\b.*(unencrypted|cleartext|clear text|server detect|enabled)|"
       r"unencrypted telnet|\brsh\b|\brlogin\b|\brexec\b|ftp.*clear ?text"),
    _p("signalling_exposed", "Signalling interface exposed",
       "SS7 / Diameter / GTP reachable where it should not be - the path used for location "
       "tracking, interception and fraud.",
       r"\b(ss7|sigtran|m3ua|sccp|diameter|gtp(-?[cu])?|sctp)\b.*(expos|open|unauthenticated|"
       r"detect|accessible|unfiltered)|\b(map|camel)\b.*(unauthenticated|expos)"),
    _p("mgmt_exposed", "Management interface exposed",
       "Admin console, TR-069 or out-of-band controller reachable from a wider network.",
       r"(tr-?069|cwmp|ipmi|ilo|idrac|bmc|netconf|web (admin|management)|admin(istration)? "
       r"(console|interface|panel)).*(expos|unauthenticated|accessible|detect|default)|"
       r"ipmi.*(cipher (suite )?zero|authentication bypass)"),
    _p("smart_install", "Cisco Smart Install enabled",
       "Lets an unauthenticated attacker replace the device configuration or image.",
       r"smart install"),
    _p("unsupported", "Unsupported / end-of-life software",
       "No vendor fix will ever be issued; every future flaw stays open.",
       r"unsupported (version|operating system|software|os)|end[- ]of[- ]life|\bEOL\b|"
       r"no longer supported|seol"),
)


def weakness_hits(vulnerability_name: str | None) -> list[WeaknessPattern]:
    name = vulnerability_name or ""
    return [p for p in WEAKNESS_PATTERNS if p.regex.search(name)]
