from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, String, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class EpssCache(Base):
    """Local mirror of FIRST.org EPSS scores, keyed by CVE, refreshed on a TTL."""

    __tablename__ = "epss_cache"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    score: Mapped[float] = mapped_column(Float)
    percentile: Mapped[float] = mapped_column(Float)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class KevEntry(Base):
    """Local mirror of the CISA Known Exploited Vulnerabilities catalog, keyed by CVE."""

    __tablename__ = "kev_entry"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class ExploitRef(Base):
    """Bulk 'a public exploit/PoC exists' + VulnCheck KEV membership, keyed by CVE.

    Refreshed wholesale on a TTL from ExploitDB + Metasploit (keyless) and VulnCheck KEV
    (when an API token is configured). Only CVEs present in at least one source get a row -
    absence of a row means "no known public exploit / not in VulnCheck KEV".
    """

    __tablename__ = "exploit_ref"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    # e.g. ["exploitdb", "metasploit"] - which sources reference a working exploit/PoC.
    exploit_sources: Mapped[list] = mapped_column(JSONB, default=list)
    # Per-source URLs to the actual exploit entry, e.g.
    # {"exploitdb": ["https://www.exploit-db.com/exploits/12345"], "metasploit": [...]}.
    exploit_links: Mapped[dict] = mapped_column(JSONB, default=dict)
    in_vulncheck_kev: Mapped[bool] = mapped_column(Boolean, default=False)
    refreshed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class GreyNoiseCache(Base):
    """Per-CVE GreyNoise active-exploitation telemetry, cached on a TTL (key required)."""

    __tablename__ = "greynoise_cache"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    active_exploitation: Mapped[bool] = mapped_column(Boolean, default=False)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
