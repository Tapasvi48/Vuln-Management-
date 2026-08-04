"""Streaming parser for .nessus (XML) scan files.

Scan files are untrusted input (they arrive via file upload), so this uses
defusedxml rather than stdlib xml.etree directly - it forbids DTDs, entity
expansion, and external entity references, guarding against XXE/billion-laughs
style attacks embedded in a malicious or corrupted scan file.
"""

from collections.abc import Iterator
from dataclasses import dataclass
from xml.etree.ElementTree import Element

from defusedxml import ElementTree as ET


@dataclass
class ParsedHostFinding:
    host_ip: str | None
    host_fqdn: str | None
    netbios_name: str | None
    plugin_id: str
    plugin_name: str
    severity: int
    cvss_v2_score: float | None
    cvss_v3_score: float | None
    cve_list: list[str]
    description: str | None
    solution: str | None
    plugin_output: str | None
    raw_row: dict
    mac_address: str | None = None
    # Scanner-assigned host identifier (e.g. Tenable.sc "Host ID"), used as a host-identity
    # fallback when a row has no FQDN/NetBIOS/IP - see app/ingestion/pipeline.py::_host_key.
    host_id_ext: str | None = None
    vpr_score: float | None = None
    exploit_available: bool | None = None


def _text(el: Element, tag: str) -> str | None:
    child = el.find(tag)
    if child is None or child.text is None:
        return None
    stripped = child.text.strip()
    return stripped or None


def _float(el: Element, tag: str) -> float | None:
    val = _text(el, tag)
    if val is None:
        return None
    try:
        return float(val)
    except ValueError:
        return None


def parse_nessus_file(file_path: str) -> Iterator[ParsedHostFinding]:
    """Stream-parse a .nessus file, yielding one record per ReportItem.

    Uses iterparse + elem.clear() so memory stays bounded on large scans
    instead of loading the whole document tree at once.
    """
    for _, elem in ET.iterparse(file_path, events=("end",)):
        if elem.tag != "ReportHost":
            continue

        host_ip: str | None = None
        host_fqdn: str | None = None
        netbios_name: str | None = None
        mac_address: str | None = None

        props = elem.find("HostProperties")
        if props is not None:
            for tag_el in props.findall("tag"):
                name = tag_el.get("name")
                value = (tag_el.text or "").strip() or None
                if name == "host-ip":
                    host_ip = value or host_ip
                elif name == "host-fqdn":
                    host_fqdn = value or host_fqdn
                elif name == "netbios-name":
                    netbios_name = value or netbios_name
                elif name == "mac-address":
                    mac_address = value or mac_address

        # Fallback: the ReportHost name= attribute is what Nessus actually
        # targeted, used when HostProperties omits all three identity tags.
        if host_ip is None and host_fqdn is None and netbios_name is None:
            host_ip = elem.get("name")

        for item in elem.findall("ReportItem"):
            cve_list = [(c.text or "").strip() for c in item.findall("cve") if c.text]

            yield ParsedHostFinding(
                host_ip=host_ip,
                host_fqdn=host_fqdn,
                netbios_name=netbios_name,
                mac_address=mac_address,
                plugin_id=item.get("pluginID", ""),
                plugin_name=item.get("pluginName", ""),
                severity=int(item.get("severity") or "0"),
                cvss_v2_score=_float(item, "cvss_base_score"),
                cvss_v3_score=_float(item, "cvss3_base_score"),
                cve_list=cve_list,
                description=_text(item, "description"),
                solution=_text(item, "solution"),
                plugin_output=_text(item, "plugin_output"),
                raw_row={
                    "port": item.get("port"),
                    "protocol": item.get("protocol"),
                    "svc_name": item.get("svc_name"),
                    "plugin_family": item.get("pluginFamily"),
                    "risk_factor": _text(item, "risk_factor"),
                },
            )

        elem.clear()
