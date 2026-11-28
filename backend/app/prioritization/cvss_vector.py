"""Decodes a CVSS v3 vector into the plain facts an analyst reads it for.

The base score compresses these into one number; the vector is what answers "can this be
reached over the network, and does the attacker need an account first?". Shown beside the
score so the reason a CVE rates as it does is visible without leaving the page.
"""

_METRICS = {
    "AV": ("Attack vector", {"N": "Network", "A": "Adjacent network", "L": "Local", "P": "Physical"}),
    "AC": ("Attack complexity", {"L": "Low", "H": "High"}),
    "PR": ("Privileges required", {"N": "None", "L": "Low (any user)", "H": "High (admin)"}),
    "UI": ("User interaction", {"N": "None", "R": "Required"}),
    "S": ("Scope", {"U": "Unchanged", "C": "Changed (reaches other components)"}),
    "C": ("Confidentiality", {"N": "None", "L": "Low", "H": "High"}),
    "I": ("Integrity", {"N": "None", "L": "Low", "H": "High"}),
    "A": ("Availability", {"N": "None", "L": "Low", "H": "High"}),
}
_ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def decode_cvss_vector(vector: str | None) -> list[dict]:
    """[{key, label, value, code}] in standard order; [] when the vector is absent or not v3."""
    if not vector:
        return []
    parts = dict(p.split(":", 1) for p in vector.strip().split("/") if ":" in p)
    if not str(parts.get("CVSS", "")).startswith("3"):
        return []
    decoded = []
    for key in _ORDER:
        code = parts.get(key)
        label, values = _METRICS[key]
        if code in values:
            decoded.append({"key": key, "label": label, "value": values[code], "code": code})
    return decoded


def summarize(decoded: list[dict]) -> str | None:
    """One line for the most decision-relevant facts, e.g.
    "Remote, no login needed, no user action"."""
    if not decoded:
        return None
    by = {d["key"]: d["code"] for d in decoded}
    where = {"N": "Remote", "A": "Same network segment", "L": "Local access", "P": "Physical access"}
    login = {"N": "no login needed", "L": "needs a user account", "H": "needs admin rights"}
    action = {"N": "no user action", "R": "needs a user to act"}
    parts = [where.get(by.get("AV")), login.get(by.get("PR")), action.get(by.get("UI"))]
    if by.get("AC") == "H":
        parts.append("hard to pull off")
    return ", ".join(p for p in parts if p) or None
