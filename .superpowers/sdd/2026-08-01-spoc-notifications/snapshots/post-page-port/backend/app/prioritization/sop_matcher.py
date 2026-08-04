"""Matches a vulnerability against the admin-defined SOP rule book.

Rules are evaluated in `priority` order (ascending); the first active match wins and the
group is never sent to the AI scorer - see app/prioritization/pipeline.py.
"""

from sqlalchemy.orm import Session

from app.models.sop_rule import SopRule


def _rule_matches(rule: SopRule, *, vulnerability_name: str, software_product: str | None,
                   cve_list: list[str], plugin_ids: set[str]) -> bool:
    if rule.match_type == "cve":
        return rule.match_value.strip().upper() in {c.upper() for c in cve_list}
    if rule.match_type == "plugin_id":
        return rule.match_value.strip() in plugin_ids
    if rule.match_type == "vulnerability_name_contains":
        return rule.match_value.strip().lower() in vulnerability_name.lower()
    if rule.match_type == "cpe_product":
        return (
            software_product is not None
            and rule.match_value.strip().lower() == software_product.lower()
        )
    return False


def find_matching_sop_rule(
    db: Session,
    *,
    vulnerability_name: str,
    software_product: str | None,
    cve_list: list[str],
    plugin_ids: set[str],
) -> SopRule | None:
    rules = (
        db.query(SopRule)
        .filter(SopRule.is_active.is_(True))
        .order_by(SopRule.priority.asc(), SopRule.created_at.asc())
        .all()
    )
    for rule in rules:
        if _rule_matches(
            rule,
            vulnerability_name=vulnerability_name,
            software_product=software_product,
            cve_list=cve_list,
            plugin_ids=plugin_ids,
        ):
            return rule
    return None
