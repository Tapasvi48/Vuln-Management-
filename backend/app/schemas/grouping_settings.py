from pydantic import BaseModel


class DedupFieldsOut(BaseModel):
    dedup_fields: list[str]


class DedupFieldsUpdate(BaseModel):
    # Validated against the DB-backed set of valid fields (built-ins + custom template
    # fields) in the route handler, not here - Pydantic validators can't reach the DB. See
    # app/api/routes/grouping_settings.py.
    dedup_fields: list[str]


class RebuildGroupsResult(BaseModel):
    touched_dedup_keys: int


class PrioritizationTiersOut(BaseModel):
    sop: bool
    public_exploit: bool
    ai_reasoning: bool


# Criticality weights keyed by inventory field value: {field_key: {value: weight}}.
# field_key is "node_type" (a HostAsset column) or an inventory template field key stored in
# host_asset.custom_fields (e.g. hardware_make_oem). Weights are 1-10.
class CriticalityRulesOut(BaseModel):
    rules: dict[str, dict[str, int]]
    # What an unmatched value scores. The user-facing contract: "5, average, if not specified".
    default_weight: int = 5


class CriticalityRulesUpdate(BaseModel):
    rules: dict[str, dict[str, int]]


class CriticalityRuleValue(BaseModel):
    value: str
    host_count: int
    # Current weight for this value, or null when unset (scores default_weight).
    weight: int | None = None


class CriticalityFieldValues(BaseModel):
    field_key: str
    label: str
    values: list[CriticalityRuleValue]


class CriticalityValuesOut(BaseModel):
    fields: list[CriticalityFieldValues]
