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


class NodeTypeCriticalityOut(BaseModel):
    weights: dict[str, int]


class NodeTypeCriticalityUpdate(BaseModel):
    weights: dict[str, int]
