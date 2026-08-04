import uuid

from pydantic import BaseModel, ConfigDict, field_validator

FIELD_TYPES = {"text", "select", "multiselect", "number", "date"}


class VulnFieldDefinitionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    field_key: str
    label: str
    field_type: str
    options: list[str]
    is_required: bool
    is_system: bool
    # scan | inventory | workflow | legacy - where this field's value comes from. The UI
    # groups by it, and scan fields are shown as read-only names.
    source: str
    sort_order: int


class VulnFieldDefinitionCreate(BaseModel):
    field_key: str
    label: str
    field_type: str
    options: list[str] = []
    is_required: bool = False
    sort_order: int = 0

    @field_validator("field_type")
    @classmethod
    def _validate_field_type(cls, value: str) -> str:
        if value not in FIELD_TYPES:
            raise ValueError(f"field_type must be one of {sorted(FIELD_TYPES)}")
        return value


class VulnFieldDefinitionUpdate(BaseModel):
    """Deliberately excludes field_key/field_type/is_system - those are structurally
    uneditable through the API, not just runtime-checked. See app/models/template.py."""

    label: str | None = None
    options: list[str] | None = None
    is_required: bool | None = None
    sort_order: int | None = None
