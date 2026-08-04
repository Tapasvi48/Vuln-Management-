import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models.sop_rule import SopRule
from app.schemas.sop_rules import SopRuleCreate, SopRuleOut, SopRuleUpdate

router = APIRouter(prefix="/api/sop-rules", tags=["sop-rules"])


@router.get("", response_model=list[SopRuleOut])
def list_sop_rules(db: Session = Depends(get_db)) -> list[SopRuleOut]:
    rules = db.query(SopRule).order_by(SopRule.priority.asc(), SopRule.created_at.asc()).all()
    return [SopRuleOut.model_validate(r) for r in rules]


@router.post("", response_model=SopRuleOut, status_code=201)
def create_sop_rule(payload: SopRuleCreate, db: Session = Depends(get_db)) -> SopRuleOut:
    rule = SopRule(**payload.model_dump())
    db.add(rule)
    db.commit()
    db.refresh(rule)
    return SopRuleOut.model_validate(rule)


@router.patch("/{rule_id}", response_model=SopRuleOut)
def update_sop_rule(
    rule_id: uuid.UUID, payload: SopRuleUpdate, db: Session = Depends(get_db)
) -> SopRuleOut:
    rule = db.get(SopRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="SOP rule not found")

    updates = payload.model_dump(exclude_unset=True)
    for key, value in updates.items():
        setattr(rule, key, value)

    db.commit()
    db.refresh(rule)
    return SopRuleOut.model_validate(rule)


@router.delete("/{rule_id}", status_code=204)
def delete_sop_rule(rule_id: uuid.UUID, db: Session = Depends(get_db)) -> None:
    rule = db.get(SopRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="SOP rule not found")

    db.delete(rule)
    db.commit()
