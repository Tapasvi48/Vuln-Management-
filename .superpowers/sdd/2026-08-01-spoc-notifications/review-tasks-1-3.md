# Review package: task-0-head -> task-3-head

## Changed files
```
Files backend/alembic/versions/0011_solution_status_collapse.py and backend/alembic/versions/0011_solution_status_collapse.py differ
Files backend/app/api/routes/dashboard.py and backend/app/api/routes/dashboard.py differ
Files backend/app/api/routes/vulnerability_groups.py and backend/app/api/routes/vulnerability_groups.py differ
Files backend/app/models/solution_status.py and backend/app/models/solution_status.py differ
Files backend/app/models/template.py and backend/app/models/template.py differ
Files backend/app/models/vulnerability_group.py and backend/app/models/vulnerability_group.py differ
Files backend/app/schemas/vulnerability_groups.py and backend/app/schemas/vulnerability_groups.py differ
Files backend/tests/test_solution_status.py and backend/tests/test_solution_status.py differ
Files backend/tests/test_vulnerability_group_model.py and backend/tests/test_vulnerability_group_model.py differ
Files backend/tests/test_vulnerability_routes.py and backend/tests/test_vulnerability_routes.py differ
```

## Full diff (10 lines of context)
```diff
diff -ruN -U10 a/backend/alembic/versions/0011_solution_status_collapse.py b/backend/alembic/versions/0011_solution_status_collapse.py
--- a/backend/alembic/versions/0011_solution_status_collapse.py	1970-01-01 05:30:00.000000000 +0530
+++ b/backend/alembic/versions/0011_solution_status_collapse.py	2026-08-01 11:09:20.176705700 +0530
@@ -0,0 +1,115 @@
+"""Collapse status + solution_status into one three-value field
+
+`vulnerability_group` carried two overlapping status axes: `status`
+(open|remediated|risk_accepted) and `solution_status`
+(solution_available|solution_not_available|no_response). Users think in one axis - is a fix
+available, is one not available, or is this done - so `status` is dropped and
+`solution_status` becomes solution_available|solution_not_available|resolved.
+
+The data step runs in Python through app.models.solution_status.collapse_solution_status
+rather than as a CASE expression, so the mapping lives in exactly one place and stays
+unit-tested. Row counts here are POC-scale; a chunked UPDATE is not warranted.
+
+Downgrade is lossy and says so: `resolved` cannot be split back into
+"remediated" versus "was already resolved", so every resolved row returns as remediated,
+and risk_accepted is gone for good.
+
+Revision ID: 0011
+Revises: 0010
+"""
+
+import sqlalchemy as sa
+from alembic import op
+
+from app.models.solution_status import (
+    DEFAULT_SOLUTION_STATUS,
+    RESOLVED,
+    collapse_solution_status,
+)
+
+revision = "0011"
+down_revision = "0010"
+branch_labels = None
+depends_on = None
+
+
+def upgrade() -> None:
+    bind = op.get_bind()
+
+    rows = bind.execute(
+        sa.text("SELECT id, status, solution_status FROM vulnerability_group")
+    ).fetchall()
+
+    updates = [
+        {"row_id": row.id, "value": collapse_solution_status(row.status, row.solution_status)}
+        for row in rows
+    ]
+    if updates:
+        bind.execute(
+            sa.text(
+                "UPDATE vulnerability_group SET solution_status = :value WHERE id = :row_id"
+            ),
+            updates,
+        )
+
+    op.alter_column(
+        "vulnerability_group",
+        "solution_status",
+        existing_type=sa.String(32),
+        server_default=DEFAULT_SOLUTION_STATUS,
+        existing_nullable=False,
+    )
+    op.drop_column("vulnerability_group", "status")
+
+    # The template must stop advertising a field that no longer exists, and offer the new
+    # option list for the one that remains.
+    bind.execute(sa.text("DELETE FROM vuln_field_definition WHERE field_key = 'status'"))
+    bind.execute(
+        sa.text(
+            "UPDATE vuln_field_definition SET options = :options "
+            "WHERE field_key = 'solution_status'"
+        ),
+        {"options": '["solution_available", "solution_not_available", "resolved"]'},
+    )
+
+
+def downgrade() -> None:
+    bind = op.get_bind()
+
+    op.add_column(
+        "vulnerability_group",
+        sa.Column("status", sa.String(24), nullable=False, server_default="open"),
+    )
+    op.create_index(
+        "ix_vulnerability_group_status", "vulnerability_group", ["status"]
+    )
+
+    # Lossy: resolved -> remediated. risk_accepted is not recoverable.
+    bind.execute(
+        sa.text("UPDATE vulnerability_group SET status = 'remediated' WHERE solution_status = :r"),
+        {"r": RESOLVED},
+    )
+    bind.execute(
+        sa.text(
+            "UPDATE vulnerability_group SET solution_status = 'no_response' "
+            "WHERE solution_status = :r"
+        ),
+        {"r": RESOLVED},
+    )
+
+    op.alter_column(
+        "vulnerability_group",
+        "solution_status",
+        existing_type=sa.String(32),
+        server_default="no_response",
+        existing_nullable=False,
+    )
+    bind.execute(
+        sa.text(
+            "INSERT INTO vuln_field_definition "
+            "(id, field_key, label, field_type, source, options, is_required, is_system, "
+            "sort_order) VALUES (gen_random_uuid(), 'status', 'Status', 'select', 'workflow', "
+            "'[\"open\", \"remediated\", \"risk_accepted\"]', false, true, 0) "
+            "ON CONFLICT (field_key) DO NOTHING"
+        )
+    )
diff -ruN -U10 a/backend/app/api/routes/dashboard.py b/backend/app/api/routes/dashboard.py
--- a/backend/app/api/routes/dashboard.py	2026-08-01 01:36:15.408013000 +0530
+++ b/backend/app/api/routes/dashboard.py	2026-08-01 11:09:18.624003400 +0530
@@ -19,21 +19,20 @@
 router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])
 
 # Named columns admins can group/split by. Anything else is treated as a custom template
 # field stored in vulnerability_group.custom_fields (JSONB).
 _NAMED_FIELDS = {
     "owner": VulnerabilityGroup.owner,
     "oem_vendor": VulnerabilityGroup.oem_vendor,
     "node_type": VulnerabilityGroup.node_type,
     "lob": VulnerabilityGroup.lob,
     "solution_status": VulnerabilityGroup.solution_status,
-    "status": VulnerabilityGroup.status,
     "priority_bucket": VulnerabilityGroup.priority_bucket,
     "max_severity": VulnerabilityGroup.max_severity,
 }
 
 
 # Fields whose authoritative source is the uploaded inventory spreadsheet, not the scan.
 #
 # oem_vendor is the case that matters: the VulnerabilityGroup.oem_vendor *column* is filled by
 # app/ingestion/pipeline.py from extract_software_identity(), i.e. it is a vendor guessed out
 # of the scan's CPE string. The OEM an analyst actually reports on is a template field mapped
@@ -134,24 +133,24 @@
     )
 
 
 @router.get("/breakdown", response_model=DashboardBreakdown)
 def get_breakdown(
     group_by: str,
     lob: str | None = None,
     status_dimension: str = "solution_status",
     db: Session = Depends(get_db),
 ) -> DashboardBreakdown:
-    """Vulnerability status split by a template field (person/OEM/etc.) within a LOB (#6).
+    """Solution-status split by a template field (person/OEM/etc.) within a LOB (#6).
 
     Returns one row per value of `group_by`, each carrying counts split by
-    `status_dimension` (solution_status by default; also status / priority_bucket / etc.).
+    `status_dimension` (solution_status by default; also priority_bucket / etc.).
     """
     if status_dimension not in _NAMED_FIELDS:
         raise HTTPException(
             status_code=400,
             detail=f"status_dimension must be one of {sorted(_NAMED_FIELDS)}",
         )
 
     group_expr = _field_expr(group_by)
     status_expr = _field_expr(status_dimension)
 
diff -ruN -U10 a/backend/app/api/routes/vulnerability_groups.py b/backend/app/api/routes/vulnerability_groups.py
--- a/backend/app/api/routes/vulnerability_groups.py	2026-08-01 01:36:15.380260200 +0530
+++ b/backend/app/api/routes/vulnerability_groups.py	2026-08-01 11:09:18.632259600 +0530
@@ -95,38 +95,35 @@
 @router.get("", response_model=VulnerabilityGroupListResponse)
 def list_vulnerability_groups(
     db: Session = Depends(get_db),
     limit: int = Query(default=100, le=500),
     offset: int = Query(default=0, ge=0),
     severity: str | None = None,
     owner: str | None = None,
     lob: str | None = None,
     node_type: str | None = None,
     priority_bucket: str | None = None,
-    status: str | None = None,
     solution_status: str | None = None,
     tag: list[str] | None = Query(default=None),
     search: str | None = None,
 ) -> VulnerabilityGroupListResponse:
     query = db.query(VulnerabilityGroup)
     if severity:
         query = query.filter(VulnerabilityGroup.max_severity == severity)
     if owner:
         query = query.filter(VulnerabilityGroup.owner == owner)
     if lob:
         query = query.filter(VulnerabilityGroup.lob == lob)
     if node_type:
         query = query.filter(VulnerabilityGroup.node_type == node_type)
     if priority_bucket:
         query = query.filter(VulnerabilityGroup.priority_bucket == priority_bucket)
-    if status:
-        query = query.filter(VulnerabilityGroup.status == status)
     if solution_status:
         query = query.filter(VulnerabilityGroup.solution_status == solution_status)
     if tag:
         for t in tag:
             query = query.filter(VulnerabilityGroup.tags.any(t))
     if search:
         query = query.filter(VulnerabilityGroup.vulnerability_name.ilike(f"%{search}%"))
 
     total = query.count()
 
@@ -246,21 +243,21 @@
     db.refresh(log)
     return NotificationLogOut.model_validate(log)
 
 
 @router.post("/reprioritize", response_model=ReprioritizeStatus)
 def reprioritize_all(
     background_tasks: BackgroundTasks, db: Session = Depends(get_db)
 ) -> ReprioritizeStatus:
     """Re-scores every existing group's priority in the background - see
     app/prioritization/pipeline.py::run_reprioritize_all. Does not touch group identity
-    (dedup_key) or admin-set status/solution_status, unlike the dedup-fields "Rebuild groups"
+    (dedup_key) or admin-set solution_status, unlike the dedup-fields "Rebuild groups"
     action.
     """
     current = get_reprioritize_progress(db)
     if current is not None and current.get("status") == "running":
         raise HTTPException(status_code=409, detail="A reprioritize run is already in progress")
 
     background_tasks.add_task(run_reprioritize_all, SessionLocal)
     return ReprioritizeStatus(status="running")
 
 
diff -ruN -U10 a/backend/app/models/solution_status.py b/backend/app/models/solution_status.py
--- a/backend/app/models/solution_status.py	1970-01-01 05:30:00.000000000 +0530
+++ b/backend/app/models/solution_status.py	2026-08-01 11:09:18.323247300 +0530
@@ -0,0 +1,44 @@
+"""The single status axis a unique vulnerability carries.
+
+This replaces the old pair of fields (`status` = open|remediated|risk_accepted and
+`solution_status` = solution_available|solution_not_available|no_response), which
+overlapped and left users guessing which one meant "done".
+
+`collapse_solution_status` is the one place the old-to-new mapping is written. Migration
+0011 imports and calls it row by row rather than re-expressing the same rules in SQL - two
+copies of this mapping would eventually disagree.
+
+Note what is deliberately lost: "no fix exists" and "nobody replied yet" both land on
+solution_not_available. Whether a SPOC was actually asked is answered by notification_batch
+history, not by this field.
+"""
+
+SOLUTION_AVAILABLE = "solution_available"
+SOLUTION_NOT_AVAILABLE = "solution_not_available"
+RESOLVED = "resolved"
+
+SOLUTION_STATUS_VALUES: tuple[str, ...] = (
+    SOLUTION_AVAILABLE,
+    SOLUTION_NOT_AVAILABLE,
+    RESOLVED,
+)
+
+DEFAULT_SOLUTION_STATUS = SOLUTION_NOT_AVAILABLE
+
+# Legacy vulnerability_group.status values, pre-0011.
+_LEGACY_STATUS_REMEDIATED = "remediated"
+
+
+def collapse_solution_status(status: str | None, solution_status: str | None) -> str:
+    """Map a pre-0011 (status, solution_status) pair onto the single new value.
+
+    `status='remediated'` wins outright: the work is done, whatever the owner last said
+    about fix availability. Everything else keeps its solution_status when that value
+    survived the collapse, and falls back to solution_not_available otherwise - which
+    absorbs the retired `no_response` as well as any junk left by older code.
+    """
+    if status == _LEGACY_STATUS_REMEDIATED:
+        return RESOLVED
+    if solution_status in SOLUTION_STATUS_VALUES:
+        return solution_status
+    return DEFAULT_SOLUTION_STATUS
diff -ruN -U10 a/backend/app/models/template.py b/backend/app/models/template.py
--- a/backend/app/models/template.py	2026-08-01 01:36:15.100917100 +0530
+++ b/backend/app/models/template.py	2026-08-01 11:09:18.338066100 +0530
@@ -1,21 +1,21 @@
 import uuid
 from datetime import datetime
 
 from sqlalchemy import Boolean, DateTime, Integer, String, func
 from sqlalchemy.dialects.postgresql import JSONB, UUID
 from sqlalchemy.orm import Mapped, mapped_column
 
 from app.db.base import Base
 
 # System field keys seeded on migration - see 0002_template_dedup_prioritization.py.
-SYSTEM_FIELD_KEYS = {"node_type", "lob", "owner", "status", "solution_status"}
+SYSTEM_FIELD_KEYS = {"node_type", "lob", "owner", "solution_status"}
 
 # Where a field's value comes from. This is the distinction that makes the template
 # trustworthy: the same word can mean two different facts depending on origin (OEM is the
 # clearest case - see SOURCE_SCAN below).
 SOURCE_SCAN = "scan"  # parsed from the scanner export; column names are FIXED
 SOURCE_INVENTORY = "inventory"  # mapped from the uploaded inventory, remapped every upload
 SOURCE_WORKFLOW = "workflow"  # set inside the platform (status, owner assignment)
 SOURCE_LEGACY = "legacy"  # pre-existing field predating the canonical template
 FIELD_SOURCES = (SOURCE_SCAN, SOURCE_INVENTORY, SOURCE_WORKFLOW, SOURCE_LEGACY)
 
@@ -54,29 +54,28 @@
     ("node_type", "Node Type/NE Type", "text"),
     ("msp", "MSP", "text"),
     ("hardware_make_oem", "Hardware Make/OEM", "text"),
     ("oem_application", "OEM (Application)", "text"),
 ]
 
 # Platform-managed workflow state - neither scanned nor imported.
 DEFAULT_WORKFLOW_FIELDS: list[tuple[str, str, str]] = [
     ("lob", "Line of Business", "text"),
     ("owner", "Owner", "text"),
-    ("status", "Status", "select"),
     ("solution_status", "Solution Status", "select"),
 ]
 
 
 class VulnFieldDefinition(Base):
     """Admin-editable template describing which fields a vulnerability record carries.
 
-    node_type/lob/owner/status/solution_status are system fields (is_system=True): their
+    node_type/lob/owner/solution_status are system fields (is_system=True): their
     `options` are editable but the field itself can't be deleted or renamed, since dedup
     and the API schema depend on the key. Anything else is a free-form custom field stored
     in vulnerability_group.custom_fields under its field_key.
     """
 
     __tablename__ = "vuln_field_definition"
 
     id: Mapped[uuid.UUID] = mapped_column(
         UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
     )
diff -ruN -U10 a/backend/app/models/vulnerability_group.py b/backend/app/models/vulnerability_group.py
--- a/backend/app/models/vulnerability_group.py	2026-08-01 01:36:14.981073600 +0530
+++ b/backend/app/models/vulnerability_group.py	2026-08-01 11:09:18.441679300 +0530
@@ -1,22 +1,22 @@
 import uuid
 from datetime import datetime
 
 from sqlalchemy import ARRAY, DateTime, Float, ForeignKey, Integer, String, Text, func
 from sqlalchemy.dialects.postgresql import JSONB, UUID
 from sqlalchemy.orm import Mapped, mapped_column, relationship
 
 from app.db.base import Base
+from app.models.solution_status import DEFAULT_SOLUTION_STATUS
 
-# status: open|remediated|risk_accepted (finding lifecycle)
-# solution_status: solution_available|solution_not_available|no_response (owner reply, set
-#   manually for now - see plan re: email intentionally deferred)
+# solution_status: solution_available|solution_not_available|resolved - see
+#   app/models/solution_status.py. Set manually in the UI; owner replies are not parsed.
 # priority_source: sop|public_exploit|ai_reasoning|heuristic|unscored - see
 #   app/prioritization/pipeline.py for the tier hierarchy.
 
 
 class VulnerabilityGroup(Base):
     """The deduplicated vulnerability record shown in the UI: one node_type + LOB + owner.
 
     dedup_key is exactly node_type+vulnerability_name+OEM (normalized), shared across LOBs so
     prioritization is computed once per dedup_key and copied onto every group that shares it.
     software_product/software_version are informational only (not part of identity).
@@ -68,22 +68,23 @@
     # app/prioritization/pipeline.py::Signals.exploit_sources.
     exploit_sources: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
     # source -> [url, ...] to the actual exploit/module entries backing exploit_sources -
     # see app/prioritization/exploit_intel.py::CveIntel.exploit_links.
     exploit_links: Mapped[dict] = mapped_column(JSONB, default=dict)
     tags: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
     sop_rule_id: Mapped[uuid.UUID | None] = mapped_column(
         UUID(as_uuid=True), ForeignKey("sop_rule.id"), nullable=True
     )
 
-    status: Mapped[str] = mapped_column(String(24), default="open", index=True)
-    solution_status: Mapped[str] = mapped_column(String(32), default="no_response", index=True)
+    solution_status: Mapped[str] = mapped_column(
+        String(32), default=DEFAULT_SOLUTION_STATUS, index=True
+    )
 
     custom_fields: Mapped[dict] = mapped_column(JSONB, default=dict)
     host_count: Mapped[int] = mapped_column(Integer, default=0)
 
     first_seen_at: Mapped[datetime] = mapped_column(
         DateTime(timezone=True), server_default=func.now()
     )
     last_seen_at: Mapped[datetime] = mapped_column(
         DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
     )
diff -ruN -U10 a/backend/app/schemas/vulnerability_groups.py b/backend/app/schemas/vulnerability_groups.py
--- a/backend/app/schemas/vulnerability_groups.py	2026-08-01 01:36:15.118506200 +0530
+++ b/backend/app/schemas/vulnerability_groups.py	2026-08-01 11:09:18.471784100 +0530
@@ -1,17 +1,16 @@
 import uuid
 from datetime import datetime
 
 from pydantic import BaseModel, ConfigDict, field_validator
 
-STATUS_VALUES = {"open", "remediated", "risk_accepted"}
-SOLUTION_STATUS_VALUES = {"solution_available", "solution_not_available", "no_response"}
+from app.models.solution_status import SOLUTION_STATUS_VALUES
 
 
 class VulnerabilityGroupOut(BaseModel):
     model_config = ConfigDict(from_attributes=True)
 
     id: uuid.UUID
     dedup_key: str
     group_key: str
     node_type: str
     vulnerability_name: str
@@ -31,21 +30,20 @@
     # contributions behind it. Always populated after a prioritization run, unlike
     # ai_risk_score which is null whenever the model was not consulted.
     risk_score: float | None = None
     score_breakdown: dict = {}
     priority_bucket: str | None
     priority_source: str
     priority_rationale: str | None
     exploit_sources: list[str]
     exploit_links: dict[str, list[str]]
     tags: list[str]
-    status: str
     solution_status: str
     custom_fields: dict
     host_count: int
     first_seen_at: datetime
     last_seen_at: datetime
     has_conflicting_status: bool = False
     # True when at least one host carrying this group was NOT matched by any inventory
     # import - computed at read time (never persisted) so it stays fresh as inventories
     # come and go. Always False until the first inventory mapping has been applied.
     not_in_inventory: bool = False
@@ -118,26 +116,20 @@
     node_type: str
     max_severity: str | None = None
     criticality_weight: int | None = None
     # Populated only when ReprioritizeBatchRequest.rank was true.
     ai_rank: int | None = None
     ai_rank_rationale: str | None = None
     rank_source: str | None = None  # "ai" | "heuristic"
 
 
 class VulnerabilityGroupUpdate(BaseModel):
-    status: str | None = None
-    solution_status: str | None = None
+    model_config = ConfigDict(extra="forbid")
 
-    @field_validator("status")
-    @classmethod
-    def _validate_status(cls, value: str | None) -> str | None:
-        if value is not None and value not in STATUS_VALUES:
-            raise ValueError(f"status must be one of {sorted(STATUS_VALUES)}")
-        return value
+    solution_status: str | None = None
 
     @field_validator("solution_status")
     @classmethod
     def _validate_solution_status(cls, value: str | None) -> str | None:
         if value is not None and value not in SOLUTION_STATUS_VALUES:
-            raise ValueError(f"solution_status must be one of {sorted(SOLUTION_STATUS_VALUES)}")
+            raise ValueError(f"solution_status must be one of {SOLUTION_STATUS_VALUES}")
         return value
diff -ruN -U10 a/backend/tests/test_solution_status.py b/backend/tests/test_solution_status.py
--- a/backend/tests/test_solution_status.py	1970-01-01 05:30:00.000000000 +0530
+++ b/backend/tests/test_solution_status.py	2026-08-01 11:09:21.497899500 +0530
@@ -0,0 +1,46 @@
+import pytest
+
+from app.models.solution_status import (
+    RESOLVED,
+    SOLUTION_AVAILABLE,
+    SOLUTION_NOT_AVAILABLE,
+    SOLUTION_STATUS_VALUES,
+    collapse_solution_status,
+)
+
+
+def test_values_are_exactly_three():
+    assert SOLUTION_STATUS_VALUES == (
+        SOLUTION_AVAILABLE,
+        SOLUTION_NOT_AVAILABLE,
+        RESOLVED,
+    )
+
+
+def test_remediated_becomes_resolved():
+    assert collapse_solution_status("remediated", "solution_available") == RESOLVED
+
+
+def test_remediated_wins_over_any_solution_status():
+    assert collapse_solution_status("remediated", "no_response") == RESOLVED
+
+
+def test_no_response_becomes_not_available():
+    assert collapse_solution_status("open", "no_response") == SOLUTION_NOT_AVAILABLE
+
+
+def test_risk_accepted_becomes_not_available():
+    assert collapse_solution_status("risk_accepted", "no_response") == SOLUTION_NOT_AVAILABLE
+
+
+def test_solution_available_survives():
+    assert collapse_solution_status("open", "solution_available") == SOLUTION_AVAILABLE
+
+
+def test_already_resolved_survives():
+    assert collapse_solution_status("open", "resolved") == RESOLVED
+
+
+@pytest.mark.parametrize("junk", [None, "", "wat", "closed"])
+def test_unknown_values_fall_back_to_not_available(junk):
+    assert collapse_solution_status(junk, junk) == SOLUTION_NOT_AVAILABLE
diff -ruN -U10 a/backend/tests/test_vulnerability_group_model.py b/backend/tests/test_vulnerability_group_model.py
--- a/backend/tests/test_vulnerability_group_model.py	1970-01-01 05:30:00.000000000 +0530
+++ b/backend/tests/test_vulnerability_group_model.py	2026-08-01 11:09:21.505544800 +0530
@@ -0,0 +1,26 @@
+from sqlalchemy import inspect
+
+from app.models.solution_status import SOLUTION_NOT_AVAILABLE
+from app.models.template import SYSTEM_FIELD_KEYS
+from app.models.vulnerability_group import VulnerabilityGroup
+
+
+def test_status_column_is_gone():
+    columns = {c.key for c in inspect(VulnerabilityGroup).columns}
+    assert "status" not in columns
+    assert "solution_status" in columns
+
+
+def test_status_is_no_longer_a_system_field():
+    assert "status" not in SYSTEM_FIELD_KEYS
+    assert "solution_status" in SYSTEM_FIELD_KEYS
+
+
+def test_new_group_defaults_to_not_available(db):
+    group = VulnerabilityGroup(
+        dedup_key="k", group_key="k::LOB", node_type="router",
+        vulnerability_name="v", lob="LOB", max_severity="high",
+    )
+    db.add(group)
+    db.flush()
+    assert group.solution_status == SOLUTION_NOT_AVAILABLE
diff -ruN -U10 a/backend/tests/test_vulnerability_routes.py b/backend/tests/test_vulnerability_routes.py
--- a/backend/tests/test_vulnerability_routes.py	1970-01-01 05:30:00.000000000 +0530
+++ b/backend/tests/test_vulnerability_routes.py	2026-08-01 11:09:21.595058000 +0530
@@ -0,0 +1,56 @@
+import pytest
+
+from app.models.solution_status import RESOLVED, SOLUTION_AVAILABLE
+from app.models.vulnerability_group import VulnerabilityGroup
+
+
+@pytest.fixture()
+def group(db):
+    g = VulnerabilityGroup(
+        dedup_key="dk", group_key="dk::Banking", node_type="router",
+        vulnerability_name="OpenSSL CVE-2024-1", lob="Banking", max_severity="critical",
+    )
+    db.add(g)
+    db.flush()
+    return g
+
+
+def test_list_does_not_expose_status(client, group):
+    body = client.get("/api/vulnerability-groups").json()
+    assert body["items"], "expected the seeded group in the list"
+    assert "status" not in body["items"][0]
+    assert "solution_status" in body["items"][0]
+
+
+def test_filter_by_solution_status(client, group):
+    hits = client.get(
+        "/api/vulnerability-groups", params={"solution_status": SOLUTION_AVAILABLE}
+    ).json()
+    assert hits["total"] == 0
+
+    hits = client.get(
+        "/api/vulnerability-groups", params={"solution_status": "solution_not_available"}
+    ).json()
+    assert hits["total"] == 1
+
+
+def test_patch_solution_status(client, group):
+    response = client.patch(
+        f"/api/vulnerability-groups/{group.id}", json={"solution_status": RESOLVED}
+    )
+    assert response.status_code == 200
+    assert response.json()["solution_status"] == RESOLVED
+
+
+def test_patch_rejects_an_unknown_solution_status(client, group):
+    response = client.patch(
+        f"/api/vulnerability-groups/{group.id}", json={"solution_status": "remediated"}
+    )
+    assert response.status_code == 422
+
+
+def test_patch_rejects_the_removed_status_field(client, group):
+    response = client.patch(
+        f"/api/vulnerability-groups/{group.id}", json={"status": "remediated"}
+    )
+    assert response.status_code == 422
```
