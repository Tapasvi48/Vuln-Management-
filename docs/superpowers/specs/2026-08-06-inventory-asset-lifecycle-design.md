# Inventory Asset Lifecycle — Design

Date: 2026-08-06
Status: Approved (design), pending spec review
Scope: Inventory-driven asset creation + per-field provenance + delete cascade. Ticketing / contact-view / aging is a SEPARATE spec, out of scope here.

## Problem

Today inventory upload never creates assets. `HostAsset` rows are created only by scan
ingestion (`backend/app/ingestion/pipeline.py`). The inventory matcher
(`backend/app/ingestion/inventory_matcher.py`) only *matches* rows to already-existing scan
hosts and stamps `node_type/owner/lob/custom_fields` onto them; unmatched rows produce an
`InventoryRecord` but no asset.

Deleting an inventory import (`delete_inventory` in `backend/app/api/routes/inventory.py`)
removes the import + its `InventoryRecord` rows + the stored file, but intentionally leaves
hosts and the fields it stamped in place ("no per-field provenance" — see the current
docstring). Result: orphaned, mislabeled assets accumulate. (Observed: a DB with 138 host
rows, zero scans/imports/findings — all leftover orphans.)

Two things are wanted:

1. Inventory upload should CREATE assets, so uploading inventory produces visible assets.
2. Deleting an inventory should remove the assets/fields THAT import contributed, precisely.

## Desired behavior

- Inventory upload creates a `HostAsset` for every row that does not already match an existing
  host; matched rows are labeled, not duplicated.
- Field labeling is tracked per field with the owning import (per-field provenance). Latest
  writer owns the field.
- Deleting an inventory import:
  - Clears each field this import STILL owns (a field later overwritten by another import is
    left alone — that import owns it now).
  - Hard-deletes assets this import created that nothing else references (no scan finding, no
    other inventory record, no remaining provenance from another import).
  - Assets also referenced by a scan survive; with their inventory records/labels gone they
    fall into the existing "not found in inventory" view
    (`list_unmatched_scan_hosts`). Scan findings are never deleted.

Worked example (user-confirmed): asset X gets `node_type`+`owner` from import A, then custom
fields from import B. Deleting A clears only `node_type`+`owner`; B's custom fields stay.

## Data model

### `HostAsset.source_import_id` (new column)
- `UUID`, nullable, `ForeignKey("inventory_import.id", ondelete="SET NULL")`.
- Null = scan-created (or pre-existing). Set = the inventory import that created this asset.
- Used by delete to identify assets an import created, so scan-shared hosts are never
  hard-deleted.

### `host_field_provenance` (new table)
- `id UUID PK`
- `host_asset_id UUID FK -> host_asset.id ON DELETE CASCADE`
- `import_id UUID FK -> inventory_import.id ON DELETE CASCADE`
- `field_key VARCHAR` — logical field: `node_type`, `owner`, `lob`, or a custom field key.
- Unique constraint `(host_asset_id, field_key)` — exactly one owner per field. Latest write
  updates the owning `import_id`.

Rationale for a table over a marker-only or change-log approach: the marker-only option
(`source_import_id` alone) cannot express "clear only A's fields" when two imports label one
host; a full before/after change-log is overkill for POC. The single-owner provenance row is
the minimum that satisfies the per-field requirement. No previous-value restore is stored:
deleting an import clears the fields it currently owns to null/absent rather than restoring a
prior import's value (simpler; the earlier import's provenance row was already overwritten
when it lost ownership).

### Migration
- Next Alembic revision in sequence (verify head at implementation; live tree was at 0021, so
  expected 0022). Adds the column + table + FKs. No data backfill required (existing table was
  emptied during orphan cleanup).

## Ingestion change — `run_inventory_match`

For each spreadsheet row (`backend/app/ingestion/inventory_matcher.py`):

- Resolve the host identifier + which host field it is (`fqdn`/`ip`/`netbios`) — unchanged.
- Look up an existing host in the in-run index (built from all hosts, plus hosts created
  earlier in this same run so duplicate rows in one file dedupe).
- **Match found:** stamp mapped fields onto the host (as today), and upsert a
  `host_field_provenance` row per written field with `import_id = inv.id`.
- **No match (NEW):** create
  `HostAsset(host_key=identifier, host_<attr>=identifier, source_import_id=inv.id)`, add it to
  the in-run index, then stamp fields + write provenance rows exactly as the matched case.
- Still create the `InventoryRecord` per row (now `matched_host_asset_id` is always set, since
  unmatched rows create a host).
- After the loop, `regroup_lob(db, inv.lob_id)` as today (node_type feeds the dedup key).

Counting (decided): `matched_count` = rows matched to a pre-existing host; new
`created_count` column = rows that created a new host; `unmatched_count` = 0 under the new
model (every row now yields a host), kept for backward compatibility. `created_count` is added
in the same migration and surfaced in `InventoryImportOut`.

`_apply_fields` gains a provenance-write side effect (or a companion helper), writing one
`host_field_provenance` upsert per non-empty mapped field, plus `lob`.

## Delete cascade — `delete_inventory`

Order is important: provenance must be read before the cascade deletes it.

1. Load the import. 404 if missing (unchanged).
2. Collect this import's provenance rows -> the set of `(host_asset_id, field_key)` it owns,
   the set of touched host ids, and the set of affected `lob_id`s.
3. For each owned `(host, field_key)`: clear the field on the host — `node_type/owner/lob` set
   to `NULL`; a custom key popped from `custom_fields`.
4. `db.delete(inv)` then `db.flush()` — cascades its `InventoryRecord` rows and its
   `host_field_provenance` rows (both `ON DELETE CASCADE`).
5. For each touched host, hard-delete it iff ALL hold:
   - `host.source_import_id == inv.id` (this import created it), AND
   - no `RawFinding` references it, AND
   - no `InventoryRecord` references it, AND
   - no remaining `host_field_provenance` row references it (i.e., no other import still owns
     a field on it).
   Such a host has no findings, therefore no `VulnerabilityGroupInstance` rows, so the
   not-nullable group FK is never violated.
6. Shared-with-scan hosts are left in place; lacking any inventory record they now appear in
   `list_unmatched_scan_hosts` ("not found in inventory").
7. `regroup_lob` for each affected LOB (fields changed). Unlink the stored file
   (`Path(storage_path).unlink(missing_ok=True)`), as today.
8. Commit.

## Frontend (minor)

- `AssetsPage` already lists all hosts via `GET /api/hosts` -> inventory-created assets appear
  with no page change.
- Delete-inventory control (`deleteInventory` in `frontend/src/api/client.ts`): add a confirm
  dialog noting that assets this import created will be removed and scan-shared hosts revert to
  "not found in inventory".
- Optional (deferred): a source badge on the asset row (scan vs inventory) driven by
  `source_import_id`.

## Testing

Backend (pytest, mirror existing `backend/tests` patterns):

- Unmatched row creates a host with `source_import_id` set + provenance rows for its fields.
- Matched row labels an existing host and writes provenance without duplicating the host.
- Two imports label one host; deleting the first clears only its owned fields, leaves the
  second import's fields intact (the worked example).
- Deleting an import hard-deletes a purely-inventory host (no findings) it created.
- Deleting an import keeps a scan-shared host and it then appears in
  `list_unmatched_scan_hosts`.
- A field overwritten by a later import is NOT cleared when the earlier import is deleted.
- `regroup_lob` is invoked on delete for affected LOBs.

## Out of scope (separate specs)

- Ticketing / SPOC contact views / per-LOB filtered vulnerability views / status workflow.
- Aging + reminder/escalation automation.
- Restoring prior field values on delete (we clear, not restore).

## Notes

- Repo is not under git (no commit of this doc possible here).
- Live backend is `Vuln-Management-/backend` (running in docker); backend has no hot-reload —
  `docker restart vuln-management--backend-1` after code changes.
- Orphan cleanup already executed: `host_asset` table emptied (138 rows deleted) prior to this
  work, so no legacy provenance backfill is needed.
