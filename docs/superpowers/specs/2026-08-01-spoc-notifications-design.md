# SPOC Directory, Solution Status, and Notification Center

Date: 2026-08-01
Status: Approved for planning

## Problem

Three gaps in the current platform:

1. **Solution status is muddled.** `vulnerability_group` carries two overlapping fields:
   `status` (`open|remediated|risk_accepted`) and `solution_status`
   (`solution_available|solution_not_available|no_response`). Users think in one axis:
   is a fix available, is one not available, or is it done.

2. **No contact directory.** A LOB has exactly one contact today — the free-text
   `vulnerability_group.owner` string, populated from inventory and reused as an email
   address. Real LOBs have several contacts of different kinds, and OEM vendors have their
   own contacts that are not tied to any LOB.

3. **Notification is a stub.** `POST /api/vulnerability-groups/{id}/notify` sends one
   hardcoded plaintext email to `group.owner`. There is no way to send a LOB or an OEM its
   full set of vulnerabilities, no control over recipients, no control over which fields
   appear, and no template.

Also: the UI calls the deduplicated record a "vulnerability group". It is a unique
vulnerability — the grouping is how it is derived, not what it is.

## Scope

One spec covering all three areas plus the rename. Decided against decomposition: the
notification center is the only consumer of the SPOC directory, and splitting would ship a
directory nobody can use.

Out of scope: inbound reply parsing, magic links, scheduled/recurring sends, per-recipient
tracking pixels, attachment export.

---

## Part A — Solution status

### Model

Drop `vulnerability_group.status`. One field remains:

```
solution_status: solution_available | solution_not_available | resolved
default: solution_not_available
```

`risk_accepted` and `no_response` are retired. A "no fix exists" record and a "SPOC never
replied" record both read as `solution_not_available` — accepted tradeoff, the notification
batch history answers "were they asked yet".

### Migration `0011_solution_status_collapse`

Order is load-bearing — derive before dropping:

1. `UPDATE vulnerability_group SET solution_status = 'resolved' WHERE status = 'remediated'`
2. `UPDATE vulnerability_group SET solution_status = 'solution_not_available'
   WHERE solution_status NOT IN ('solution_available', 'resolved')`
   (catches `no_response` and any legacy value)
3. `ALTER COLUMN solution_status SET DEFAULT 'solution_not_available'`
4. `DROP COLUMN status`
5. Rewrite the `solution_status` row in `vuln_field_definition.options`; delete the `status`
   row.

Downgrade re-adds `status` defaulted to `open` and maps `resolved` → `remediated`. Lossy;
documented in the migration docstring.

### Code touchpoints

- `app/models/template.py` — remove `status` from `SYSTEM_FIELD_KEYS` and
  `DEFAULT_WORKFLOW_FIELDS`; update the `solution_status` option list.
- `app/models/vulnerability_group.py` — drop the column and the stale header comment.
- `app/api/routes/vulnerability_groups.py` — drop the `status` query filter and the
  `status` field on the update schema.
- `app/api/routes/dashboard.py:144` — the status-split aggregation switches to
  `solution_status`.
- Frontend — remove the Status column and filter; Solution Status offers three values.

---

## Part B — SPOC directory

### `spoc_type`

Admin-defined contact kinds.

| Column | Type | Notes |
|---|---|---|
| `id` | UUID PK | |
| `key` | String(64) unique | slug, generated from label on create |
| `label` | String(128) | |
| `scope` | String(8) | `lob` or `oem` — a type belongs to one side |
| `sort_order` | Integer | |
| `is_system` | Boolean | seeded types cannot be deleted |
| `created_at` | timestamptz | |

Seeded: LOB scope — Primary, Secondary, Escalation. OEM scope — Vendor Support, Account
Manager. Delete is blocked (409) while any `spoc` references the type.

### `oem` and `oem_alias`

The OEM registry. OEM names arrive from inventory uploads and scan data, spelled
inconsistently, and new vendors appear over time — so the registry is both discovered and
hand-editable.

`oem`: `id`, `canonical_name` (String(255) unique), `source` (`discovered`|`manual`),
`is_active`, `created_at`.

`oem_alias`: `id`, `oem_id` FK cascade, `alias` (String(255)), `normalized_alias`
(String(255) unique index), `created_at`.

Normalization for `normalized_alias`: lowercase, collapse internal whitespace, strip
punctuation and corporate suffixes (`inc`, `ltd`, `llc`, `corp`, `co`, `gmbh`,
`technologies`, `systems`). Implemented as `normalize_oem_name` in a new
`app/notifications/oem_registry.py`. It is deliberately separate from the dedup
normalizer in `app/dedup/`: that one feeds `dedup_key` and changing it would rebuild group
identity, which this feature must not do.

Every `oem` gets an alias row for its own canonical name on create, so lookup is a single
query against `normalized_alias`.

**Discovery.** `GET /api/oems/unmapped` scans distinct OEM values from:
- `inventory_record.mapped_fields ->> 'hardware_make_oem'`
- `inventory_record.mapped_fields ->> 'oem_application'`
- `vulnerability_group.oem_vendor`

normalizes each, and returns those with no matching `oem_alias`, with an occurrence count
and the LOBs they appear in. The admin either maps a value to an existing OEM (creates an
alias) or promotes it to a new OEM (`source='manual'`).

### `spoc`

| Column | Type | Notes |
|---|---|---|
| `id` | UUID PK | |
| `name` | String(255) | |
| `email` | String(255) index | |
| `spoc_type_id` | UUID FK `spoc_type` | |
| `lob_id` | UUID FK `line_of_business` nullable | |
| `oem_id` | UUID FK `oem` nullable | |
| `is_active` | Boolean default true | |
| `created_at` | timestamptz | |

Constraints:
- CHECK: `(lob_id IS NOT NULL) <> (oem_id IS NOT NULL)` — exactly one side.
- CHECK is complemented by an application-level check that `spoc_type.scope` matches which
  side is set (a `lob`-scoped type on an OEM SPOC is a 400).
- Unique: `(lob_id, oem_id, email, spoc_type_id)`.

OEM SPOCs are **global per OEM**. They are added from a LOB's inventory screen for
convenience, but they apply across every LOB.

### Migration `0012_spoc_directory`

Creates `spoc_type`, `oem`, `oem_alias`, `spoc`. Seeds the five system SPOC types. Does not
touch `vulnerability_group.owner` — it stays as the inventory-derived owner label and is no
longer used for email.

---

## Part C — Notification Center

### `email_template`

| Column | Type | Notes |
|---|---|---|
| `id` | UUID PK | |
| `name` | String(128) unique | |
| `mode` | String(8) | `lob` or `oem` |
| `is_default` | Boolean | at most one true per mode, enforced in the route |
| `subject_template` | String(512) | token text |
| `intro_html` | Text | sanitized on write |
| `outro_html` | Text | sanitized on write |
| `field_categories` | ARRAY(String) | ticked groups, for UI state only |
| `field_keys` | ARRAY(String) | resolved columns — source of truth for render |
| `to_spoc_type_ids` | ARRAY(UUID) | |
| `cc_spoc_type_ids` | ARRAY(UUID) | |
| `created_at` / `updated_at` | timestamptz | |

Tokens available in `subject_template`, `intro_html`, `outro_html`:
`{{lob}}`, `{{oem}}`, `{{count}}`, `{{date}}`, `{{severity_summary}}`.
Unknown tokens render as empty string; `{{oem}}` in LOB mode renders the comma-joined set
of OEMs present in the batch.

**Field categories.** Three of the four categories are exactly the
`vuln_field_definition.source` values that carry visible fields — Scan, Inventory, Workflow
— so no new taxonomy is introduced for them. (`legacy` is not offered as a category; legacy
fields remain individually selectable under Inventory.)

The fourth category, **Risk & Exploit**, is a fixed built-in list, because these are columns
on `vulnerability_group` itself rather than rows in `vuln_field_definition`:
`max_severity`, `max_cvss_v3`, `epss_score`, `is_kev`, `priority_bucket`, `risk_score`,
`cve_list`, `exploit_sources`. Their column headers are hardcoded labels in
`digest.py`; every other column's header comes from `vuln_field_definition.label`.

Ticking a category selects its field keys; individual keys toggle underneath.

### `notification_batch`

`id`, `mode`, `lob_id` nullable, `oem_id` nullable, `template_id` FK ON DELETE SET NULL,
`subject` (rendered), `to_addresses` ARRAY(String), `cc_addresses` ARRAY(String),
`body_html` (rendered and sanitized, stored for audit), `vulnerability_count`, `status`
(`sent`|`failed`), `error_message` Text nullable, `sent_at` timestamptz.

`body_html` is stored so history stays readable after a template is edited or deleted.

### `notification_batch_item`

`id`, `batch_id` FK cascade, `vulnerability_group_id` FK. Unique `(batch_id,
vulnerability_group_id)`. Answers "which unique vulnerabilities went out in this send" and,
queried the other way, "has this vulnerability ever been sent, to whom".

### Migration `0013_notification_center`

Creates the three tables. Drops `notification_log` — digest-only was chosen, and the
existing per-group notify endpoint goes with it. Existing `notification_log` rows are not
migrated; they are single-vuln plaintext sends with no batch equivalent. The migration
docstring records this.

### `app/notifications/digest.py`

Three functions, each independently testable:

```python
def resolve_recipients(db, *, mode, target_id, template, groups) -> Recipients
def render_digest(*, template, groups, context) -> RenderedDigest   # subject, html, text
def send_digest(db, *, mode, target_id, template, groups, to, cc) -> NotificationBatch
```

`resolve_recipients` returns `Recipients(to: list[str], cc: list[str])`, deduplicated,
lowercase, `is_active` only:

- **LOB mode.** To = active SPOCs on `target_id` (the LOB) whose type is in
  `to_spoc_type_ids`. Cc = SPOCs of the OEMs present in `groups` (resolved through
  `oem_alias` from each group's `oem_vendor`) whose type is in `cc_spoc_type_ids`.
- **OEM mode.** To = active SPOCs on `target_id` (the OEM) whose type is in
  `to_spoc_type_ids`. Cc = SPOCs of the LOBs present in `groups` whose type is in
  `cc_spoc_type_ids`.

An address appearing in both lists is kept in To and removed from Cc.

`render_digest` builds an HTML table with one row per unique vulnerability and one column
per entry in `field_keys`. Value lookup per key: the `VulnerabilityGroup` attribute if one
exists, else `custom_fields[key]`, else empty. List columns join with `", "`. Column headers
come from `vuln_field_definition.label`. A plaintext alternative is generated from the same
data.

`send_digest` renders, sends one SMTP message, writes the `notification_batch` and its
items in a single transaction, and returns the batch. One message per send, so the batch is
atomic — no partial-success state.

### `app/notifications/email_sender.py`

Add alongside the existing function:

```python
def send_html_email(*, to: list[str], cc: list[str], subject: str,
                    html: str, text: str) -> None
```

`EmailMessage` with `set_content(text)` then `add_alternative(html, subtype="html")`.
Recipients come from `to + cc`; the `Cc` header carries the cc list. Same
`EmailSendError` contract and the same SMTP settings.

### Sanitization

`bleach.clean` runs at **API write time**, not render time, so stored HTML is always safe
and `body_html` in history needs no re-processing.

Allowlist: tags `p b i u strong em ul ol li a br span h1 h2 h3 h4`; attributes `href` and
`title` on `a`, `style` nowhere; protocols `http`, `https`, `mailto`. `strip=True` so
disallowed tags drop their markup but keep their text.

Applied to `email_template.intro_html` and `outro_html` on create and update. The generated
table markup is built server-side from escaped values and is not user HTML.

---

## Part D — API surface

| Method + path | Purpose |
|---|---|
| `GET/POST /api/spoc-types` | list (filter `scope`), create |
| `PATCH/DELETE /api/spoc-types/{id}` | update; delete 409s if referenced or `is_system` |
| `GET/POST /api/spocs` | list (filter `lob_id`, `oem_id`, `scope`, `is_active`), create |
| `PATCH/DELETE /api/spocs/{id}` | update, delete |
| `GET/POST /api/oems` | list, create |
| `PATCH/DELETE /api/oems/{id}` | update, delete (409 if SPOCs attached) |
| `POST /api/oems/{id}/aliases` | add alias |
| `DELETE /api/oems/{id}/aliases/{alias_id}` | remove alias (not the canonical one) |
| `GET /api/oems/unmapped` | discovery queue: value, normalized, count, LOBs |
| `POST /api/oems/map` | `{value, oem_id}` alias an existing OEM, or `{value, new_name}` promote |
| `GET/POST /api/email-templates` | list (filter `mode`), create |
| `GET/PATCH/DELETE /api/email-templates/{id}` | detail, update, delete |
| `POST /api/notifications/preview` | resolved recipients + rendered HTML, no send |
| `POST /api/notifications/send` | send, returns the batch |
| `GET /api/notifications/batches` | history, filter `mode`, `lob_id`, `oem_id`, `status` |
| `GET /api/notifications/batches/{id}` | detail with items |

Preview and send share a payload: `{mode, target_id, template_id, group_ids,
to_override?, cc_override?}`. When an override list is supplied it replaces the resolved
list wholesale.

`POST /api/notifications/send` returns 400 when: SMTP is unconfigured, `group_ids` is
empty, or the resolved To list is empty after overrides.

**Rename.** `/api/vulnerability-groups` → `/api/vulnerabilities`; frontend route
`/vulnerability-groups` → `/vulnerabilities`. Database tables, SQLAlchemy classes, and
internal module names keep `vulnerability_group` — no data migration, no rename risk.
`frontend/src/api/client.ts` updates its paths and renames the `VulnerabilityGroup` TS type
to `UniqueVulnerability`.

---

## Part E — Frontend

New dependencies: `@tiptap/react`, `@tiptap/starter-kit`, `@tiptap/extension-link`
(frontend), `bleach` (backend).

All new screens use the Stitch "Precision Enterprise Console" tokens in
`src/theme/stitch.ts`, matching the existing pages.

**`SpocDirectoryPage.tsx`** — four tabs.
*Types*: table of `spoc_type` grouped by scope, inline create/edit, delete blocked with a
reason when referenced.
*LOB SPOCs*: LOB selector, then a table of that LOB's SPOCs with name / email / type.
*OEM SPOCs*: OEM selector with alias chips shown, then that OEM's SPOCs.
*Unmapped OEMs*: the discovery queue — each row shows the raw value, occurrence count, and
which LOBs it came from, with "Map to existing OEM" and "Create as new OEM" actions.

**`LobWorkspacePage.tsx`** — new "OEM contacts" section listing the OEMs present in that
LOB's inventory. Recognized OEMs show their SPOC count and an "Add OEM SPOC" action;
unrecognized names show a "Not in registry" badge linking to the mapping queue.

**`EmailTemplatesPage.tsx`** — list plus editor. Editor carries: name, mode, subject with a
token-insert menu, TipTap editors for intro and outro, the field-category tree, To/Cc
SPOC-type multi-selects (options filtered by mode and scope), and a live preview rendered
against sample data.

**`NotificationCenterPage.tsx`** — left-to-right flow. Mode toggle (LOB / OEM) → target
picker → template picker (defaults to that mode's default template) → resolved recipients
shown as editable chips, addable and removable → a table of candidate unique
vulnerabilities with row checkboxes, all checked initially → Preview (renders the real
email) → Send. Send is disabled until at least one recipient and one vulnerability are
selected, and asks for confirmation showing the recipient count.

**`NotificationHistoryPage.tsx`** — batches newest first: date, mode, target, recipient
count, vulnerability count, status. Expanding a row shows the stored `body_html`, the full
To/Cc lists, and the vulnerabilities included.

**`VulnerabilityGroupsPage.tsx` → `UniqueVulnerabilitiesPage.tsx`** — nav label and page
title become "Unique Vulnerabilities", the Status column and filter are removed, and
Solution Status offers the three new values. Column definitions in
`components/tables/templateColumns.tsx` follow.

---

## Error handling

| Condition | Behavior |
|---|---|
| SMTP unconfigured | 400 before any batch row is written |
| Zero resolved recipients | 400, message names which side resolved empty |
| Zero vulnerabilities selected | 400 |
| SMTP failure mid-send | Batch written with `status='failed'` and `error_message`; items still recorded so the attempt is auditable |
| SPOC type deleted while referenced | 409 with the referencing count |
| OEM deleted with SPOCs attached | 409 |
| Template deleted after sends | `template_id` set null on batches; `body_html` and `subject` preserve what was sent |
| `spoc_type.scope` mismatched to the side set | 400 on create/update |

---

## Testing

Backend (pytest):
- Migration `0011`: a row with `status='remediated'` lands on `resolved`; a row with
  `solution_status='no_response'` lands on `solution_not_available`; `solution_available`
  survives untouched.
- `normalize_oem_name`: `"Cisco Systems, Inc."`, `"cisco systems"`, and `"CISCO"` collapse
  to one key.
- Alias lookup resolves a group's `oem_vendor` to the right `oem`, and misses cleanly when
  unmapped.
- `resolve_recipients`: LOB mode picks To from LOB SPOCs and Cc from the OEMs actually
  present in the passed groups; OEM mode inverts; inactive SPOCs excluded; an address in
  both lists stays in To only.
- Sanitization: `<script>` is stripped, `<b>` survives, `javascript:` hrefs are dropped.
- `render_digest`: columns follow `field_keys` order; `custom_fields` fallback works;
  list-valued columns join; tokens substitute and unknown tokens empty out.
- `send_digest`: with a mocked sender, the batch and its items are written; on
  `EmailSendError` the batch is `failed` with the message recorded.
- Route smoke tests for each new endpoint's happy path and its documented 400/409.

Frontend: `npm run build` (`tsc -b`) clean. No component test harness exists in the
project; not adding one here.

## Deployment note

Backend has no hot reload — `docker compose restart backend` after the migrations land, and
`docker compose exec backend alembic upgrade head` to apply `0011`–`0013`.
