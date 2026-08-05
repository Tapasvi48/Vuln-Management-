# Graph Report - backend  (2026-08-06)

## Corpus Check
- 154 files · ~56,563 words
- Verdict: corpus is large enough that graph structure adds value.

## Summary
- 1210 nodes · 3304 edges · 79 communities (76 shown, 3 thin omitted)
- Extraction: 97% EXTRACTED · 3% INFERRED · 0% AMBIGUOUS · INFERRED: 104 edges (avg confidence: 0.57)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `dbbf9a69`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- routes/email_templates.py
- VulnerabilityGroup
- routes/exploit_settings.py
- ingestion/pipeline.py
- routes/vulnerability_groups.py
- threat_intel.py
- deps.py
- routes/dashboard.py
- routes/ai_settings.py
- routes/inventory.py
- mailbox.py
- settings_store.py
- backfill.py
- routes/grouping_settings.py
- routes/lobs.py
- Base
- routes/sop_rules.py
- solution_status.py
- routes/scoring_weights.py
- get_scoring_config
- ScoreTrace
- routes/contacts.py
- routes/templates.py
- routes/contact_types.py
- test_node_criticality.py
- 0010_field_source_provenance.py
- 0015_contact_type.py
- vuln-platform-backend
- prioritization/pipeline.py
- exploit_intel.py
- routes/system.py
- Contact
- request_digest.py
- routes/scans.py
- ticket_status_options.py
- models/remediation.py
- grouping/pipeline.py
- nessus_csv_parser.py
- get_secret
- routes/attack_surface.py
- routes/findings.py
- get_cve_enrichment
- sign_ticket_token
- HostAsset
- test_remediation_status.py
- routes/remediation.py
- RawFinding
- lookup_stats.py

## God Nodes (most connected - your core abstractions)
1. `VulnerabilityGroup` - 58 edges
2. `Base` - 45 edges
3. `Contact` - 39 edges
4. `score_dedup_key()` - 39 edges
5. `CountBucket` - 36 edges
6. `RemediationTicket` - 31 edges
7. `LineOfBusiness` - 25 edges
8. `HostAsset` - 24 edges
9. `get_ai_config()` - 23 edges
10. `set_setting()` - 23 edges

## Surprising Connections (you probably didn't know these)
- `test_options_listed()` --calls--> `TicketStatusOption`  [EXTRACTED]
  tests/test_remediation_routes.py → app/models/remediation.py
- `_get_greynoise()` --indirect_call--> `client()`  [INFERRED]
  app/prioritization/exploit_intel.py → tests/conftest.py
- `get_cve_enrichment()` --indirect_call--> `client()`  [INFERRED]
  app/prioritization/nvd_client.py → tests/conftest.py
- `upgrade()` --calls--> `collapse_solution_status()`  [EXTRACTED]
  alembic/versions/0011_solution_status_collapse.py → app/models/solution_status.py
- `_fx()` --calls--> `Contact`  [EXTRACTED]
  tests/test_remediation_ingest.py → app/models/contact.py

## Import Cycles
- None detected.

## Communities (79 total, 3 thin omitted)

### Community 0 - "routes/email_templates.py"
Cohesion: 0.09
Nodes (61): _contact_label(), create_email_template(), delete_email_template(), _digest_group_row(), _distinct_column_values(), _distinct_custom_values(), _distinct_tag_values(), get_email_template() (+53 more)

### Community 1 - "VulnerabilityGroup"
Cohesion: 0.16
Nodes (24): RemediationTicket, The deduplicated vulnerability record shown in the UI: one node_type + LOB +…, VulnerabilityGroup, is_overdue(), datetime, Aging clock and SLA thresholds. Age runs from the last status update, else…, ticket_age_days(), datetime (+16 more)

### Community 2 - "routes/exploit_settings.py"
Cohesion: 0.14
Nodes (28): _cache_stats(), get_exploit_intel_settings(), get_intel_sources(), _key_status(), _lookup_stats(), _mask(), _peek(), put (+20 more)

### Community 3 - "ingestion/pipeline.py"
Cohesion: 0.19
Nodes (19): extract_software_identity(), normalized_severity_from_raw(), Derives normalized_finding fields from a raw finding. Extraction is…, Best-effort (cpe, oem_vendor, software_product, software_version). Prefers…, _flush_batch(), _get_or_create_host_asset(), _host_key(), Session (+11 more)

### Community 4 - "routes/vulnerability_groups.py"
Cohesion: 0.07
Nodes (73): get_host(), list_hosts(), get, patch, Session, UUID, Updates the editable per-asset fields. criticality is validated against…, update_host() (+65 more)

### Community 5 - "threat_intel.py"
Cohesion: 0.15
Nodes (20): EpssCache, KevEntry, Local mirror of FIRST.org EPSS scores, keyed by CVE, refreshed on a TTL., Local mirror of the CISA Known Exploited Vulnerabilities catalog, keyed by CVE., _fetch_epss_batch(), get_epss_scores(), retry, Session (+12 more)

### Community 6 - "deps.py"
Cohesion: 0.10
Nodes (30): _backfill_status(), _blocked_reason(), get_coverage(), BackgroundTasks, get, post, Session, How much of the estate is actually prioritized, and how to close the gap. The… (+22 more)

### Community 7 - "routes/dashboard.py"
Cohesion: 0.11
Nodes (43): _count_buckets(), _count_if(), _counts_by(), _dimension_rows(), _field_expr(), get_breakdown(), get_dashboard_activity(), get_dashboard_metrics() (+35 more)

### Community 8 - "routes/ai_settings.py"
Cohesion: 0.08
Nodes (38): get_ai_models(), get_ai_settings(), get, post, put, Session, test_ai_connection(), update_ai_settings() (+30 more)

### Community 9 - "routes/inventory.py"
Cohesion: 0.13
Nodes (32): apply_mapping(), delete_inventory(), get_inventory(), list_inventory(), list_records(), list_unmatched_scan_hosts(), BackgroundTasks, delete (+24 more)

### Community 10 - "mailbox.py"
Cohesion: 0.15
Nodes (12): get_mailbox_reader(), GraphMailboxReader, ImapMailboxReader, MailboxReader, parse_from_header(), _plain_body(), Read reply mail outbound — no inbound port. Two backends behind one Protocol:…, Message (+4 more)

### Community 11 - "settings_store.py"
Cohesion: 0.23
Nodes (17): Re-runs prioritization for every existing VulnerabilityGroup, in the…, run_reprioritize_all(), clear_prioritization_cancel(), clear_secret(), get_reprioritize_progress(), Session, Runtime, DB-backed settings with app/config.py defaults as the fallback. Values…, True when the effective value comes from the DB rather than the environment. (+9 more)

### Community 12 - "backfill.py"
Cohesion: 0.14
Nodes (30): Synchronously re-scores and PERSISTS just the given groups - a fast manual…, reprioritize_batch(), pending_ai_dedup_keys(), Session, Re-score only the vulnerabilities the AI never got to, then re-rank the estate.…, One ranking call over every group, so the new scores land in a single total…, dedup_keys with at least one group the AI has not scored. Keyed by dedup_key,…, Score the AI-less groups, then re-rank everything. Safe to run with the model… (+22 more)

### Community 13 - "routes/grouping_settings.py"
Cohesion: 0.13
Nodes (34): get_dedup_fields_setting(), get_node_criticality_setting(), get_prioritization_tiers_setting(), node_criticality_values(), get, post, put, Session (+26 more)

### Community 14 - "routes/lobs.py"
Cohesion: 0.12
Nodes (29): create_lob(), delete_lob(), download_lob_report(), get_lob(), list_lobs(), delete, get, patch (+21 more)

### Community 15 - "Base"
Cohesion: 0.22
Nodes (6): Base, AppSetting, Runtime, admin-editable settings stored as key -> JSONB value. Backs the AI…, IntelLookup, Cumulative per-feed lookup telemetry for the intel-feed table. One row per…, DeclarativeBase

### Community 16 - "routes/sop_rules.py"
Cohesion: 0.11
Nodes (25): Anthropic, create_sop_rule(), delete_sop_rule(), list_sop_rules(), _override_counts(), delete, get, patch (+17 more)

### Community 17 - "solution_status.py"
Cohesion: 0.11
Nodes (14): upgrade(), collapse_solution_status(), The single status axis a unique vulnerability carries. This replaces the old…, Map a pre-0011 (status, solution_status) pair onto the single new value.…, parametrize, test_already_resolved_survives(), test_no_response_becomes_not_available(), test_remediated_becomes_resolved() (+6 more)

### Community 18 - "routes/scoring_weights.py"
Cohesion: 0.18
Nodes (22): _config_out(), get_config(), preview_score(), get, post, put, Session, Read/write the deterministic scoring weights, plus a live preview. The preview… (+14 more)

### Community 19 - "get_scoring_config"
Cohesion: 0.11
Nodes (29): bucket_for_score(), clamp_bucket_shift(), compute_score(), _norm_epss(), _norm_host_count(), normalize_evidence_tiers(), normalize_options(), normalize_thresholds() (+21 more)

### Community 20 - "ScoreTrace"
Cohesion: 0.13
Nodes (12): _NullTrace, Optional call-trace collector for a single prioritization run.…, Records each instrumented call as a TraceStep, in execution order., Time the wrapped block and record it. Yields a mutable `result` dict the call…, A trace that records nothing - the default on the production scoring path., ScoreTrace, TraceStep, _FakeResponse (+4 more)

### Community 21 - "routes/contacts.py"
Cohesion: 0.29
Nodes (18): _contact_type_name(), create_contact(), delete_contact(), get_contact(), list_contacts(), _lob_name(), delete, get (+10 more)

### Community 22 - "routes/templates.py"
Cohesion: 0.16
Nodes (20): create_field(), delete_field(), list_fields(), delete, get, patch, post, Session (+12 more)

### Community 23 - "routes/contact_types.py"
Cohesion: 0.25
Nodes (17): create_contact_type(), delete_contact_type(), list_contact_types(), delete, get, patch, post, Session (+9 more)

### Community 24 - "test_node_criticality.py"
Cohesion: 0.21
Nodes (13): The node_criticality signal for the hosts carrying these groups. A per-asset…, resolve_node_criticality(), get_criticality_rules(), The stored criticality rules, normalized to the {field_key: {value: weight}}…, Criticality rules: the field-scoped {field_key: {value: weight}} store, and the…, test_empty_rules(), test_legacy_flat_map_is_treated_as_node_type(), test_per_asset_label_overrides_rules() (+5 more)

### Community 59 - "prioritization/pipeline.py"
Cohesion: 0.10
Nodes (35): _breakdown_dict(), _bucket_floor(), _build_rationale(), _collect_plugin_ids(), _evidence_set(), _joined_instances_query(), _max_host_criticality_rank(), _max_rule_criticality() (+27 more)

### Community 60 - "exploit_intel.py"
Cohesion: 0.14
Nodes (27): ExploitRef, GreyNoiseCache, Bulk 'a public exploit/PoC exists' + VulnCheck KEV membership, keyed by CVE.…, Per-CVE GreyNoise active-exploitation telemetry, cached on a TTL (key required)., _bulk_refresh_due(), CveIntel, _fetch_exploitdb_links(), _fetch_greynoise_cve() (+19 more)

### Community 61 - "routes/system.py"
Cohesion: 0.19
Nodes (20): _band(), _elapsed(), _email_item(), _feed_items(), list_notifications(), _model_item(), get, Session (+12 more)

### Community 62 - "Contact"
Cohesion: 0.15
Nodes (17): Contact, A person who should receive vulnerability digests. `lob_id` is the contact's…, LineOfBusiness, A Line of Business - the top-level segregation unit. Scans and inventory are…, Session, Turn a contact's scope into ranked vulnerabilities and materialize a ticket per…, scoped_ranked_vulns(), sync_tickets() (+9 more)

### Community 63 - "request_digest.py"
Cohesion: 0.19
Nodes (17): Settings, TicketStatusOption, EmailSendError, Sends manual owner-notification emails via stdlib smtplib. Deliberately…, Send one notification. When `html_body` is given the message is multipart: the…, send_notification_email(), _active_options(), build_status_mailto() (+9 more)

### Community 64 - "routes/scans.py"
Cohesion: 0.21
Nodes (17): delete_scan(), delete_scan_data(), get_scan(), list_scans(), BackgroundTasks, delete, get, post (+9 more)

### Community 65 - "ticket_status_options.py"
Cohesion: 0.21
Nodes (18): create_option(), deactivate_option(), list_options(), delete, get, patch, post, Session (+10 more)

### Community 66 - "models/remediation.py"
Cohesion: 0.26
Nodes (17): MailIngest, Remediation ticketing: per-(vulnerability, contact) tickets, the admin-…, extract_remark(), parse_subject(), process_mail(), Session, Turn one inbound reply into a status change or a review-queue entry. The…, _record() (+9 more)

### Community 67 - "grouping/pipeline.py"
Cohesion: 0.20
Nodes (18): compute_dedup_key(), compute_group_key(), group_scan_findings(), _merge_aggregates(), _norm(), Session, UUID, Rolls per-host NormalizedFindings into deduplicated VulnerabilityGroup rows.… (+10 more)

### Community 68 - "nessus_csv_parser.py"
Cohesion: 0.19
Nodes (17): _clean(), _normalize_header(), parse_nessus_csv_file(), Parser for Nessus/Tenable.sc CSV scan exports. Column layout is not fixed -…, Parse a Nessus/Tenable.sc CSV scan export, yielding one record per row., _severity_from_risk(), _split_cves(), _to_bool() (+9 more)

### Community 69 - "get_secret"
Cohesion: 0.17
Nodes (16): last_checked(), get, post, Probes one feed and reports ok/failure with a usable detail message. Never…, Server clock, so the UI can render "as of" next to a status table it just…, Removes any literal secret from text before it goes into a response or a log…, _scrub(), _test_cisa_kev() (+8 more)

### Community 70 - "routes/attack_surface.py"
Cohesion: 0.25
Nodes (12): get_attack_surface(), get, Session, UUID, The host -> exposed service -> vulnerability view. This is the missing middle…, Group this host's vulnerabilities by the port/service they were found on. One…, _service_label(), AttackSurfaceOut (+4 more)

### Community 71 - "routes/findings.py"
Cohesion: 0.28
Nodes (11): list_findings(), _normalize_header(), get, Session, Read a scan field out of raw_row, falling back to the verbatim source columns., _raw_float(), _raw_value(), FindingListResponse (+3 more)

### Community 72 - "get_cve_enrichment"
Cohesion: 0.22
Nodes (12): CveEnrichment, Authoritative CVE metadata from NVD 2.0, keyed by CVE, refreshed on a TTL.…, _fetch_one(), get_cve_enrichment(), _parse(), Client, retry, Session (+4 more)

### Community 73 - "sign_ticket_token"
Cohesion: 0.35
Nodes (11): _b64(), UUID, Single-ticket, expiring, HMAC-signed tokens carried in the mailto reply…, _sign(), sign_ticket_token(), _unb64(), verify_ticket_token(), test_expired_rejected() (+3 more)

### Community 74 - "HostAsset"
Cohesion: 0.29
Nodes (10): _apply_fields(), _build_host_index(), Session, UUID, Match an inventory spreadsheet to scanned hosts and stamp template fields onto…, run_inventory_match(), HostAsset, A scanned host, classified by node type / LOB / owner for grouping and… (+2 more)

### Community 75 - "test_remediation_status.py"
Cohesion: 0.38
Nodes (10): TicketStatusHistory, apply_status(), Session, Apply a dropdown status option to a ticket — the single place a contact reply…, UnknownStatusOption, _seed(), test_acknowledged_no_solution_change_resets_aging(), test_resolved_sets_solution_status_and_resolved_at() (+2 more)

### Community 76 - "routes/remediation.py"
Cohesion: 0.44
Nodes (9): contact_tickets(), ingest_run(), get, post, Session, UUID, review_apply(), review_queue() (+1 more)

### Community 77 - "RawFinding"
Cohesion: 0.29
Nodes (7): NormalizedFinding, One row per host+plugin record, exactly as extracted from the scan file., Cleaned/derived fields used by dedup and prioritization. 1:1 with RawFinding., RawFinding, group_with_host(), fixture, A group carrying one host, so resolve_node_criticality has something to match…

### Community 78 - "lookup_stats.py"
Cohesion: 0.40
Nodes (4): Session, Per-feed lookup telemetry for the intel-feed table. The scoring pipeline checks…, Upsert per-source hit/miss rows for every CVE the pipeline just consulted. Call…, record_intel_lookups()

## Knowledge Gaps
- **1 isolated node(s):** `vuln-platform-backend`
  These have ≤1 connection - possible missing edges or undocumented components.
- **3 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `VulnerabilityGroup` connect `VulnerabilityGroup` to `routes/email_templates.py`, `models/remediation.py`, `grouping/pipeline.py`, `routes/vulnerability_groups.py`, `routes/attack_surface.py`, `routes/dashboard.py`, `deps.py`, `test_remediation_status.py`, `routes/remediation.py`, `backfill.py`, `routes/lobs.py`, `Base`, `RawFinding`, `solution_status.py`, `test_node_criticality.py`, `prioritization/pipeline.py`, `Contact`, `request_digest.py`?**
  _High betweenness centrality (0.108) - this node is a cross-community bridge._
- **Why does `Base` connect `Base` to `routes/email_templates.py`, `VulnerabilityGroup`, `ingestion/pipeline.py`, `routes/vulnerability_groups.py`, `threat_intel.py`, `deps.py`, `routes/inventory.py`, `routes/templates.py`, `routes/contact_types.py`, `exploit_intel.py`, `Contact`, `request_digest.py`, `routes/scans.py`, `models/remediation.py`, `grouping/pipeline.py`, `get_cve_enrichment`, `HostAsset`, `test_remediation_status.py`, `RawFinding`?**
  _High betweenness centrality (0.042) - this node is a cross-community bridge._
- **Why does `score_dedup_key()` connect `prioritization/pipeline.py` to `VulnerabilityGroup`, `ingestion/pipeline.py`, `routes/vulnerability_groups.py`, `threat_intel.py`, `get_cve_enrichment`, `routes/ai_settings.py`, `backfill.py`, `lookup_stats.py`, `get_scoring_config`, `ScoreTrace`, `test_node_criticality.py`, `exploit_intel.py`?**
  _High betweenness centrality (0.039) - this node is a cross-community bridge._
- **Are the 4 inferred relationships involving `VulnerabilityGroup` (e.g. with `Base` and `ScoreResult`) actually correct?**
  _`VulnerabilityGroup` has 4 INFERRED edges - model-reasoned connections that need verification._
- **Are the 26 inferred relationships involving `Base` (e.g. with `AppSetting` and `Contact`) actually correct?**
  _`Base` has 26 INFERRED edges - model-reasoned connections that need verification._
- **Are the 20 inferred relationships involving `CountBucket` (e.g. with `DigestGroupRow` and `DigestRecipient`) actually correct?**
  _`CountBucket` has 20 INFERRED edges - model-reasoned connections that need verification._
- **What connects `vuln-platform-backend` to the rest of the system?**
  _1 weakly-connected nodes found - possible documentation gaps or missing edges._