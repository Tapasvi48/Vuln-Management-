# Graph Report - backend  (2026-08-06)

## Corpus Check
- 157 files · ~56,994 words
- Verdict: corpus is large enough that graph structure adds value.

## Summary
- 1221 nodes · 3354 edges · 78 communities (74 shown, 4 thin omitted)
- Extraction: 97% EXTRACTED · 3% INFERRED · 0% AMBIGUOUS · INFERRED: 106 edges (avg confidence: 0.57)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `dbbf9a69`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- routes/email_templates.py
- is_overdue
- routes/exploit_settings.py
- ingestion/pipeline.py
- routes/vulnerability_groups.py
- kev_client.py
- main.py
- routes/dashboard.py
- routes/ai_settings.py
- routes/inventory.py
- mailbox.py
- Session
- backfill.py
- routes/grouping_settings.py
- routes/lobs.py
- chat_json
- routes/sop_rules.py
- solution_status.py
- scheduler.py
- routes/scoring_weights.py
- SopRule
- routes/contacts.py
- routes/templates.py
- nessus_xml_parser.py
- test_node_criticality.py
- 0010_field_source_provenance.py
- 0015_contact_type.py
- vuln-platform-backend
- prioritization/pipeline.py
- exploit_intel.py
- test_intel_source
- VulnerabilityGroup
- Contact
- routes/scans.py
- ticket_status_options.py
- ingest.py
- grouping/pipeline.py
- nessus_csv_parser.py
- get_exploit_intel_config
- routes/attack_surface.py
- routes/findings.py
- settings_store.py
- sign_ticket_token
- ._validate_solution_status
- test_remediation_status.py
- routes/remediation.py
- get_secret

## God Nodes (most connected - your core abstractions)
1. `VulnerabilityGroup` - 60 edges
2. `Base` - 45 edges
3. `Contact` - 42 edges
4. `score_dedup_key()` - 39 edges
5. `CountBucket` - 36 edges
6. `RemediationTicket` - 34 edges
7. `LineOfBusiness` - 25 edges
8. `HostAsset` - 24 edges
9. `get_ai_config()` - 23 edges
10. `set_setting()` - 23 edges

## Surprising Connections (you probably didn't know these)
- `get_cve_enrichment()` --indirect_call--> `client()`  [INFERRED]
  app/prioritization/nvd_client.py → tests/conftest.py
- `start_scheduler()` --indirect_call--> `db()`  [INFERRED]
  app/remediation/scheduler.py → tests/conftest.py
- `upgrade()` --calls--> `collapse_solution_status()`  [EXTRACTED]
  alembic/versions/0011_solution_status_collapse.py → app/models/solution_status.py
- `_fx()` --calls--> `Contact`  [EXTRACTED]
  tests/test_remediation_ingest.py → app/models/contact.py
- `test_send_rejects_no_smtp()` --calls--> `Contact`  [EXTRACTED]
  tests/test_remediation_routes.py → app/models/contact.py

## Import Cycles
- None detected.

## Communities (78 total, 4 thin omitted)

### Community 0 - "routes/email_templates.py"
Cohesion: 0.06
Nodes (79): _contact_label(), create_email_template(), delete_email_template(), _digest_group_row(), _distinct_column_values(), _distinct_custom_values(), _distinct_tag_values(), get_email_template() (+71 more)

### Community 1 - "is_overdue"
Cohesion: 0.36
Nodes (12): remediation_aging(), is_overdue(), datetime, Aging clock and SLA thresholds. Age runs from the last status update, else…, ticket_age_days(), _t(), test_age_none_when_never_sent(), test_critical_overdue_after_three_days() (+4 more)

### Community 2 - "routes/exploit_settings.py"
Cohesion: 0.17
Nodes (22): _cache_stats(), get_exploit_intel_settings(), get_intel_sources(), _key_status(), _lookup_stats(), _mask(), Session, Exploitability / Threat-Intel settings: feed configuration, API keys, per-feed… (+14 more)

### Community 3 - "ingestion/pipeline.py"
Cohesion: 0.18
Nodes (19): ParsedHostFinding, extract_software_identity(), normalized_severity_from_raw(), Derives normalized_finding fields from a raw finding. Extraction is…, Best-effort (cpe, oem_vendor, software_product, software_version). Prefers…, _flush_batch(), _get_or_create_host_asset(), _host_key() (+11 more)

### Community 4 - "routes/vulnerability_groups.py"
Cohesion: 0.10
Nodes (51): generate_group_remediation(), get_vulnerability_group(), _group_custom_field_values(), _group_finding_counts(), _group_sources(), _groups_with_uninventoried_hosts(), list_vulnerability_groups(), notify_owner() (+43 more)

### Community 5 - "kev_client.py"
Cohesion: 0.36
Nodes (7): _fetch_kev_catalog(), get_kev_cve_set(), _is_refresh_due(), retry, Session, Local mirror of the CISA Known Exploited Vulnerabilities catalog, refreshed on…, Returns the cached KEV CVE set, refreshing from CISA first if empty/stale. Feed…

### Community 6 - "main.py"
Cohesion: 0.06
Nodes (67): create_contact_type(), delete_contact_type(), list_contact_types(), delete, get, patch, post, Session (+59 more)

### Community 7 - "routes/dashboard.py"
Cohesion: 0.05
Nodes (68): _count_buckets(), _count_if(), _counts_by(), _dimension_rows(), _field_expr(), get_breakdown(), get_dashboard_activity(), get_dashboard_metrics() (+60 more)

### Community 8 - "routes/ai_settings.py"
Cohesion: 0.06
Nodes (40): get_ai_models(), get_ai_settings(), get, post, put, Session, test_ai_connection(), update_ai_settings() (+32 more)

### Community 9 - "routes/inventory.py"
Cohesion: 0.11
Nodes (39): apply_mapping(), delete_inventory(), get_inventory(), list_inventory(), list_records(), list_unmatched_scan_hosts(), BackgroundTasks, delete (+31 more)

### Community 10 - "mailbox.py"
Cohesion: 0.15
Nodes (12): get_mailbox_reader(), GraphMailboxReader, ImapMailboxReader, MailboxReader, parse_from_header(), _plain_body(), Read reply mail outbound — no inbound port. Two backends behind one Protocol:…, Message (+4 more)

### Community 11 - "Session"
Cohesion: 0.21
Nodes (12): put, update_exploit_intel_settings(), clear_secret(), get_valid_dedup_fields(), Session, True when the effective value comes from the DB rather than the environment., Drops the DB-stored key. The env value (if any) becomes effective again., Persists non-secret feed settings. Unknown keys and blank URLs are ignored… (+4 more)

### Community 12 - "backfill.py"
Cohesion: 0.14
Nodes (33): Synchronously re-scores and PERSISTS just the given groups - a fast manual…, reprioritize_batch(), Session, Re-score only the vulnerabilities the AI never got to, then re-rank the estate.…, One ranking call over every group, so the new scores land in a single total…, Score the AI-less groups, then re-rank everything. Safe to run with the model…, _rerank_everything(), run_ai_backfill() (+25 more)

### Community 13 - "routes/grouping_settings.py"
Cohesion: 0.18
Nodes (27): get_dedup_fields_setting(), get_node_criticality_setting(), get_prioritization_tiers_setting(), node_criticality_values(), get, post, put, Session (+19 more)

### Community 14 - "routes/lobs.py"
Cohesion: 0.13
Nodes (28): create_lob(), delete_lob(), download_lob_report(), get_lob(), list_lobs(), delete, get, patch (+20 more)

### Community 15 - "chat_json"
Cohesion: 0.25
Nodes (9): _build_prompt(), _coerce(), generate_remediation(), AI-generated remediation guidance for one vulnerability group, via Ollama.…, One remediation call. Returns None when the model is unreachable or unparseable…, What the UI renders in the Remediation column and the detail drawer., RemediationResult, chat_json() (+1 more)

### Community 16 - "routes/sop_rules.py"
Cohesion: 0.11
Nodes (25): Anthropic, create_sop_rule(), delete_sop_rule(), list_sop_rules(), _override_counts(), delete, get, patch (+17 more)

### Community 17 - "solution_status.py"
Cohesion: 0.11
Nodes (14): upgrade(), collapse_solution_status(), The single status axis a unique vulnerability carries. This replaces the old…, Map a pre-0011 (status, solution_status) pair onto the single new value.…, parametrize, test_already_resolved_survives(), test_no_response_becomes_not_available(), test_remediated_becomes_resolved() (+6 more)

### Community 18 - "scheduler.py"
Cohesion: 0.29
Nodes (8): datetime, Session, sweep_reminders(), _loop(), Two background loops for the email channel: poll the reply mailbox and sweep…, start_scheduler(), test_launches_two_for_email(), test_noop_when_not_email()

### Community 19 - "routes/scoring_weights.py"
Cohesion: 0.07
Nodes (49): _config_out(), get_config(), preview_score(), get, post, put, Session, Read/write the deterministic scoring weights, plus a live preview. The preview… (+41 more)

### Community 20 - "SopRule"
Cohesion: 0.39
Nodes (8): Admin-defined prioritization rule book, evaluated before AI scoring. Rules are…, SopRule, find_matching_sop_rule(), load_active_rules(), Session, Matches a vulnerability against the admin-defined SOP rule book. Rules are…, Active rules in evaluation order. Loaded once per ingestion flush /…, _rule_matches()

### Community 21 - "routes/contacts.py"
Cohesion: 0.29
Nodes (18): _contact_type_name(), create_contact(), delete_contact(), get_contact(), list_contacts(), _lob_name(), delete, get (+10 more)

### Community 22 - "routes/templates.py"
Cohesion: 0.19
Nodes (17): create_field(), delete_field(), list_fields(), delete, get, patch, post, Session (+9 more)

### Community 23 - "nessus_xml_parser.py"
Cohesion: 0.48
Nodes (6): _float(), parse_nessus_file(), Streaming parser for .nessus (XML) scan files. Scan files are untrusted input…, Stream-parse a .nessus file, yielding one record per ReportItem. Uses iterparse…, _text(), Element

### Community 24 - "test_node_criticality.py"
Cohesion: 0.20
Nodes (14): The node_criticality signal for the hosts carrying these groups. A per-asset…, resolve_node_criticality(), get_criticality_rules(), The stored criticality rules, normalized to the {field_key: {value: weight}}…, set_criticality_rules(), Criticality rules: the field-scoped {field_key: {value: weight}} store, and the…, test_empty_rules(), test_legacy_flat_map_is_treated_as_node_type() (+6 more)

### Community 59 - "prioritization/pipeline.py"
Cohesion: 0.10
Nodes (36): _breakdown_dict(), _bucket_floor(), _build_rationale(), _collect_plugin_ids(), _evidence_set(), _joined_instances_query(), _max_host_criticality_rank(), _max_rule_criticality() (+28 more)

### Community 60 - "exploit_intel.py"
Cohesion: 0.10
Nodes (33): GreyNoiseCache, Per-CVE GreyNoise active-exploitation telemetry, cached on a TTL (key required)., _bulk_refresh_due(), CveIntel, _fetch_exploitdb_links(), _fetch_greynoise_cve(), _fetch_metasploit_links(), _fetch_nuclei_links() (+25 more)

### Community 61 - "test_intel_source"
Cohesion: 0.40
Nodes (5): post, Probes one feed and reports ok/failure with a usable detail message. Never…, Removes any literal secret from text before it goes into a response or a log…, _scrub(), test_intel_source()

### Community 62 - "VulnerabilityGroup"
Cohesion: 0.14
Nodes (15): LineOfBusiness, A Line of Business - the top-level segregation unit. Scans and inventory are…, The deduplicated vulnerability record shown in the UI: one node_type + LOB +…, VulnerabilityGroup, Session, Turn a contact's scope into ranked vulnerabilities and materialize a ticket per…, scoped_ranked_vulns(), sync_tickets() (+7 more)

### Community 63 - "Contact"
Cohesion: 0.19
Nodes (24): Contact, A person who should receive vulnerability digests. `lob_id` is the contact's…, Remediation ticketing: per-(vulnerability, contact) tickets, the admin-…, RemediationTicket, TicketStatusOption, Periodic sweep: any contact holding at least one overdue ticket gets the…, _active_options(), build_status_mailto() (+16 more)

### Community 64 - "routes/scans.py"
Cohesion: 0.22
Nodes (16): delete_scan(), delete_scan_data(), get_scan(), list_scans(), BackgroundTasks, delete, get, post (+8 more)

### Community 65 - "ticket_status_options.py"
Cohesion: 0.21
Nodes (18): create_option(), deactivate_option(), list_options(), delete, get, patch, post, Session (+10 more)

### Community 66 - "ingest.py"
Cohesion: 0.29
Nodes (16): MailIngest, extract_remark(), parse_subject(), process_mail(), Session, Turn one inbound reply into a status change or a review-queue entry. The…, _record(), run_ingest() (+8 more)

### Community 67 - "grouping/pipeline.py"
Cohesion: 0.20
Nodes (18): compute_dedup_key(), compute_group_key(), group_scan_findings(), _merge_aggregates(), _norm(), Session, UUID, Rolls per-host NormalizedFindings into deduplicated VulnerabilityGroup rows.… (+10 more)

### Community 68 - "nessus_csv_parser.py"
Cohesion: 0.31
Nodes (10): _clean(), _normalize_header(), parse_nessus_csv_file(), Parser for Nessus/Tenable.sc CSV scan exports. Column layout is not fixed -…, Parse a Nessus/Tenable.sc CSV scan export, yielding one record per row., _severity_from_risk(), _split_cves(), _to_bool() (+2 more)

### Community 69 - "get_exploit_intel_config"
Cohesion: 0.22
Nodes (14): last_checked(), _peek(), get, Opens a streaming GET and reads only the first chunk. ExploitDB's CSV and the…, Server clock, so the UI can render "as of" next to a status table it just…, _test_cisa_kev(), _test_epss(), _test_exploitdb() (+6 more)

### Community 70 - "routes/attack_surface.py"
Cohesion: 0.25
Nodes (12): get_attack_surface(), get, Session, UUID, The host -> exposed service -> vulnerability view. This is the missing middle…, Group this host's vulnerabilities by the port/service they were found on. One…, _service_label(), AttackSurfaceOut (+4 more)

### Community 71 - "routes/findings.py"
Cohesion: 0.28
Nodes (11): list_findings(), _normalize_header(), get, Session, Read a scan field out of raw_row, falling back to the verbatim source columns., _raw_float(), _raw_value(), FindingListResponse (+3 more)

### Community 72 - "settings_store.py"
Cohesion: 0.13
Nodes (22): CveEnrichment, Authoritative CVE metadata from NVD 2.0, keyed by CVE, refreshed on a TTL.…, _fetch_epss_batch(), get_epss_scores(), retry, Session, FIRST.org EPSS score lookup, cached locally since EPSS updates at most daily., Returns {cve_id: (score, percentile)} for the given CVEs, using/refreshing… (+14 more)

### Community 73 - "sign_ticket_token"
Cohesion: 0.35
Nodes (11): _b64(), UUID, Single-ticket, expiring, HMAC-signed tokens carried in the mailto reply…, _sign(), sign_ticket_token(), _unb64(), verify_ticket_token(), test_expired_rejected() (+3 more)

### Community 75 - "test_remediation_status.py"
Cohesion: 0.38
Nodes (10): TicketStatusHistory, apply_status(), Session, Apply a dropdown status option to a ticket — the single place a contact reply…, UnknownStatusOption, _seed(), test_acknowledged_no_solution_change_resets_aging(), test_resolved_sets_solution_status_and_resolved_at() (+2 more)

### Community 76 - "routes/remediation.py"
Cohesion: 0.19
Nodes (16): contact_tickets(), ingest_run(), get, post, Session, UUID, review_apply(), review_queue() (+8 more)

### Community 78 - "get_secret"
Cohesion: 0.29
Nodes (7): _test_vulncheck(), Session, Per-feed lookup telemetry for the intel-feed table. The scoring pipeline checks…, Upsert per-source hit/miss rows for every CVE the pipeline just consulted. Call…, record_intel_lookups(), get_secret(), Raw secret value for server-side use only - never put this in a response or a…

## Knowledge Gaps
- **1 isolated node(s):** `vuln-platform-backend`
  These have ≤1 connection - possible missing edges or undocumented components.
- **4 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `VulnerabilityGroup` connect `VulnerabilityGroup` to `routes/email_templates.py`, `is_overdue`, `ingest.py`, `grouping/pipeline.py`, `routes/vulnerability_groups.py`, `ingestion/pipeline.py`, `main.py`, `routes/attack_surface.py`, `routes/dashboard.py`, `test_remediation_status.py`, `routes/remediation.py`, `backfill.py`, `routes/lobs.py`, `solution_status.py`, `test_node_criticality.py`, `prioritization/pipeline.py`, `Contact`?**
  _High betweenness centrality (0.097) - this node is a cross-community bridge._
- **Why does `score_dedup_key()` connect `prioritization/pipeline.py` to `routes/vulnerability_groups.py`, `kev_client.py`, `settings_store.py`, `routes/ai_settings.py`, `backfill.py`, `get_secret`, `routes/scoring_weights.py`, `SopRule`, `test_node_criticality.py`, `exploit_intel.py`, `VulnerabilityGroup`?**
  _High betweenness centrality (0.039) - this node is a cross-community bridge._
- **Why does `Base` connect `routes/dashboard.py` to `ingest.py`, `ingestion/pipeline.py`, `grouping/pipeline.py`, `settings_store.py`, `routes/inventory.py`, `test_remediation_status.py`, `SopRule`, `exploit_intel.py`, `VulnerabilityGroup`, `Contact`?**
  _High betweenness centrality (0.038) - this node is a cross-community bridge._
- **Are the 4 inferred relationships involving `VulnerabilityGroup` (e.g. with `Base` and `ScoreResult`) actually correct?**
  _`VulnerabilityGroup` has 4 INFERRED edges - model-reasoned connections that need verification._
- **Are the 26 inferred relationships involving `Base` (e.g. with `AppSetting` and `Contact`) actually correct?**
  _`Base` has 26 INFERRED edges - model-reasoned connections that need verification._
- **Are the 20 inferred relationships involving `CountBucket` (e.g. with `DigestGroupRow` and `DigestRecipient`) actually correct?**
  _`CountBucket` has 20 INFERRED edges - model-reasoned connections that need verification._
- **What connects `vuln-platform-backend` to the rest of the system?**
  _1 weakly-connected nodes found - possible documentation gaps or missing edges._