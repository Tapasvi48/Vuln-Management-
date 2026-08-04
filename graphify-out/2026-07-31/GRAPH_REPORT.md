# Graph Report - vuln-platform  (2026-07-30)

## Corpus Check
- 132 files · ~56,100 words
- Verdict: corpus is large enough that graph structure adds value.

## Summary
- 1054 nodes · 2453 edges · 66 communities (58 shown, 8 thin omitted)
- Extraction: 96% EXTRACTED · 4% INFERRED · 0% AMBIGUOUS · INFERRED: 90 edges (avg confidence: 0.65)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- routes/grouping_settings.py
- routes/inventory.py
- Base
- routes/vulnerability_groups.py
- routes/lobs.py
- client.ts
- dependencies
- routes/ai_settings.py
- LobWorkspacePage.tsx
- exploit_intel.py
- ingestion/pipeline.py
- routes/sop_rules.py
- App.tsx
- routes/templates.py
- compilerOptions
- RankedResultsPage.tsx
- VulnerabilityGroupsPage.tsx
- backend service (FastAPI container)
- PageHeader.tsx
- DashboardPage.tsx
- SopRulesPage.tsx
- TemplateSettingsPage.tsx
- Pydantic
- graphify
- routes/scoring_weights.py
- defusedxml (secure XML parsing)
- httpx (async HTTP client)
- openpyxl (Excel I/O)
- tenacity (retry library)
- vuln-platform-backend
- routes/exploit_settings.py
- Session
- prioritization/pipeline.py
- ExploitabilitySettingsPage.tsx
- AiSettingsPage.tsx
- grouping/pipeline.py
- threat_intel.py
- routes/scans.py
- inventory_matcher.py
- settings_store.py
- upload_scan
- sop_matcher.py
- get_secret
- VulnerabilityGroup
- navConfig.ts
- schemas/exploit_settings.py
- 0010_field_source_provenance.py

## God Nodes (most connected - your core abstractions)
1. `Base` - 31 edges
2. `score_dedup_key()` - 31 edges
3. `set_setting()` - 19 edges
4. `CountBucket` - 18 edges
5. `get_scoring_config()` - 18 edges
6. `RawFinding` - 17 edges
7. `get_exploit_intel_config()` - 17 edges
8. `reprioritize_batch()` - 16 edges
9. `run_rank_test()` - 16 edges
10. `compilerOptions` - 16 edges

## Surprising Connections (you probably didn't know these)
- `anthropic SDK` --semantically_similar_to--> `Ollama AI integration (OLLAMA_BASE_URL / AI_MODEL)`  [INFERRED] [semantically similar]
  backend/requirements.txt → docker-compose.yml
- `backend service (FastAPI container)` --references--> `Uvicorn`  [EXTRACTED]
  docker-compose.yml → backend/requirements.txt
- `SQLAlchemy` --conceptually_related_to--> `db service (Postgres 16)`  [INFERRED]
  backend/requirements.txt → docker-compose.yml
- `backend service (FastAPI container)` --references--> `Alembic`  [EXTRACTED]
  docker-compose.yml → backend/requirements.txt
- `psycopg (PostgreSQL driver)` --shares_data_with--> `db service (Postgres 16)`  [INFERRED]
  backend/requirements.txt → docker-compose.yml

## Import Cycles
- None detected.

## Hyperedges (group relationships)
- **Three-service Docker Compose deployment (db, backend, frontend)** — docker_compose_db, docker_compose_backend, docker_compose_frontend, docker_compose_db_data [EXTRACTED 1.00]
- **Backend Python web stack (FastAPI + Uvicorn + SQLAlchemy + Alembic + psycopg)** — backend_requirements_fastapi, backend_requirements_uvicorn, backend_requirements_sqlalchemy, backend_requirements_alembic, backend_requirements_psycopg [INFERRED 0.85]

## Communities (66 total, 8 thin omitted)

### Community 0 - "routes/grouping_settings.py"
Cohesion: 0.17
Nodes (25): get_dedup_fields_setting(), get_node_type_criticality_setting(), get_prioritization_tiers_setting(), get, post, put, Session, Rebuilds every LOB's VulnerabilityGroups against the current dedup_fields… (+17 more)

### Community 1 - "routes/inventory.py"
Cohesion: 0.07
Nodes (62): _counts_by(), _field_expr(), get_breakdown(), get_dashboard_summary(), CountBucket, get, Session, Vulnerability status split by a template field (person/OEM/etc.) within a LOB… (+54 more)

### Community 2 - "Base"
Cohesion: 0.18
Nodes (12): Base, AppSetting, Runtime, admin-editable settings stored as key -> JSONB value. Backs the AI…, InventoryImport, An uploaded inventory spreadsheet (CSV/XLSX) scoped to one LOB. On upload we…, NotificationLog, Record of an owner-notification email attempt for a VulnerabilityGroup.…, Admin-defined prioritization rule book, evaluated before AI scoring. Rules are… (+4 more)

### Community 3 - "routes/vulnerability_groups.py"
Cohesion: 0.07
Nodes (57): get_vulnerability_group(), _groups_with_uninventoried_hosts(), list_vulnerability_groups(), notify_owner(), preview_priority(), BackgroundTasks, get, patch (+49 more)

### Community 4 - "routes/lobs.py"
Cohesion: 0.17
Nodes (19): create_lob(), delete_lob(), get_lob(), list_lobs(), delete, get, patch, post (+11 more)

### Community 5 - "client.ts"
Cohesion: 0.05
Nodes (50): AiSettings, apiClient, AssetDetail, AssetListResponse, AssetSummary, ConflictingGroupRow, DashboardBreakdown, DashboardSummary (+42 more)

### Community 6 - "dependencies"
Cohesion: 0.05
Nodes (42): axios, @emotion/react, @emotion/styled, dependencies, axios, @emotion/react, @emotion/styled, @mui/icons-material (+34 more)

### Community 7 - "routes/ai_settings.py"
Cohesion: 0.10
Nodes (36): get_ai_models(), get_ai_settings(), get, post, put, Session, test_ai_connection(), update_ai_settings() (+28 more)

### Community 8 - "LobWorkspacePage.tsx"
Cohesion: 0.10
Nodes (31): applyInventoryMapping(), ColumnMapping, deleteInventory(), getDashboardBreakdown(), getLob(), InventoryImport, InventoryUpload, listInventory() (+23 more)

### Community 9 - "exploit_intel.py"
Cohesion: 0.15
Nodes (25): ExploitRef, GreyNoiseCache, Bulk 'a public exploit/PoC exists' + VulnCheck KEV membership, keyed by CVE.…, Per-CVE GreyNoise active-exploitation telemetry, cached on a TTL (key required)., _bulk_refresh_due(), CveIntel, _fetch_exploitdb_links(), _fetch_greynoise_cve() (+17 more)

### Community 10 - "ingestion/pipeline.py"
Cohesion: 0.13
Nodes (28): _clean(), _normalize_header(), parse_nessus_csv_file(), Parser for Nessus/Tenable.sc CSV scan exports. Column layout is not fixed -…, Parse a Nessus/Tenable.sc CSV scan export, yielding one record per row., _severity_from_risk(), _split_cves(), _to_bool() (+20 more)

### Community 11 - "routes/sop_rules.py"
Cohesion: 0.12
Nodes (22): Anthropic, create_sop_rule(), delete_sop_rule(), list_sop_rules(), delete, get, patch, post (+14 more)

### Community 12 - "App.tsx"
Cohesion: 0.16
Nodes (14): AssetFilters, Finding, getHost(), listFindings(), listHosts(), App(), AssetDetailDialog(), queryClient (+6 more)

### Community 13 - "routes/templates.py"
Cohesion: 0.16
Nodes (19): create_field(), delete_field(), list_fields(), delete, get, patch, post, Session (+11 more)

### Community 14 - "compilerOptions"
Cohesion: 0.09
Nodes (21): compilerOptions, allowImportingTsExtensions, isolatedModules, jsx, lib, module, moduleResolution, noEmit (+13 more)

### Community 15 - "RankedResultsPage.tsx"
Cohesion: 0.15
Nodes (19): BatchScoreResult, getRankTestStatus(), listVulnerabilityGroups(), PriorityPreview, startRankTestRun(), stopPrioritization(), PRIORITY_SOURCE_LABEL, RankedResultsTable() (+11 more)

### Community 16 - "VulnerabilityGroupsPage.tsx"
Cohesion: 0.17
Nodes (18): getReprioritizeStatus(), getVulnerabilityGroup(), notifyOwner(), previewPriority(), reprioritizeAll(), reprioritizeBatch(), updateVulnerabilityGroup(), VulnerabilityGroupFilters (+10 more)

### Community 17 - "backend service (FastAPI container)"
Cohesion: 0.11
Nodes (20): Alembic, anthropic SDK, cpe (CPE identifier parsing), FastAPI, psycopg (PostgreSQL driver), python-multipart (file upload parsing), SQLAlchemy, Uvicorn (+12 more)

### Community 18 - "PageHeader.tsx"
Cohesion: 0.21
Nodes (14): createLob(), deleteLob(), deleteScan(), LineOfBusiness, listLobs(), listScans(), updateLob(), uploadScan() (+6 more)

### Community 19 - "DashboardPage.tsx"
Cohesion: 0.08
Nodes (44): BreakdownRow, CountBucket, getDashboardSummary(), CategoryBreakdownChart(), ChartCard(), ChartEmptyState(), ChartTokens, compactNumber() (+36 more)

### Community 20 - "SopRulesPage.tsx"
Cohesion: 0.25
Nodes (10): createSopRule(), deleteSopRule(), listSopRules(), SopRule, updateSopRule(), AddRuleForm(), BUCKETS, MATCH_TYPES (+2 more)

### Community 21 - "TemplateSettingsPage.tsx"
Cohesion: 0.25
Nodes (9): createTemplateField(), deleteTemplateField(), updateTemplateField(), VulnFieldDefinition, AddFieldForm(), FIELD_TYPES, FieldRow(), LOAD_BEARING_SYSTEM_FIELDS (+1 more)

### Community 38 - "routes/scoring_weights.py"
Cohesion: 0.17
Nodes (22): _config_out(), get_config(), preview_score(), get, post, put, Session, Read/write the deterministic scoring weights, plus a live preview. The preview… (+14 more)

### Community 48 - "routes/exploit_settings.py"
Cohesion: 0.14
Nodes (26): ApiKeyStatus, _cache_stats(), get_exploit_intel_settings(), get_intel_sources(), _key_status(), _mask(), _peek(), put (+18 more)

### Community 49 - "Session"
Cohesion: 0.22
Nodes (18): _apply_score_result(), prioritize_dedup_keys(), VulnerabilityGroup, Scores every VulnerabilityGroup sharing each dedup_key, writing the same…, Re-runs prioritization for every existing VulnerabilityGroup, in the…, run_reprioritize_all(), Session, Background job for the Prioritization Test POC: score a hand-picked batch of… (+10 more)

### Community 50 - "prioritization/pipeline.py"
Cohesion: 0.15
Nodes (22): _breakdown_dict(), _bucket_floor(), _build_rationale(), _collect_plugin_ids(), _evidence_set(), _joined_instances_query(), Session, _raise_to_floor() (+14 more)

### Community 51 - "ExploitabilitySettingsPage.tsx"
Cohesion: 0.12
Nodes (19): ApiKeyStatus, ExploitIntelSettings, ExploitIntelSettingsUpdate, ExploitTestResult, getExploitIntelSettings(), IntelSourceId, IntelSourceStatus, listIntelSources() (+11 more)

### Community 52 - "AiSettingsPage.tsx"
Cohesion: 0.17
Nodes (17): AiTestResult, getAiSettings(), getDedupFields(), listAiModels(), rebuildGroups(), testAiConnection(), updateAiSettings(), updateDedupFields() (+9 more)

### Community 53 - "grouping/pipeline.py"
Cohesion: 0.21
Nodes (17): compute_dedup_key(), compute_group_key(), group_scan_findings(), _merge_aggregates(), _norm(), Session, UUID, VulnerabilityGroup (+9 more)

### Community 54 - "threat_intel.py"
Cohesion: 0.15
Nodes (20): EpssCache, KevEntry, Local mirror of FIRST.org EPSS scores, keyed by CVE, refreshed on a TTL., Local mirror of the CISA Known Exploited Vulnerabilities catalog, keyed by CVE., _fetch_epss_batch(), get_epss_scores(), retry, Session (+12 more)

### Community 55 - "routes/scans.py"
Cohesion: 0.14
Nodes (16): list_findings(), get, Session, Settings, get_db(), Session, One row per host+plugin record, exactly as extracted from the scan file., RawFinding (+8 more)

### Community 56 - "inventory_matcher.py"
Cohesion: 0.31
Nodes (10): _apply_fields(), _build_host_index(), Session, UUID, Match an inventory spreadsheet to scanned hosts and stamp template fields onto…, run_inventory_match(), HostAsset, A scanned host, classified by node type / LOB / owner for grouping and… (+2 more)

### Community 57 - "settings_store.py"
Cohesion: 0.14
Nodes (25): bucket_for_score(), compute_score(), _norm_epss(), _norm_host_count(), normalize_evidence_tiers(), normalize_options(), normalize_thresholds(), normalize_weights() (+17 more)

### Community 58 - "upload_scan"
Cohesion: 0.18
Nodes (17): delete_scan(), delete_scan_data(), get_scan(), list_scans(), BackgroundTasks, delete, get, post (+9 more)

### Community 59 - "sop_matcher.py"
Cohesion: 0.47
Nodes (5): find_matching_sop_rule(), Session, Matches a vulnerability against the admin-defined SOP rule book. Rules are…, _rule_matches(), SopRule

### Community 61 - "get_secret"
Cohesion: 0.17
Nodes (16): last_checked(), get, post, Probes one feed and reports ok/failure with a usable detail message. Never…, Server clock, so the UI can render "as of" next to a status table it just…, Removes any literal secret from text before it goes into a response or a log…, _scrub(), _test_cisa_kev() (+8 more)

### Community 62 - "VulnerabilityGroup"
Cohesion: 0.21
Nodes (10): The deduplicated vulnerability record shown in the UI: one node_type + LOB +…, One (host, finding) occurrence rolled into a VulnerabilityGroup., VulnerabilityGroup, VulnerabilityGroupInstance, Everything prioritize_dedup_keys writes onto a dedup_key's groups. Returned,…, All exploitation/severity signals gathered for one dedup_key's CVE set., True if any external feed (not the LLM) evidences exploitation/PoC., ScoreResult (+2 more)

### Community 63 - "navConfig.ts"
Cohesion: 0.31
Nodes (8): AppShell(), NavItem, PRIMARY_NAV, primaryNavValue(), SETTINGS_NAV_GROUPS, SETTINGS_NAV_ITEMS, settingsNavValue(), SettingsLayout()

### Community 64 - "schemas/exploit_settings.py"
Cohesion: 0.27
Nodes (9): ApiKeyStatus, ExploitIntelSettingsUpdate, IntelSourcesOut, IntelSourceStatus, BaseModel, Wire shapes for the Exploitability / Threat-Intel settings panel. SECURITY: no…, Non-reversible description of a stored credential., Write-only patch. An omitted (or blank) key field means "leave the stored key… (+1 more)

## Knowledge Gaps
- **133 isolated node(s):** `vuln-platform-backend`, `name`, `private`, `version`, `type` (+128 more)
  These have ≤1 connection - possible missing edges or undocumented components.
- **8 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `score_dedup_key()` connect `prioritization/pipeline.py` to `routes/vulnerability_groups.py`, `routes/ai_settings.py`, `exploit_intel.py`, `Session`, `threat_intel.py`, `settings_store.py`, `sop_matcher.py`, `VulnerabilityGroup`?**
  _High betweenness centrality (0.020) - this node is a cross-community bridge._
- **Why does `Base` connect `Base` to `exploit_intel.py`, `grouping/pipeline.py`, `threat_intel.py`, `routes/scans.py`, `inventory_matcher.py`, `VulnerabilityGroup`?**
  _High betweenness centrality (0.011) - this node is a cross-community bridge._
- **Why does `RawFinding` connect `routes/scans.py` to `routes/inventory.py`, `Base`, `ingestion/pipeline.py`, `prioritization/pipeline.py`, `grouping/pipeline.py`, `VulnerabilityGroup`?**
  _High betweenness centrality (0.010) - this node is a cross-community bridge._
- **Are the 17 inferred relationships involving `Base` (e.g. with `AppSetting` and `NormalizedFinding`) actually correct?**
  _`Base` has 17 INFERRED edges - model-reasoned connections that need verification._
- **Are the 8 inferred relationships involving `CountBucket` (e.g. with `HostDetailOut` and `HostListResponse`) actually correct?**
  _`CountBucket` has 8 INFERRED edges - model-reasoned connections that need verification._
- **What connects `vuln-platform-backend`, `name`, `private` to the rest of the system?**
  _133 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `routes/inventory.py` be split into smaller, more focused modules?**
  _Cohesion score 0.06606990622335891 - nodes in this community are weakly interconnected._