# Prioritization, remediation and scan sync

How a vulnerability is scored, given a deadline, tracked across rescans and reported, and
what is still missing.

## 1. Score (0–100)

Three metrics, weighted 40 / 40 / 20 by default (**Settings → Risk scoring**):

| Metric | What it measures |
|---|---|
| Threat rating | CrowdStrike's ExPRT level, placed within its band by the CVSS of the CVE that set it: Critical 0.85–1.0, High 0.62–0.84, Medium 0.32–0.60, Low 0.05–0.30. Exploit status is not part of the score; it only sets the floors below. |
| Node criticality | 1–10, in this order of precedence: per-asset label, then override or rule, then the telecom catalog, then the default of 5 |
| Blast radius | Hosts where it is open now, log-scaled: 1 host scores 0 and the cap (default 500 hosts) scores in full. It is recalculated whenever a rescan closes hosts. |

The bands never overlap, so the lowest Critical (CVSS 0) still outranks the highest High.
Within a level, a CVSS of 9.8 scores above 9.7.

**CrowdStrike lookup.** The sync asks CrowdStrike only about CVEs that appear in your scans.
It does not page through the whole Falcon estate. It works in batches of 200 CVEs:

1. Spotlight is queried with a `cve.id` filter. Paging stops once every CVE in the batch has
   been seen.
2. Falcon Intelligence is queried for any CVE that Spotlight did not rate.

Each batch is saved as soon as it finishes. A rate limit (HTTP 429) is retried, honouring the
`Retry-After` header. When the token expires, the sync logs in again.

- **Sync new CVEs** (it also runs every hour) skips any CVE that was looked up in the last
  24 hours, whether CrowdStrike knew it or not.
- **Full sync** looks up every scan CVE again.
- **After a broken connection or a restart**, both kinds of sync continue where they stopped.
  Every finished batch is recorded as looked up. A failed Full sync skips, on its next run,
  the CVEs it had already done.
- **A CVE found on many hosts** can fill Spotlight's page limit before the rest of its batch
  appears. When that happens, the CVEs not yet seen are asked about again on their own.
- With no CVEs in the scans, a sync finishes immediately without calling CrowdStrike.

**Public rating.** CVEs that CrowdStrike does not rate get a rating on the same
Critical/High/Medium/Low scale. The first rule that matches wins:

| Rating | Rule |
|---|---|
| Critical | Known exploited (CISA / VulnCheck KEV, GreyNoise, telecom watchlist), or a weaponized exploit for a CVSS 9.0+ CVE |
| High | Weaponized exploit (Metasploit / ExploitDB), or a public PoC for a CVSS 7.0+ CVE, or EPSS 10%+, or CVSS 9.0+ |
| Medium | Public PoC, or EPSS 1%+, or CVSS 7.0+, or a telecom weak-configuration pattern |
| Low | Anything else |

The breakdown ("Why this priority") and the CVEs tab show which rating was used: **ExPRT** or
**public**. For a public rating, they also list the facts behind it.

A compensating control lowers the score by its percentage. Only the largest applying control counts, and the total is capped at 50%.

**Bucket floors** are applied after the score:

| Condition | Floor |
|---|---|
| GreyNoise active exploitation | Critical |
| Exploited in the wild, on a node with criticality ≥ 8 | Critical |
| Exploited in the wild (KEV, CrowdStrike, telecom campaign or adversary) | High |
| Weaponized exploit for a severe CVE (CVSS ≥ 7 or ExPRT High/Critical) | High |
| Weaponized exploit for a lower-severity CVE; telecom weak configuration | Medium |

## 2. Telecom context

- **Node catalog:** 86 network-function types, each rated 1–5 on service impact, data
  sensitivity, exposure, control reach and regulatory weight. One formula turns the ratings
  into criticality. Inventory names are matched automatically (vHSS-FE → HSS). Anything not
  matched is listed with suggestions and can be mapped with one dropdown. The catalog, the
  mapping and the method can be downloaded as Excel.
- **Telecom intel:** a watchlist of CVEs used against operators (seeded, editable,
  importable from CSV), plus weak-configuration patterns for findings with no CVE (default
  credentials, SNMP public, telnet, exposed signalling or management, Smart Install, end of
  life).

## 3. Assets and scans

- **Asset identity** is resolved within the LOB, since each domain has its own scanner. The
  order is: scanner host UUID, FQDN, NetBIOS, MAC, then IP.
  - IP is used only when nothing contradicts it.
  - So a VM and its KVM host, or a server and its iLO, sharing an IP stay separate assets.
  - A host reported by name once and by IP only later stays one asset.
- **Every host in every scan** gets a scan record, even with no findings. The record holds
  when it was scanned, whether the scan was credentialed, and whether the result was
  complete. The Assets page shows last scanned, credentialed and scan count, and each asset
  has a scan history tab.
- **Open / fixed per host** is replayed from scan history:
  - A vulnerability is fixed on a host when a later, complete, comparable scan of that host
    no longer reports it.
  - A .nessus result is complete. A CSV export is complete only if it kept the
    scan-information plugin (19506).
  - An uncredentialed rescan does not confirm a credentialed detection is fixed.
  - A vulnerability closes automatically when it is fixed on all of its hosts. It reopens if
    it is found again.
  - Its first-seen date comes from the earliest scan, so deadlines never restart.
- **Regrouping** (after an inventory upload or a scan deletion) is done in place. Status,
  vendor follow-up, history and tickets are kept.

### Tenable Security Center sync (Settings → Scanner sync)

- API keys are entered once.
- Every completed scan result in the lookback window is downloaded as .nessus and imported
  through the same path as an upload.
- Each result is imported once.
- **LOB routing rules** decide which LOB a result goes to: "Repository is …" or "Scan name
  contains …". The first matching rule wins. Results that match no rule are skipped and
  listed.
- The pull runs on a schedule when switched on.

## 4. Remediation

- **Deadlines:** days from first seen, set per priority (default 7 / 30 / 60 / 90). Nodes
  with criticality ≥ 8 get half.
- **States:** overdue, due soon, on track, exception, resolved.
- **Status categories:** "Solution available – rollout pending", "Solution not available",
  "No remark" (every new vulnerability starts here), and "Resolved".
- **Vendor follow-up** applies under "Solution not available": record the vendor, case
  reference and next follow-up date, and the owner is emailed automatically when it is due.
- **Event log:** every vulnerability keeps a history of status changes, follow-ups, notes,
  automatic closures and reopens.

## 5. Exceptions (SOD)

- **Register** on the Exceptions page. Each exception has a reference, status, approver,
  expiry and scope. The scope can be CVEs, plugin IDs, a name, hosts/IPs, node types, LOBs,
  or specific vulnerabilities.
- **Getting exceptions in:**
  - by hand;
  - from Excel/CSV, using the default template or any register with its columns mapped
    (the mapping is suggested from the headers);
  - from ServiceNow (Table API, mapped fields, scheduled).
- **Matching:** all three sources upsert on the reference.
- **Effect:** an approved, in-date exception moves covered vulnerabilities out of the
  overdue count.

## 6. Dashboard

Three counts are used everywhere:

| Count | Meaning |
|---|---|
| Total vulnerabilities | every vulnerability on every host (Log4Shell on 40 hosts = 40) |
| Unique vulnerabilities | after dedup (one per vulnerability / node type / LOB) |
| Unique CVEs | distinct CVE IDs; lower, because many scanner findings have no CVE |

**Trends** shows any of the three as **new**, **remediated** or **open** (a snapshot at the
end of each period):

- **Period:** last 7 / 30 days, this or last month, last 3 / 6 / 12 months, or any from–to
  range.
- **Interval:** daily, weekly, monthly or automatic.
- **Filters:** priority, status, LOB, OEM, node type.
- **Split:** by any of those.
- **Display:** bars, stacked bars, line, area or table, with CSV download.


The dashboard can be filtered to one LOB. It shows:

- open vulnerabilities, unique CVEs, overdue, and exploited in the wild;
- open vulnerabilities by priority;
- **remediated** this week and this month, with how many were verified by rescan, host
  fixes and the remediation rate;
- new this month, mean days to close, exceptions, awaiting vendor;
- assets not scanned in 30 days, and assets whose last scan was uncredentialed;
- a 12-week chart of new vs remediated;
- a breakdown by LOB, OEM, node type, owner, or any inventory field such as MSP.

**Remediated** means closed in the period:

- **Verified:** a rescan no longer finds the vulnerability on any of its hosts.
- **Manual:** marked resolved by a person.

**Host fixes** count each vulnerability-host pair a rescan confirmed fixed.

### Vulnerabilities page and explanations

- The tabs follow the dedup chain:
  - **Raw:** what the scanner reported.
  - **Unique:** after dedup, ranked by risk score.
  - **CVEs:** one row per CVE. It shows the highest priority, open hosts, ExPRT, CVSS, EPSS, KEV and telecom watchlist status. Expanding a row lists the vulnerabilities that carry the CVE.
- Every row of **Why this priority** opens to show how it was worked out:
  - **Node criticality:** which source won, the catalog entry, its five ratings and the formula with numbers.
  - **CVE risk:** CrowdStrike's view, plus CVSS (decoded vector), EPSS and KEV beside it.
  - **Exploit evidence:** every piece found, with its strength, source and links.
  - **Hosts:** the number of open hosts.

### Node criticality workbook

**Download Excel** on the Node criticality page lists every inventory node type. The editable columns are:

- **Read as:** a catalog dropdown.
- **Override:** a criticality from 1 to 10.
- **Five factor ratings:** each 1 to 5, pre-filled from the catalog.

**Upload Excel** applies the changes:

- **Mappings and overrides** are applied as entered.
- **Changed ratings** create a rating for that inventory value only. The catalog entry and other node types are not affected.

## 7. AI

No model is used anywhere in prioritization. The AI risk score, AI ranking, AI batch test
pages, AI remediation suggestions and the model-failure notice have been removed. The only
remaining model code is the optional summary of email replies in the remediation mailbox,
which is off unless that mailbox is configured.

## 8. Not done / not verified

- **Tenable.sc and ServiceNow** have not been tested against a real instance; they were
  tested against simulated responses only. Before relying on them:
  - Run **Test** in each.
  - Check that a pulled .nessus contains the host UUID tag. The asset identity code looks
    for `host-uuid` and similar tags. All tags are stored on each scan record, so this can
    be corrected later.
- **SOD template:** the default template is a proposal. Replace it once the real register
  format is agreed. Any format can already be imported through column mapping.
- **Not built yet:**
  - per-asset network zone (internet, roaming, management) as a scoring input;
  - port reachability;
  - redundancy;
  - vendor PSIRT feeds;
  - CVSS v4.
- **Security:** there is no login, roles or audit log. Anyone who can reach the UI can
  change settings and credentials.
- **Pre-existing breakage:** `tests/test_jira_sync.py` and `JiraSettingsPanel.tsx` fail
  because the Jira settings functions they import are missing.
