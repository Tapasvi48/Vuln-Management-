# Prioritization, remediation and scan sync

How a vulnerability is scored, given a deadline, tracked across rescans and reported, and
what is still missing.

## 1. Score (0–100)

Four signals, each normalised to 0–1 and weighted. Weights are set in
**Settings → Risk scoring** and always rescale to 100.

| Signal | Default | What it measures |
|---|---|---|
| Exploit evidence | 30 | Strongest of: GreyNoise, CrowdStrike "actively used", CISA KEV, telecom campaign watchlist, telecom-targeting adversary, VulnCheck KEV, Metasploit/ExploitDB, telecom weak configuration, PoC feeds |
| CVE risk | 30 | CrowdStrike ExPRT rating. Without one: EPSS percentile and CVSS blended 50/50 |
| Node criticality | 30 | 1–10, from a per-asset label, then an explicit override, then the telecom catalog |
| Hosts affected | 10 | Open hosts, log-scaled |

CVE risk is one signal on purpose. ExPRT already combines CVSS (attack vector, privileges,
user interaction), exploit prediction and exploit status, so scoring EPSS and CVSS beside it
would count the same facts twice. The finding drawer shows the decoded CVSS vector
("Remote, no login needed, no user action") next to the rating.

A compensating control lowers the score by its percentage. Only the largest applying
control counts, and the total is capped at 50% by default.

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
- **Awaiting vendor:** records the vendor, case reference and next follow-up date. The owner
  is emailed automatically when a follow-up is due.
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

## 7. Not done / not verified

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
