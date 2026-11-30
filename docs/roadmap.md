# Where the platform stands, and what is left

Compared against what vulnerability-management and prioritisation platforms typically
provide (Tenable One, Qualys VMDR, Vulcan, Brinqa, Kenna, Wiz).

## In place

| Area | What exists |
|---|---|
| Ingestion | Tenable .nessus, CSV and Excel uploads. Tenable Security Center auto-sync, routed to a LOB by repository, scan name or IP range. Assets identified by scanner UUID, then FQDN, NetBIOS, MAC, IP. Inventory upload, so assets with no scan are known too. |
| Deduplication | Same plugin on the same node type and OEM is one vulnerability per LOB. Per-host open/fixed state is replayed from scan history. |
| Prioritisation | Threat rating (CrowdStrike ExPRT placed within its level by CVSS, or a public rating), node criticality (telecom catalog, rules, labels) and blast radius, weighted 40/40/20. Floors for exploited-in-the-wild. Compensating controls and SOP rules. |
| Threat intel | CrowdStrike Spotlight and Intelligence. Public sources: CISA KEV, EPSS, ExploitDB, Metasploit, Nuclei, PoC-in-GitHub, NVD. Health and Test per source. One "Sync intel" action. |
| Remediation | SLA deadlines per priority, solution status, vendor follow-up, auto-close and reopen on rescan, exceptions (SOD) with ServiceNow sync. **Assignee**, **bulk status and assignment**, **CSV export** of any view. **Tickets**: raise from one or many vulnerabilities, Open → In progress → Waiting on vendor → Resolved, comments and timeline; **Verified** automatically when a rescan closes every vulnerability on the ticket, and reopened if a rescan finds one again. |
| Access | Sign-in with first-run admin setup; roles: admin, analyst, viewer, OEM, MSP. OEM / MSP partners use a portal showing only the tickets assigned to their organization, where they set progress, comment and set solution status. Active Directory sign-in (LDAP) with a test. Forced password change at first sign-in. |
| Reporting | Dashboard (KPIs, opened vs fixed, priority mix, top risks, by LOB / node type / OEM, remediation SLA), trend analytics, PDF report per LOB. |
| Scale | Set-based ingestion; tables paged and filtered on the server; background scoring with progress. |

## Pending

In rough order of value.

1. **Finer access control.**
   - Done: sign-in, roles (admin, analyst, viewer, OEM, MSP), Active Directory (LDAP)
     sign-in, the OEM / MSP portal, and real names on every ticket and vulnerability event.
   - Still to add: limiting analysts to their own LOBs (the field exists but is not
     enforced yet), SSO through SAML/OIDC, and a full audit log of settings changes.
2. **External ticketing.**
   - Internal tickets exist, with an external reference field.
   - Not done yet: creating and syncing the ticket in Jira or ServiceNow itself (the Jira
     sync is broken and its tests are skipped).
3. **Ticket burn-down.**
   - Tickets already group vulnerabilities under an owner and a due date.
   - Still to add: progress over time (hosts fixed per day) and an SLA view per assignee.
4. **Notifications.**
   - Today: an email digest exists.
   - Needed: per-assignee digests of overdue and due-soon items, a weekly summary for the
     CISO, and optionally a Teams/Slack webhook.
5. **Exposure context.**
   - Add internet-facing or zone (core, RAN, management, roaming) and port reachability
     per asset as score inputs.
   - Reference platforms weight internet-exposed assets heavily.
6. **Tenable VPR.**
   - The value is read from scan files but not used.
   - For findings without a CVE it would be a better threat signal than severity alone.
7. **Vendor advisories.**
   - Ingest PSIRT feeds (Cisco, Ericsson, Nokia, Huawei).
   - This would rate network-element CVEs that neither CrowdStrike nor NVD cover well.
8. **Saved views.**
   - Save a filter combination (for example "Critical on MME, unassigned") and share it.
9. **Scheduled reports.**
   - Email the dashboard or a LOB PDF on a schedule.
10. **CVSS v4,** and EPSS history (trend per CVE).

## Known limits

- **LOB workspace host table:** loads up to 50k hosts per LOB in one response.
- **Remediation deadlines:** works out deadline state in Python for every vulnerability on
  each request. This is fine to tens of thousands of vulnerabilities; beyond that, the
  state should be stored and indexed.
- **Per-CVE public lookups:** GitHub and NVD are rate-limited. A large first import fills
  them in the background over hours; an NVD key makes this about 10× faster.
