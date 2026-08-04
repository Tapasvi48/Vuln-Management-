/**
 * Demo fixtures for the console screens.
 *
 * These exist because the console shows things the backend does not model yet: there is
 * no remediation-plan entity, no per-scanner attribution on a finding, and no EPSS value
 * per plan. Rather than fake those inside the API layer — where they would be
 * indistinguishable from real data — they live here, clearly marked, and are imported
 * only by the pages that need them.
 *
 * Everything the real backend DOES return (LOBs, unique vulnerabilities, solution status)
 * should be read from the API instead. `DEMO_LOB` below is the worked example the brief
 * asked for: twenty vulnerabilities inside one line of business.
 */

export type DemoSeverity = "Critical" | "High" | "Medium" | "Low";

/** The three-value axis the platform actually stores (see models/solution_status.py). */
export type DemoSolutionStatus = "solution_available" | "solution_not_available" | "resolved";

export interface DemoVulnerability {
  id: string;
  name: string;
  cve: string;
  asset: string;
  source: string;
  cvss: number;
  severity: DemoSeverity;
  age: string;
  plan: string;
  solutionStatus: DemoSolutionStatus;
  epss: number;
  kev: boolean;
}

/** The line of business the worked example belongs to. */
export const DEMO_LOB = "Capital Markets";

/**
 * Twenty unique vulnerabilities in Capital Markets.
 *
 * Deliberately mixed: five scanners, every severity, and all three solution states — a
 * fixture where everything is Critical/unfixed makes the filters and the status meter
 * look like they work when they have never been exercised.
 */
export const DEMO_VULNERABILITIES: DemoVulnerability[] = [
  { id: "v01", name: "A Spring MVC or WebFlux application running on JDK 9+ may be vulnerable", cve: "CVE-2022-22965", asset: "prod-market-data-feed-01", source: "Wiz",         cvss: 9.8, severity: "Critical", age: "2 months ago", plan: "Patch Spring4Shell RCE",                 solutionStatus: "solution_available",     epss: 94.4, kev: true },
  { id: "v02", name: "In Progress MOVEit Transfer before 2021.0.6 SQL injection",               cve: "CVE-2023-34362", asset: "prod-trade-blotter-14",   source: "CrowdStrike", cvss: 9.8, severity: "Critical", age: "2 months ago", plan: "Patch MOVEit Transfer SQL Injection",     solutionStatus: "solution_available",     epss: 97.1, kev: true },
  { id: "v03", name: "The Java OpenWire protocol marshaller is vulnerable to RCE",              cve: "CVE-2023-46604", asset: "uat-settlement-01",       source: "SentinelOne", cvss: 9.8, severity: "Critical", age: "2 months ago", plan: "Upgrade Apache ActiveMQ to 5.18.3",       solutionStatus: "solution_not_available", epss: 96.8, kev: true },
  { id: "v04", name: "In PHP versions 8.1.* before 8.1.29, CGI argument injection",             cve: "CVE-2024-4577",  asset: "prod-web-frontend-04",    source: "CrowdStrike", cvss: 9.8, severity: "Critical", age: "2 months ago", plan: "Patch PHP CGI Argument Injection",        solutionStatus: "solution_available",     epss: 93.2, kev: true },
  { id: "v05", name: "Deserialization of untrusted data in Apache Log4j2",                      cve: "CVE-2021-44228", asset: "prod-online-banking-app-02", source: "Tenable.io", cvss: 9.8, severity: "Critical", age: "3 months ago", plan: "Upgrade Log4j2 to 2.17.1",                solutionStatus: "resolved",               epss: 97.5, kev: true },
  { id: "v06", name: "An attacker can manipulate Struts file upload parameters",                cve: "CVE-2023-50164", asset: "prod-kafka-broker-16",    source: "CrowdStrike", cvss: 9.8, severity: "Critical", age: "2 months ago", plan: "Patch Apache Struts Path Traversal",      solutionStatus: "solution_available",     epss: 88.4, kev: true },
  { id: "v07", name: "This flaw makes curl overflow a heap based buffer in SOCKS5",             cve: "CVE-2023-38545", asset: "prod-analyst-laptop-12",  source: "Tenable.io",  cvss: 9.8, severity: "Critical", age: "2 months ago", plan: "Patch libcurl SOCKS5 heap overflow",      solutionStatus: "solution_available",     epss: 41.6, kev: false },
  { id: "v08", name: "The Server service in Microsoft Windows allows remote code execution",    cve: "CVE-2008-4250",  asset: "prod-trade-blotter-04",   source: "Tenable.io",  cvss: 9.8, severity: "Critical", age: "8 months ago", plan: "Patch MS08-067 Server Service RCE",       solutionStatus: "solution_not_available", epss: 97.5, kev: true },
  { id: "v09", name: "Improper input validation in Ivanti Connect Secure",                      cve: "CVE-2024-21887", asset: "uat-vpn-gateway-03",      source: "Wiz",         cvss: 9.1, severity: "Critical", age: "1 month ago",  plan: "Patch Ivanti command injection",          solutionStatus: "solution_available",     epss: 91.2, kev: true },
  { id: "v10", name: "Atlassian Confluence Data Center broken access control",                  cve: "CVE-2023-22515", asset: "prod-risk-engine-17",     source: "SentinelOne", cvss: 9.8, severity: "Critical", age: "2 months ago", plan: "Patch Confluence broken access control",  solutionStatus: "resolved",               epss: 89.0, kev: true },
  { id: "v11", name: "Windows MSHTML Platform Spoofing Vulnerability",                          cve: "CVE-2024-43461", asset: "prod-build-agent-15",     source: "CrowdStrike", cvss: 8.8, severity: "High",     age: "2 months ago", plan: "",                                        solutionStatus: "solution_not_available", epss: 62.1, kev: false },
  { id: "v12", name: "Out of bounds write in ANGLE in Google Chrome",                           cve: "CVE-2024-7971",  asset: "prod-settlement-01",      source: "SentinelOne", cvss: 8.8, severity: "High",     age: "2 months ago", plan: "",                                        solutionStatus: "solution_available",     epss: 44.9, kev: false },
  { id: "v13", name: "An issue was discovered in OpenSSH server (regreSSHion)",                 cve: "CVE-2024-6387",  asset: "prod-ci-runner-02",       source: "CrowdStrike", cvss: 8.1, severity: "High",     age: "2 months ago", plan: "",                                        solutionStatus: "solution_not_available", epss: 38.7, kev: false },
  { id: "v14", name: "Microsoft/Muzic Remote Code Execution Vulnerability",                     cve: "CVE-2024-49063", asset: "prod-wire-validator-09",  source: "Tenable.io",  cvss: 8.4, severity: "High",     age: "2 months ago", plan: "",                                        solutionStatus: "solution_not_available", epss: 21.4, kev: false },
  { id: "v15", name: "NTLM Hash Disclosure Spoofing Vulnerability",                             cve: "CVE-2024-43451", asset: "J1-RTORRES",              source: "Qualys",      cvss: 6.5, severity: "High",     age: "2 months ago", plan: "Patch CVE-2024-43451 on Windows",         solutionStatus: "solution_available",     epss: 54.3, kev: true },
  { id: "v16", name: "Applications that use UriComponentsBuilder to parse an external URL",     cve: "CVE-2024-22243", asset: "uat-etl-worker-03",       source: "CrowdStrike", cvss: 8.1, severity: "Medium",   age: "3 months ago", plan: "",                                        solutionStatus: "resolved",               epss: 12.8, kev: false },
  { id: "v17", name: ".NET and Visual Studio Remote Code Execution Vulnerability",              cve: "CVE-2025-21172", asset: "J1-JKINSER",              source: "Qualys",      cvss: 7.5, severity: "Medium",   age: "1 month ago",  plan: "",                                        solutionStatus: "solution_not_available", epss: 9.6,  kev: false },
  { id: "v18", name: "Issue summary: applications performing certificate name checks",          cve: "CVE-2024-6119",  asset: "prod-settlement-04",      source: "SentinelOne", cvss: 7.5, severity: "Low",      age: "2 months ago", plan: "",                                        solutionStatus: "resolved",               epss: 4.2,  kev: false },
  { id: "v19", name: "Insufficient entropy in session token generation",                        cve: "CVE-2024-31497", asset: "prod-ach-batch-01",       source: "Wiz",         cvss: 5.9, severity: "Low",      age: "4 months ago", plan: "",                                        solutionStatus: "solution_available",     epss: 3.1,  kev: false },
  { id: "v20", name: "Verbose error message discloses stack trace to unauthenticated caller",   cve: "CVE-2023-41080", asset: "prod-reporting-api-07",   source: "Tenable.io",  cvss: 4.3, severity: "Low",      age: "5 months ago", plan: "",                                        solutionStatus: "resolved",               epss: 1.4,  kev: false },
];

export interface DemoPlan {
  id: string;
  title: string;
  severity: DemoSeverity;
  match: string;
  coverage: string;
  teams: string[];
  riskReduction: number;
  cvesCovered: number;
  highestCvss: number;
  highestEpss: string;
  assets: number;
  cases: number;
  hot?: boolean;
  summary: string;
}

export const DEMO_PLANS: DemoPlan[] = [
  {
    id: "p1",
    title: "Patch Spring4Shell RCE (CVE-2022-22965)",
    severity: "Critical",
    match: "Matched by product name",
    coverage: "100%",
    teams: ["core-services", "data-platform", "integrations", "platform-engineering", "sre"],
    riskReduction: 176,
    cvesCovered: 1,
    highestCvss: 9.8,
    highestEpss: "94.4%",
    assets: 310,
    cases: 5,
    hot: true,
    summary:
      "This plan addresses CVE-2022-22965 (Spring4Shell), a critical remote code execution vulnerability in Spring Framework with a CVSS score of 9.8. Actively exploited in the wild (CISA KEV listed) with public exploit code available (EPSS 94.4%), affecting 215 devices across production, UAT, and development. Immediate patching is required by upgrading Spring Framework to a non-vulnerable version or applying vendor mitigations.",
  },
  {
    id: "p2",
    title: "Patch MOVEit Transfer SQL Injection (CVE-2023-34362)",
    severity: "Critical",
    match: "Matched by product name",
    coverage: "100%",
    teams: ["data-platform", "integrations", "sre"],
    riskReduction: 148,
    cvesCovered: 1,
    highestCvss: 9.8,
    highestEpss: "97.1%",
    assets: 184,
    cases: 4,
    summary:
      "A SQL injection in Progress MOVEit Transfer allowing an unauthenticated attacker to access and alter the managed-file-transfer database. Actively exploited by ransomware operators and CISA KEV listed. Upgrade every instance and rotate any credentials the service stored.",
  },
  {
    id: "p3",
    title: "Upgrade Apache ActiveMQ to 5.18.3 (CVE-2023-46604)",
    severity: "Critical",
    match: "Matched by CPE",
    coverage: "92%",
    teams: ["core-services", "platform-engineering"],
    riskReduction: 131,
    cvesCovered: 1,
    highestCvss: 9.8,
    highestEpss: "96.8%",
    assets: 96,
    cases: 3,
    summary:
      "The Java OpenWire protocol marshaller permits remote code execution by any client able to reach the broker port. Public exploit code is widely available and the flaw is CISA KEV listed. Upgrade brokers and restrict broker ports to known internal ranges.",
  },
  {
    id: "p4",
    title: "Patch libcurl SOCKS5 heap overflow (CVE-2023-38545)",
    severity: "High",
    match: "Matched by CPE",
    coverage: "100%",
    teams: ["core-services", "sre"],
    riskReduction: 88,
    cvesCovered: 1,
    highestCvss: 9.8,
    highestEpss: "41.6%",
    assets: 212,
    cases: 2,
    summary:
      "A heap buffer overflow in libcurl's SOCKS5 handshake, triggerable when a hostname longer than 255 bytes passes through a slow proxy handshake. Upgrade curl and libcurl to 8.4.0 or later across build agents and analyst endpoints.",
  },
];

export interface DemoLob {
  name: string;
  abbr: string;
  tone: string;
  risk: number;
  unresolved: number;
  critical: number;
  assets: string;
  spocs: number;
  oems: string[];
  available: number;
  notAvailable: number;
  resolved: number;
  owner: string;
  updated: string;
}

/** Capital Markets carries the twenty-vulnerability example; Data Platform is the
 *  no-contact case, which is the state that actually blocks a send. */
export const DEMO_LOBS: DemoLob[] = [
  { name: "Capital Markets",  abbr: "CM", tone: "#ec4899", risk: 9.5, unresolved: 1284, critical: 612, assets: "41.8K", spocs: 3, oems: ["Cisco", "Tenable", "Red Hat"], available: 512, notAvailable: 772, resolved: 1840, owner: "Priya Raghavan",    updated: "4 min ago" },
  { name: "Payments",         abbr: "PA", tone: "#f59e0b", risk: 8.9, unresolved: 1102, critical: 498, assets: "28.4K", spocs: 2, oems: ["Oracle", "F5"],                available: 430, notAvailable: 672, resolved: 1512, owner: "Daniel Osei",       updated: "11 min ago" },
  { name: "Retail Banking",   abbr: "RB", tone: "#60a5fa", risk: 7.6, unresolved: 918,  critical: 341, assets: "36.1K", spocs: 3, oems: ["Microsoft", "VMware"],         available: 512, notAvailable: 406, resolved: 2204, owner: "Anika Sharma",      updated: "27 min ago" },
  { name: "Core Platform",    abbr: "CP", tone: "#a78bfa", risk: 7.1, unresolved: 806,  critical: 288, assets: "19.7K", spocs: 2, oems: ["Red Hat", "Apache"],           available: 388, notAvailable: 418, resolved: 1908, owner: "Marcus Lindqvist", updated: "1 hr ago" },
  { name: "Digital Channels", abbr: "DC", tone: "#34d399", risk: 6.4, unresolved: 604,  critical: 196, assets: "12.9K", spocs: 1, oems: ["Akamai"],                      available: 301, notAvailable: 303, resolved: 1122, owner: "Sofia Marchetti",  updated: "2 hr ago" },
  { name: "Data Platform",    abbr: "DP", tone: "#5eead4", risk: 5.8, unresolved: 313,  critical: 260, assets: "6.3K",  spocs: 0, oems: [],                              available: 104, notAvailable: 209, resolved: 640,  owner: "Unassigned",       updated: "3 hr ago" },
];

/** Scanner contributions behind the funnel on the Vulnerabilities screen. */
export const DEMO_FUNNEL = {
  raw: "6.5K",
  deduplicated: "5K",
  prioritized: "2.4K",
  plans: 58,
  sources: [
    { label: "2.6K CrowdStrike", y: 8, h: 80 },
    { label: "200 Qualys", y: 104, h: 12 },
    { label: "462 SentinelOne", y: 128, h: 24 },
    { label: "1.8K Tenable.io", y: 168, h: 64 },
    { label: "1.4K Wiz", y: 248, h: 44 },
  ],
};
