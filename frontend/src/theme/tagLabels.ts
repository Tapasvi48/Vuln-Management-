export const TAG_LABELS: Record<string, string> = {
  exploited_in_wild: "Exploited in the Wild (CISA KEV)",
  vulncheck_kev: "Exploited (VulnCheck KEV)",
  exploit_available: "Public Exploit / PoC",
  active_internet_exploitation: "Active Internet Exploitation (GreyNoise)",
  high_epss_score: "High EPSS",
  high_cvss_score: "High CVSS",
  llm_suspected_exploited: "AI-suspected Exploited",
  llm_suspected_poc: "AI-suspected PoC",
  crowdstrike_actively_used: "Actively Used (CrowdStrike)",
  telecom_threat_actor: "Telecom-targeting Adversary",
  telecom_campaign: "Used Against Telecom Operators",
  telecom_weakness: "Telecom Weak Configuration",
  compensating_control: "Compensating Control",
};

export function tagLabel(tag: string): string {
  return TAG_LABELS[tag] ?? tag;
}
