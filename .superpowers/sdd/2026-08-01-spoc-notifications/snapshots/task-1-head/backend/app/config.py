from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://vuln:vuln@db:5432/vuln_platform"
    upload_dir: str = "/data/uploads"

    anthropic_api_key: str = ""  # legacy, no longer used - see app/prioritization/ollama_scorer.py
    ai_provider: str = "ollama"
    ai_model: str = "llama3.1"
    ollama_base_url: str = "http://host.docker.internal:11434"
    epss_threshold: float = 0.10
    cvss_threshold: float = 7.0
    epss_api_base: str = "https://api.first.org/data/v1/epss"
    epss_cache_ttl_hours: float = 24.0
    kev_feed_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    kev_cache_ttl_hours: float = 24.0

    # --- Exploit intelligence feeds ---------------------------------------
    # Bulk, keyless "a public exploit/PoC exists" sources.
    exploitdb_csv_url: str = (
        "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
    )
    metasploit_modules_url: str = (
        "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
    )
    exploit_ref_cache_ttl_hours: float = 24.0
    # VulnCheck KEV (superset of CISA KEV) - requires an API token to enable.
    vulncheck_api_key: str = ""
    vulncheck_kev_url: str = "https://api.vulncheck.com/v3/backup/vulncheck-kev"
    # GreyNoise live active-exploitation telemetry - per-CVE, requires an API key.
    greynoise_api_key: str = ""
    greynoise_api_base: str = "https://api.greynoise.io/v2/cve"
    greynoise_cache_ttl_hours: float = 12.0

    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from_address: str = ""
    smtp_use_tls: bool = True


settings = Settings()
