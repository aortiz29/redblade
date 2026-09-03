"""Phase 04 — Reconnaissance: deep OSINT — subdomains, exposed paths, identity fabric.

Pipeline:
  1. Certificate Transparency lookup (crt.sh) — free, no LLM.
  2. Exposed-paths sweep against 45+ common sensitive paths — free, no LLM.
  3. Load Phase 03's raw fingerprint JSON (if present) to enrich the picture.
  4. Identity Fabric sub-agent (LLM) — hands subdomains + exposed paths + fingerprint
     data to an agent built from reconnaissance/system.md + reconnaissance/secrets.md.
  5. Deterministic findings for risky subdomains and exposed paths, plus whatever
     the LLM sub-agent surfaces.
  6. Save the raw JSON alongside the .md report.
"""

import json
from pathlib import Path

import httpx
from rich.console import Console

from redblade.phases.base import BasePhase
from redblade.core.network import NetworkRecon
from redblade.core.llm_client import LLMClient
from redblade.core.agents import SpecialistAgent
from redblade.core.impact_discipline import IMPACT_DISCIPLINE_BLOCK

console = Console()

PROMPTS_DIR = Path(__file__).parent.parent / "prompts" / "reconnaissance"

RISKY_SUBDOMAIN_KEYWORDS = [
    "admin", "staging", "dev", "test", "vpn", "db", "jenkins", "gitlab",
]

# path -> severity. Categories per the blueprint: config/backups/git/actuator-sensitive
# are CRITICAL; API-schema-exposure paths are MEDIUM; the rest scaled to realistic risk.
EXPOSED_PATHS = {
    # Config files
    "/.env": "CRITICAL",
    "/.env.bak": "CRITICAL",
    "/.env.example": "LOW",
    "/config.json": "HIGH",
    "/config.yaml": "HIGH",
    "/config.php": "HIGH",
    "/settings.py": "HIGH",
    "/application.yml": "HIGH",
    "/application.properties": "HIGH",
    # Git/VCS
    "/.git/HEAD": "CRITICAL",
    "/.git/config": "CRITICAL",
    "/.svn/entries": "CRITICAL",
    "/.hg/hgrc": "CRITICAL",
    # Debug
    "/debug": "MEDIUM",
    "/_debug": "MEDIUM",
    "/phpinfo.php": "HIGH",
    "/server-status": "MEDIUM",
    "/server-info": "MEDIUM",
    "/elmah.axd": "HIGH",
    "/trace.axd": "HIGH",
    # API docs
    "/swagger.json": "MEDIUM",
    "/openapi.json": "MEDIUM",
    "/swagger-ui.html": "MEDIUM",
    "/api/docs": "MEDIUM",
    "/graphql": "MEDIUM",
    "/graphiql": "MEDIUM",
    "/api-docs": "MEDIUM",
    "/v2/api-docs": "MEDIUM",
    "/redoc": "MEDIUM",
    # Admin
    "/admin": "LOW",
    "/admin/login": "LOW",
    "/wp-admin": "LOW",
    "/wp-login.php": "LOW",
    "/administrator": "LOW",
    "/admin.php": "LOW",
    "/cpanel": "LOW",
    # Backups
    "/backup.sql": "CRITICAL",
    "/dump.sql": "CRITICAL",
    "/backup.zip": "CRITICAL",
    "/backup.tar.gz": "CRITICAL",
    "/backup.tar": "CRITICAL",
    "/site.sql": "CRITICAL",
    "/database.sql": "CRITICAL",
    # Spring Actuator
    "/actuator": "MEDIUM",
    "/actuator/env": "CRITICAL",
    "/actuator/heapdump": "CRITICAL",
    "/actuator/health": "INFO",
    "/actuator/mappings": "MEDIUM",
    # Logs
    "/logs": "MEDIUM",
    "/error.log": "MEDIUM",
    "/access.log": "MEDIUM",
    "/log/error.log": "MEDIUM",
    "/storage/logs/laravel.log": "MEDIUM",
    # Others
    "/robots.txt": "INFO",
    "/sitemap.xml": "INFO",
    "/.well-known/security.txt": "INFO",
    "/.well-known/openid-configuration": "INFO",
    "/crossdomain.xml": "LOW",
    "/.DS_Store": "LOW",
}


class ReconnaissancePhase(BasePhase):
    name = "reconnaissance"
    number = 4
    filename = "04-reconnaissance.md"
    requires_source_code = False
    requires_authorization = False
    dual_use = False

    def run(self):
        target_url = self.config.get("target_url") or self.source
        if not target_url:
            console.print("[yellow]No target URL configured for reconnaissance phase.[/yellow]")
            return

        domain = NetworkRecon(target_url).domain

        subdomains = self._enumerate_subdomains(domain)
        exposed_paths = self._exposed_paths_check(target_url)
        fingerprint_data, fingerprint_summary = self._load_fingerprint_data(target_url)

        # Deterministic findings — free, no LLM needed
        self._add_subdomain_findings(subdomains, target_url)
        self._add_exposed_path_findings(exposed_paths, target_url)

        # Identity Fabric sub-agent
        llm = LLMClient(
            mode=self.config.get("llm_mode", "hybrid"),
            output_dir=self.output_dir,
            phase_config=self.llm_phase_config(),
            llm_bridge=self.config.get("llm_bridge"),
            ledger=self.config.get("ledger"),
            scan_id=self.config.get("scan_id", 0),
        )
        agent_findings = self._run_identity_fabric_agent(
            llm, subdomains, exposed_paths, fingerprint_summary
        )
        for f in agent_findings:
            self.add_finding(
                title=f.get("title", "Unnamed finding"),
                severity=f.get("severity", "MEDIUM"),
                description=f.get("description", ""),
                location=f.get("location", target_url),
                evidence=f.get("evidence", ""),
                remediation=f.get("remediation", ""),
            )

        raw = {
            "domain": domain,
            "subdomains": subdomains,
            "exposed_paths": exposed_paths,
            "fingerprint_loaded": fingerprint_data is not None,
        }
        raw_path = self.output_dir / "04-reconnaissance-raw.json"
        raw_path.write_text(json.dumps(raw, indent=2, default=str), encoding="utf-8")

        console.print(
            f"[green]  ✓ Reconnaissance complete: {len(self.findings)} findings, "
            f"{len(subdomains)} subdomains, {len(exposed_paths)} exposed paths[/green]"
        )

    # ------------------------------------------------------------------
    def _certificate_transparency(self, domain: str) -> list[str]:
        """Query crt.sh for certificates issued to the domain and its subdomains."""
        console.print(f"[cyan]  Certificate Transparency lookup for {domain}...[/cyan]")
        subdomains: set[str] = set()

        try:
            with httpx.Client(timeout=20) as client:
                response = client.get(
                    "https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}
                )
                if response.status_code == 200 and response.text.strip():
                    entries = response.json()
                    for entry in entries:
                        names = entry.get("name_value", "")
                        for name in names.split("\n"):
                            name = name.strip().lower()
                            if name and not name.startswith("*.") and name.endswith(domain):
                                subdomains.add(name)
        except Exception as e:
            console.print(f"[dim]  crt.sh lookup failed: {e}[/dim]")

        result = sorted(subdomains)
        console.print(f"[green]  ✓ Found {len(result)} unique subdomains via CT logs[/green]")
        return result

    def _hackertarget_subdomains(self, domain: str) -> set[str]:
        """Query HackerTarget free API for subdomains."""
        try:
            with httpx.Client(timeout=10) as client:
                response = client.get(f"https://api.hackertarget.com/hostsearch/?q={domain}")
                if response.status_code == 200 and "error" not in response.text.lower():
                    subs = set()
                    for line in response.text.splitlines():
                        if "," in line:
                            hostname = line.split(",")[0].strip().lower()
                            if hostname.endswith(f".{domain}") or hostname == domain:
                                subs.add(hostname)
                    return subs
        except Exception:
            pass
        return set()

    def _alienvault_subdomains(self, domain: str) -> set[str]:
        """Query AlienVault OTX for subdomains."""
        try:
            with httpx.Client(timeout=10) as client:
                response = client.get(
                    f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
                    headers={"Accept": "application/json"},
                )
                if response.status_code == 200:
                    data = response.json()
                    subs = set()
                    for record in data.get("passive_dns", []):
                        hostname = record.get("hostname", "").lower()
                        if hostname.endswith(f".{domain}") or hostname == domain:
                            subs.add(hostname)
                    return subs
        except Exception:
            pass
        return set()

    def _urlscan_subdomains(self, domain: str) -> set[str]:
        """Query URLScan.io for subdomains seen in scans."""
        try:
            with httpx.Client(timeout=10) as client:
                response = client.get(
                    f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=100"
                )
                if response.status_code == 200:
                    data = response.json()
                    subs = set()
                    for result in data.get("results", []):
                        page = result.get("page", {})
                        hostname = page.get("domain", "").lower()
                        if hostname.endswith(f".{domain}") or hostname == domain:
                            subs.add(hostname)
                    return subs
        except Exception:
            pass
        return set()

    def _rapiddns_subdomains(self, domain: str) -> set[str]:
        """Query RapidDNS for subdomains."""
        try:
            import re
            with httpx.Client(timeout=10) as client:
                response = client.get(f"https://rapiddns.io/subdomain/{domain}?full=1")
                if response.status_code == 200:
                    subs = set()
                    pattern = re.compile(
                        r'([a-zA-Z0-9][-a-zA-Z0-9]*\.' + re.escape(domain) + r')'
                    )
                    for match in pattern.finditer(response.text):
                        subs.add(match.group(1).lower())
                    return subs
        except Exception:
            pass
        return set()

    def _enumerate_subdomains(self, domain: str) -> list[str]:
        """Enumerate subdomains from multiple passive sources (no API keys needed)."""
        console.print("[bold cyan]  Enumerating subdomains from 5 sources...[/bold cyan]")
        all_subs: set[str] = set()

        console.print("[dim]    Source 1/5: Certificate Transparency (crt.sh)...[/dim]")
        ct_subs = set(self._certificate_transparency(domain))
        all_subs.update(ct_subs)
        console.print(f"[dim]    → {len(ct_subs)} from crt.sh[/dim]")

        console.print("[dim]    Source 2/5: HackerTarget...[/dim]")
        ht_subs = self._hackertarget_subdomains(domain)
        all_subs.update(ht_subs)
        console.print(f"[dim]    → {len(ht_subs)} from HackerTarget[/dim]")

        console.print("[dim]    Source 3/5: AlienVault OTX...[/dim]")
        av_subs = self._alienvault_subdomains(domain)
        all_subs.update(av_subs)
        console.print(f"[dim]    → {len(av_subs)} from AlienVault[/dim]")

        console.print("[dim]    Source 4/5: URLScan.io...[/dim]")
        us_subs = self._urlscan_subdomains(domain)
        all_subs.update(us_subs)
        console.print(f"[dim]    → {len(us_subs)} from URLScan[/dim]")

        console.print("[dim]    Source 5/5: RapidDNS...[/dim]")
        rd_subs = self._rapiddns_subdomains(domain)
        all_subs.update(rd_subs)
        console.print(f"[dim]    → {len(rd_subs)} from RapidDNS[/dim]")

        clean_subs = {s for s in all_subs if "*" not in s and s.strip()}

        console.print(
            f"[green]  ✓ Subdomain enumeration: {len(clean_subs)} unique subdomains "
            f"from 5 sources[/green]"
        )
        return sorted(clean_subs)

    def _exposed_paths_check(self, target_url: str) -> list[dict]:
        """Check common sensitive paths for exposure, filtering soft-404s."""
        console.print(f"[cyan]  Checking {len(EXPOSED_PATHS)} common exposed paths...[/cyan]")
        base = NetworkRecon(target_url).base_url
        found: list[dict] = []

        try:
            with httpx.Client(follow_redirects=False, verify=False, timeout=8) as client:
                for path, severity in EXPOSED_PATHS.items():
                    try:
                        response = client.get(f"{base}{path}")
                    except Exception:
                        continue

                    if response.status_code != 200:
                        continue

                    body_lower = response.text[:2000].lower()
                    if "not found" in body_lower or "404" in body_lower:
                        continue  # soft-404 false positive

                    found.append({
                        "path": path,
                        "status_code": response.status_code,
                        "severity": severity,
                        "content_length": len(response.content),
                    })
        except Exception as e:
            console.print(f"[dim]  Exposed-paths check error: {e}[/dim]")

        console.print(f"[green]  ✓ {len(found)} exposed paths confirmed[/green]")
        return found

    def _load_fingerprint_data(self, target_url: str):
        """Load Phase 03's raw JSON if it was already run for this target."""
        raw_path = self.output_dir / "03-fingerprint-raw.json"
        if not raw_path.exists():
            return None, "Phase 03 (Fingerprint) data not available for this target."

        try:
            data = json.loads(raw_path.read_text(encoding="utf-8"))
            recon = NetworkRecon(target_url)
            recon.results = data
            return data, recon.to_summary_text()
        except Exception as e:
            console.print(f"[dim]  Could not load Phase 03 data: {e}[/dim]")
            return None, "Phase 03 (Fingerprint) data could not be loaded."

    # ------------------------------------------------------------------
    def _add_subdomain_findings(self, subdomains: list[str], target_url: str):
        for sub in subdomains:
            if any(keyword in sub for keyword in RISKY_SUBDOMAIN_KEYWORDS):
                self.add_finding(
                    title=f"Potentially sensitive subdomain discovered: {sub}",
                    severity="MEDIUM",
                    description=(
                        f"The subdomain '{sub}' was discovered via Certificate Transparency "
                        f"logs and contains a keyword suggesting internal/administrative use."
                    ),
                    location=sub,
                    evidence=f"Subdomain: {sub}",
                    remediation="Verify this subdomain requires authentication and is not unintentionally internet-facing.",
                )

    def _add_exposed_path_findings(self, exposed_paths: list[dict], target_url: str):
        base = NetworkRecon(target_url).base_url
        for entry in exposed_paths:
            self.add_finding(
                title=f"Exposed path: {entry['path']}",
                severity=entry["severity"],
                description=f"The path '{entry['path']}' returned HTTP {entry['status_code']} with real content.",
                location=f"{base}{entry['path']}",
                evidence=f"GET {entry['path']} -> {entry['status_code']} ({entry['content_length']} bytes)",
                remediation="Restrict access to this path, or remove it if not intentionally public.",
            )

    def _run_identity_fabric_agent(
        self, llm: LLMClient, subdomains: list[str], exposed_paths: list[dict], fingerprint_summary: str
    ) -> list[dict]:
        """Identity Fabric sub-agent — reuses SpecialistAgent from core/agents.py,
        combining reconnaissance/system.md (system prompt) with
        reconnaissance/secrets.md (specialist skill focus)."""
        system_path = PROMPTS_DIR / "system.md"
        secrets_path = PROMPTS_DIR / "secrets.md"

        base_system = system_path.read_text(encoding="utf-8") if system_path.exists() else ""
        base_system += IMPACT_DISCIPLINE_BLOCK

        agent = SpecialistAgent(
            name="identity-fabric",
            skill_path=secrets_path,
            description=(
                "Identity provider detection, attack surface mapping, exposed-secret "
                "pattern matching, and attack-path suggestion"
            ),
        )

        user_prompt = (
            "## Discovered Subdomains\n\n"
            + ("\n".join(f"- {s}" for s in subdomains) if subdomains else "None found.")
            + "\n\n## Exposed Paths\n\n"
            + (json.dumps(exposed_paths, indent=2) if exposed_paths else "None found.")
            + "\n\n## Fingerprint Data (Phase 03)\n\n"
            + fingerprint_summary
            + "\n\n## Your Task\n\n"
            "Analyze the above and report findings covering: attack surface summary, "
            "risky subdomains, exposed secrets or credentials, identity provider "
            "detection (Entra ID / Okta / SAML / OIDC), infrastructure mapping, and "
            "concrete attack path suggestions."
        )

        findings = agent.run(
            llm=llm,
            system_prompt=base_system,
            user_prompt=user_prompt,
            chunk_id=0,
            max_tokens=6000,
        )
        return findings
