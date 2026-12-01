"""Phase 03 — Fingerprint: passive/light-touch network recon, deterministic findings.

Pipeline:
  1. Run NetworkRecon.run_all() — every check here is a plain script/library call,
     no LLM involved, free to run.
  2. Generate deterministic findings from the raw results (security headers, SSL,
     risky ports, DNS mail-security posture, info-disclosure headers).
  3. Optionally hand the consolidated summary to the LLM for a deeper combined
     read (only meaningful in API mode; in manual mode this just exports a prompt
     for a human/Claude Code to run).
  4. Save the raw JSON alongside the .md report.
"""

import json
from pathlib import Path

from rich.console import Console

from redblade.phases.base import BasePhase
from redblade.core.network import NetworkRecon, COMMON_PORTS
from redblade.core.llm_client import LLMClient
from redblade.core.impact_discipline import IMPACT_DISCIPLINE_BLOCK

console = Console()

PROMPTS_DIR = Path(__file__).parent.parent / "prompts" / "fingerprint"

# port -> (severity, why it matters when open)
RISKY_PORTS = {
    21: ("HIGH", "FTP transmits credentials in plaintext."),
    23: ("CRITICAL", "Telnet transmits credentials and session data in plaintext."),
    135: ("MEDIUM", "MSRPC exposed — commonly abused for lateral movement."),
    139: ("MEDIUM", "NetBIOS exposed — information disclosure."),
    161: ("HIGH", "SNMP exposed — often uses default community strings."),
    445: ("HIGH", "SMB exposed to internet — EternalBlue and relay attacks."),
    1433: ("HIGH", "MSSQL database port should not be reachable from the public internet."),
    1521: ("HIGH", "Oracle database port should not be reachable from the public internet."),
    2375: ("CRITICAL", "Docker API exposed without TLS — full host compromise."),
    2376: ("HIGH", "Docker API exposed — verify certificate authentication."),
    3306: ("HIGH", "MySQL should not be reachable from the public internet."),
    3389: ("HIGH", "RDP exposure is a common initial-access vector (brute force, known CVEs)."),
    5432: ("HIGH", "PostgreSQL database port should not be reachable from the public internet."),
    5555: ("CRITICAL", "Android Debug Bridge exposed — device takeover."),
    5900: ("HIGH", "VNC exposed — often weak or no authentication."),
    5984: ("HIGH", "CouchDB exposed — often no auth by default."),
    6379: ("CRITICAL", "Redis has no authentication by default and frequently allows unauthenticated data/RCE access."),
    6443: ("HIGH", "Kubernetes API exposed — verify authentication."),
    9200: ("HIGH", "Elasticsearch exposed — often no authentication."),
    11211: ("HIGH", "Memcached exposed — no auth, DDoS amplification vector."),
    27017: ("CRITICAL", "MongoDB has historically shipped with no authentication by default, leading to mass data exposure."),
    50000: ("HIGH", "Jenkins exposed — often weak authentication."),
}


class FingerprintPhase(BasePhase):
    name = "fingerprint"
    number = 3
    filename = "03-fingerprint.md"
    requires_source_code = False
    requires_authorization = False
    dual_use = False

    def run(self):
        target_url = self.config.get("target_url") or self.source
        if not target_url:
            console.print("[yellow]No target URL configured for fingerprint phase.[/yellow]")
            return

        recon = NetworkRecon(target_url)
        results = recon.run_all()

        # Deterministic findings — free, no LLM needed
        self._add_security_header_findings(results)
        self._add_info_disclosure_findings(results)
        self._add_ssl_findings(results)
        self._add_port_findings(results)
        self._add_dns_findings(results)

        # Optional deep LLM pass over the combined picture
        llm = LLMClient(
            mode=self.config.get("llm_mode", "hybrid"),
            output_dir=self.output_dir,
            phase_config=self.llm_phase_config(),
            llm_bridge=self.config.get("llm_bridge"),
            ledger=self.config.get("ledger"),
            scan_id=self.config.get("scan_id", 0),
        )
        self._run_llm_analysis(llm, recon)

        # Save raw JSON for downstream phases (Phase 04 reads this back)
        raw_path = self.output_dir / "03-fingerprint-raw.json"
        raw_path.write_text(json.dumps(results, indent=2, default=str), encoding="utf-8")

        console.print(
            f"[green]  ✓ Fingerprint complete: {len(self.findings)} findings[/green]"
        )

    # ------------------------------------------------------------------
    def _add_security_header_findings(self, results: dict):
        sec = results.get("security_headers", {})
        target = self.config.get("target_url", self.source)

        grade = sec.get("grade", "?")
        if grade in ("D", "E", "F"):
            self.add_finding(
                title=f"Security Headers Grade: {grade}",
                severity="HIGH" if grade == "F" else "MEDIUM",
                description=(
                    f"Overall security headers grade is {grade}. "
                    f"{sec.get('score_description', '')}"
                ),
                location=target,
                evidence=(
                    f"Present: {len(sec.get('headers_present', {}))}, "
                    f"Missing: {len(sec.get('headers_missing', []))}"
                ),
                remediation="Implement all recommended security headers. See OWASP Secure Headers Project.",
            )

        for info in sec.get("headers", {}).values():
            if info["status"] == "missing":
                self.add_finding(
                    title=f"Missing security header: {info['name']}",
                    severity=info["severity"],
                    description=(
                        f"The {info['name']} header was not present in the HTTP response. "
                        f"This header is part of a defense-in-depth security posture."
                    ),
                    location=target,
                    evidence=f"{info['name']}: (not present)",
                    remediation=f"Add the {info['name']} response header with an appropriate policy value.",
                )
            elif info.get("issues"):
                self.add_finding(
                    title=f"Weak {info['name']} configuration",
                    severity=info["severity"],
                    description=(
                        f"The {info['name']} header is present but its configuration has weaknesses: "
                        f"{'; '.join(info['issues'])}."
                    ),
                    location=target,
                    evidence=f"{info['name']}: {info.get('value', '')}",
                    remediation=f"Tighten the {info['name']} policy to address the issues listed above.",
                )

    def _add_info_disclosure_findings(self, results: dict):
        sec = results.get("security_headers", {})
        target = self.config.get("target_url", self.source)
        for header, value in sec.get("info_leak", {}).items():
            self.add_finding(
                title=f"Information disclosure via {header} header",
                severity="INFO",
                description=(
                    f"The '{header}' response header discloses implementation details "
                    f"that make fingerprinting and targeted exploitation easier."
                ),
                location=target,
                evidence=f"{header}: {value}",
                remediation=f"Remove or genericize the '{header}' header at the server/proxy level.",
            )

    def _add_ssl_findings(self, results: dict):
        ssl_r = results.get("ssl", {})
        target = self.config.get("target_url", self.source)

        if ssl_r.get("error"):
            return

        if ssl_r.get("expired"):
            self.add_finding(
                title="TLS certificate has expired",
                severity="CRITICAL",
                description="The server's TLS certificate is past its expiry date, which browsers will flag as untrusted.",
                location=target,
                evidence=f"notAfter: {ssl_r.get('not_after')}",
                remediation="Renew the TLS certificate immediately.",
            )
        else:
            days = ssl_r.get("days_until_expiry")
            if isinstance(days, int) and 0 <= days < 30:
                self.add_finding(
                    title="TLS certificate expiring soon",
                    severity="MEDIUM",
                    description=f"The TLS certificate expires in {days} day(s).",
                    location=target,
                    evidence=f"notAfter: {ssl_r.get('not_after')}",
                    remediation="Renew the TLS certificate before it expires.",
                )

        if ssl_r.get("is_old_protocol"):
            self.add_finding(
                title="Outdated TLS/SSL protocol negotiated",
                severity="HIGH",
                description=(
                    f"The server negotiated {ssl_r.get('protocol_version')}, an outdated and "
                    f"insecure protocol version."
                ),
                location=target,
                evidence=f"Protocol: {ssl_r.get('protocol_version')}",
                remediation="Disable TLS 1.0/1.1/SSLv3 and require TLS 1.2 or higher.",
            )

    def _add_port_findings(self, results: dict):
        target = self.config.get("target_url", self.source)
        open_ports = results.get("ports", {}).get("open_ports", [])

        for entry in open_ports:
            port = entry["port"]
            if port in RISKY_PORTS:
                severity, reason = RISKY_PORTS[port]
                self.add_finding(
                    title=f"Risky port exposed: {port}/tcp ({entry['service']})",
                    severity=severity,
                    description=reason,
                    location=f"{NetworkRecon(target).domain}:{port}" if target else str(port),
                    evidence=f"Port {port}/tcp ({entry['service']}) is open and reachable.",
                    remediation=f"Restrict access to port {port} to trusted networks, or disable the service if not needed externally.",
                )

    def _add_dns_findings(self, results: dict):
        dns_r = results.get("dns", {})
        target = self.config.get("target_url", self.source)

        if not dns_r.get("spf"):
            self.add_finding(
                title="Missing SPF record",
                severity="MEDIUM",
                description="No SPF (v=spf1) TXT record was found, making it easier to spoof mail from this domain.",
                location=target,
                evidence="No TXT record containing 'v=spf1' found.",
                remediation="Publish an SPF record listing all authorized mail-sending sources.",
            )
        elif "+all" in dns_r["spf"]:
            self.add_finding(
                title="Permissive SPF record (+all)",
                severity="HIGH",
                description="The SPF record ends in '+all', which authorizes ANY server to send mail as this domain.",
                location=target,
                evidence=dns_r["spf"],
                remediation="Change the SPF qualifier to '-all' (hard fail) or '~all' (soft fail) after auditing legitimate senders.",
            )

        if not dns_r.get("dmarc"):
            self.add_finding(
                title="Missing DMARC record",
                severity="MEDIUM",
                description="No DMARC record was found at _dmarc.<domain>, so spoofed mail failing SPF/DKIM has no enforced policy.",
                location=target,
                evidence="No TXT record found at _dmarc subdomain.",
                remediation="Publish a DMARC record (starting with p=quarantine or p=reject once validated).",
            )

        if not dns_r.get("dnssec"):
            self.add_finding(
                title="DNSSEC not enabled",
                severity="LOW",
                description="The domain does not have a resolvable DNSKEY record, meaning DNS responses aren't cryptographically signed.",
                location=target,
                evidence="No DNSKEY record found.",
                remediation="Enable DNSSEC signing at the domain's DNS provider/registrar.",
            )

    # ------------------------------------------------------------------
    def _run_llm_analysis(self, llm: LLMClient, recon: NetworkRecon):
        """Hand the consolidated network-recon summary to the LLM for a combined,
        deeper read — catches patterns a purely rule-based pass would miss
        (e.g. a specific combination of tech stack + missing headers + old TLS
        that together suggest a specific, higher-priority risk)."""
        system_path = PROMPTS_DIR / "system.md"
        system_prompt = system_path.read_text(encoding="utf-8") if system_path.exists() else ""
        system_prompt += IMPACT_DISCIPLINE_BLOCK

        user_prompt = (
            "## Consolidated Network Fingerprint\n\n"
            f"{recon.to_summary_text()}\n\n"
            "Analyze this fingerprint data and report any additional findings "
            "beyond what a rule-based pass would already catch — focus on "
            "combinations of signals, not headers/ports in isolation."
        )

        response = llm.analyze(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            phase_name="fingerprint",
            chunk_id=0,
            max_tokens=4000,
        )

        if llm.returns_real_response:
            llm_findings = llm.parse_findings_from_response(response)
            for f in llm_findings:
                self.add_finding(
                    title=f.get("title", "Unnamed finding"),
                    severity=f.get("severity", "MEDIUM"),
                    description=f.get("description", ""),
                    location=f.get("location", self.config.get("target_url", self.source)),
                    evidence=f.get("evidence", ""),
                    remediation=f.get("remediation", ""),
                )
