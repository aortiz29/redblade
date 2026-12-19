"""Phase 09 — Infra Scanning: Network scans, misconfigs, AD attack paths via Kali tools."""

import json
from pathlib import Path
from urllib.parse import urlparse

from rich.console import Console

from redblade.phases.base import BasePhase
from redblade.mcp.kali_client import KaliMCPClient
from redblade.core.llm_client import LLMClient
from redblade.core.impact_discipline import IMPACT_DISCIPLINE_BLOCK

console = Console()

PROMPTS_DIR = Path(__file__).parent.parent / "prompts" / "infra_scan"


class InfraScanPhase(BasePhase):
    name = "infra-scan"
    number = 9
    filename = "09-infra-scan.md"
    requires_source_code = False
    requires_authorization = True
    dual_use = True

    def run(self):
        target = self.source
        if not target:
            console.print("[yellow]No target configured for infra-scan phase.[/yellow]")
            return

        # nmap needs a bare host/IP, not a URL. If the target came in as a URL
        # (URL-Only mode), strip scheme and path so nmap doesn't get
        # "http://..." (which it can't parse — scans 0 hosts). Nuclei keeps the
        # original target since it accepts URLs.
        host_only = target
        if "://" in host_only:
            host_only = urlparse(host_only).hostname or host_only
        elif "/" in host_only:
            host_only = host_only.split("/", 1)[0]

        # Initialize Kali MCP client
        kali = KaliMCPClient(output_dir=self.output_dir)

        # Load prior phase context
        pentest_data = self._load_json_file("07-pentest-raw.json") or {}
        vuln_hunting_data = self._load_json_file("08-vuln-hunting-raw.json") or {}

        # Run infrastructure scans
        scan_results = {}

        # Nuclei scan — fast, template-based
        console.print("[cyan]  Running Nuclei scan...[/cyan]")
        result = kali.execute(
            "nuclei_scan",
            {
                "target": target,
                "flags": "-severity critical,high,medium",
            },
            description=f"Nuclei template-based vulnerability scan on {target}",
        )
        scan_results["nuclei"] = result

        # Nmap scan — service detection
        console.print("[cyan]  Running Nmap scan...[/cyan]")
        result = kali.execute(
            "nmap_scan",
            {
                "target": host_only,
                "flags": "-sV -sC --top-ports 1000",
            },
            description=f"Nmap service detection on {host_only}",
        )
        scan_results["nmap"] = result

        # BloodHound collection (if AD target is suspected)
        if self._looks_like_ad_target(target):
            console.print("[cyan]  Running BloodHound collection...[/cyan]")
            # Note: This would require credentials from config; skipping for now
            pass

        # Export all Kali commands for manual execution
        kali_cmd_file = kali.export_all_commands()

        # LLM interpretation of scan results
        llm = LLMClient(
            mode=self.config.get("llm_mode", "hybrid"),
            output_dir=self.output_dir,
            phase_config=self.llm_phase_config(),
            llm_bridge=self.config.get("llm_bridge"),
            ledger=self.config.get("ledger"),
            scan_id=self.config.get("scan_id", 0),
        )

        system_prompt = self._load_text(PROMPTS_DIR / "system.md") if (PROMPTS_DIR / "system.md").exists() else ""
        system_prompt += "\n\n" + IMPACT_DISCIPLINE_BLOCK

        user_prompt = f"""## Infra Scan Results

### Nuclei Output
{scan_results.get('nuclei', {}).get('output', 'No output')}

### Nmap Output
{scan_results.get('nmap', {}).get('output', 'No output')}

## Task
Analyze these infrastructure scan results and identify:
1. Open ports and services
2. Known CVEs (from Nuclei)
3. Misconfigurations
4. Attack paths
"""

        response = llm.analyze(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            phase_name="infra-scan",
            chunk_id=0,
            max_tokens=6000,
        )

        # Parse findings whenever the LLM actually returned a real response
        # (api, local, or manual routed through a live Web UI bridge). Pure CLI
        # manual exports a prompt and returns a placeholder — nothing to parse.
        if llm.returns_real_response and response:
            findings = llm.parse_findings_from_response(response)
            if findings:
                for f in findings:
                    self.add_finding(
                        title=f.get("title", "Unnamed finding"),
                        severity=f.get("severity", "MEDIUM"),
                        description=f.get("description", ""),
                        location=f.get("location", target),
                        evidence=f.get("evidence", ""),
                        remediation=f.get("remediation", ""),
                    )
            else:
                console.print("[yellow]  Could not parse findings from LLM response.[/yellow]")
                console.print(f"[dim]  Response preview: {response[:300]}[/dim]")

        # Structured outputs for the modular orchestrator's lead extraction.
        # ADDITIVE and opt-in via config["structured_leads"]: the normal pipeline
        # / Web UI never sets it, so their behavior is unchanged. These are
        # SEPARATE scan runs (the MCP returns stdout only, so XML/JSONL on stdout
        # would clobber the human-readable text). They only add new keys to
        # scan_results — the LLM analysis above already ran on the TEXT nuclei/
        # nmap output, and the findings path is untouched.
        # TODO(structured): the MCP caps output at 50KB; very large XML/JSONL may
        # be truncated. A future tool variant could return files instead.
        if self.config.get("structured_leads"):
            console.print("[cyan]  Running Nmap (XML) for structured leads...[/cyan]")
            scan_results["nmap_xml"] = kali.execute(
                "nmap_scan",
                {"target": host_only, "flags": "-sV -sC --top-ports 1000 -oX -"},
                description=f"Nmap service detection (XML) on {host_only}",
            )
            console.print("[cyan]  Running Nuclei (JSONL, info/unknown) for structured leads...[/cyan]")
            scan_results["nuclei_jsonl"] = kali.execute(
                "nuclei_scan",
                {"target": target, "flags": "-severity info,unknown -jsonl"},
                description=f"Nuclei info/unknown templates (JSONL) on {target}",
            )

        # Save raw JSON
        raw_path = self.output_dir / "09-infra-scan-raw.json"
        raw_path.write_text(
            json.dumps({"scan_results": scan_results}, indent=2, default=str),
            encoding="utf-8",
        )

        console.print(f"[green]  ✓ Infra scan complete: {len(self.findings)} findings[/green]")

    def _load_json_file(self, filename: str) -> dict | None:
        path = self.output_dir / filename
        if path.exists():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                return None
        return None

    def _load_text(self, path: Path) -> str:
        return path.read_text(encoding="utf-8") if path.exists() else ""

    def _looks_like_ad_target(self, target: str) -> bool:
        """Heuristic: does the target look like an AD environment?"""
        ad_markers = ["domain", "dc", "server", ".com", ".local"]
        return any(marker in target.lower() for marker in ad_markers)
