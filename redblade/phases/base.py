"""Base class for all Redblade assessment phases."""

import json
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console

console = Console()


class BasePhase(ABC):
    """Abstract base class that all phases must implement."""

    name: str = ""
    number: int = 0
    filename: str = ""
    requires_source_code: bool = False
    requires_authorization: bool = False
    dual_use: bool = False

    def __init__(self, target: str, source: str, output_dir: Path, config: dict | None = None):
        self.target = target
        self.source = source
        self.output_dir = output_dir
        self.config = config or {}
        self.findings: list[dict] = []
        self.start_time: datetime | None = None
        self.end_time: datetime | None = None
        self.guardrail = None  # Initialized in execute()

    def execute(self) -> Path:
        """Run the phase and return the path to the output .md file."""
        from redblade.core.guardrails import GuardrailEngine

        self.start_time = datetime.now(timezone.utc)
        console.print(f"\n[bold cyan][{self.name}][/bold cyan] Starting phase {self.number:02d}...")

        # Initialize guardrail
        guardrail_level = self.config.get("guardrail_level", 1)
        self.guardrail = GuardrailEngine(
            level=guardrail_level,
            phase_name=self.name,
            interactive=self.config.get("interactive", True),
            approval_bridge=self.config.get("approval_bridge"),
        )

        # Authorize phase (Level 2 and 3 require approval)
        if not self.guardrail.authorize_phase():
            self.end_time = datetime.now(timezone.utc)
            console.print(f"[yellow]⏭ Phase {self.number:02d} skipped (not authorized)[/yellow]")
            output_path = self._write_report()
            return output_path

        if self.dual_use:
            console.print(
                f"[bold yellow]⚠ DUAL-USE:[/bold yellow] "
                f"Phase '{self.name}' contains offensive capabilities. "
                f"Anthropic CVP authorization required."
            )

        try:
            self.run()
        except NotImplementedError:
            console.print(
                f"[bold red]✗[/bold red] Phase '{self.name}' is not yet implemented. "
                f"Generating placeholder report."
            )

        self.end_time = datetime.now(timezone.utc)
        output_path = self._write_report()
        console.print(
            f"[bold green]✓[/bold green] Phase {self.number:02d} complete → {output_path}"
        )
        return output_path

    def llm_phase_config(self) -> dict:
        """Phase metadata for LLMClient's hybrid-mode resolution — whether this
        phase is dual_use decides if hybrid mode uses "api" (paid, offensive
        phases) or "manual" (free, passive phases) when no explicit mode is
        forced."""
        return {
            "dual_use": self.dual_use,
            "guardrail_level": self.config.get("guardrail_level", 1),
            "phase_name": self.name,
            "model": self.config.get("model", ""),
            "model_local": self.config.get("model_local", ""),
        }

    @abstractmethod
    def run(self):
        """Phase-specific logic. Must be implemented by each phase."""
        raise NotImplementedError

    def add_finding(
        self,
        title: str,
        severity: str,
        description: str,
        location: str = "",
        evidence: str = "",
        remediation: str = "",
    ):
        """Add a finding to the phase results."""
        self.findings.append({
            "title": title,
            "severity": severity.upper(),
            "description": description,
            "location": location,
            "evidence": evidence,
            "remediation": remediation,
        })

    def _write_report(self) -> Path:
        """Generate the .md report for this phase."""
        output_path = self.output_dir / self.filename
        duration = ""
        if self.start_time and self.end_time:
            delta = self.end_time - self.start_time
            duration = f"{delta.total_seconds():.1f}s"

        lines = [
            f"# Redblade — Phase {self.number:02d}: {self.name.replace('-', ' ').title()}",
            "",
            f"**Target:** {self.target}",
            f"**Source:** {self.source}",
            f"**Date:** {self.start_time.strftime('%Y-%m-%d %H:%M:%S UTC') if self.start_time else 'N/A'}",
            f"**Duration:** {duration}",
            f"**Total Findings:** {len(self.findings)}",
            "",
            "---",
            "",
        ]

        if not self.findings:
            lines.append("*No findings. Phase not yet implemented or no vulnerabilities detected.*")
        else:
            # Summary table
            severity_counts = {}
            for f in self.findings:
                severity_counts[f["severity"]] = severity_counts.get(f["severity"], 0) + 1

            lines.append("## Summary")
            lines.append("")
            lines.append("| Severity | Count |")
            lines.append("|----------|-------|")
            for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
                if sev in severity_counts:
                    lines.append(f"| {sev} | {severity_counts[sev]} |")
            lines.append("")
            lines.append("---")
            lines.append("")

            # Individual findings
            lines.append("## Findings")
            lines.append("")
            for i, f in enumerate(self.findings, 1):
                lines.append(f"### {i}. [{f['severity']}] {f['title']}")
                lines.append("")
                if f["location"]:
                    lines.append(f"**Location:** `{f['location']}`")
                    lines.append("")
                lines.append(f"{f['description']}")
                lines.append("")
                if f["evidence"]:
                    lines.append("**Evidence:**")
                    lines.append(f"```\n{f['evidence']}\n```")
                    lines.append("")
                if f["remediation"]:
                    lines.append(f"**Remediation:** {f['remediation']}")
                    lines.append("")
                lines.append("---")
                lines.append("")

        output_path.write_text("\n".join(lines), encoding="utf-8")
        return output_path

    def get_summary(self) -> dict:
        """Return a summary dict for metadata.json."""
        severity_counts = {}
        for f in self.findings:
            sev = f["severity"].lower()
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
        return {
            "phase": self.name,
            "findings_count": len(self.findings),
            "severities": severity_counts,
            "duration": (
                f"{(self.end_time - self.start_time).total_seconds():.1f}s"
                if self.start_time and self.end_time
                else "N/A"
            ),
        }
