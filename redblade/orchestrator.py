"""Redblade pipeline orchestrator — chains phases and manages execution."""

import importlib
import json
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console
from rich.table import Table

from redblade.config import PHASES, OUTPUT_DIR

console = Console()


class PipelineOrchestrator:
    """Orchestrates the execution of assessment phases."""

    def __init__(
        self,
        target: str,
        source: str,
        phases: list[str] | None = None,
        output_dir: Path | None = None,
        target_url: str = "",
        llm_mode: str = "auto",
        interactive: bool = True,
        accepted_risks: str = "",
        bounty_mode: bool = False,
        auth_token: str = "",
        known_endpoints: str = "",
    ):
        self.target = target
        self.source = source
        self.target_url = target_url
        self.llm_mode = llm_mode
        self.interactive = interactive
        self.accepted_risks = accepted_risks
        self.bounty_mode = bounty_mode
        self.auth_token = auth_token
        self.known_endpoints = known_endpoints
        self.output_dir = (output_dir or OUTPUT_DIR) / target
        self.requested_phases = phases or list(PHASES.keys())
        self.results: list[dict] = []

    def run(self):
        """Execute the pipeline."""
        # Create output directory
        self.output_dir.mkdir(parents=True, exist_ok=True)

        console.print(f"\n[bold]{'='*60}[/bold]")
        console.print(f"[bold cyan]REDBLADE[/bold cyan] — Cybersecurity Assessment Pipeline")
        console.print(f"[bold]{'='*60}[/bold]")
        console.print(f"  Target:  [bold]{self.target}[/bold]")
        console.print(f"  Source:  {self.source}")
        console.print(f"  Phases:  {', '.join(self.requested_phases)}")
        console.print(f"  Output:  {self.output_dir}")
        console.print(f"[bold]{'='*60}[/bold]\n")

        start_time = datetime.now(timezone.utc)

        # Execute each requested phase in order
        for phase_name in self.requested_phases:
            if phase_name not in PHASES:
                console.print(f"[bold red]✗[/bold red] Unknown phase: '{phase_name}'. Skipping.")
                continue

            phase_config = PHASES[phase_name]

            # Dynamically import and instantiate the phase
            module = importlib.import_module(phase_config["module"])
            phase_class = getattr(module, phase_config["class"])

            phase = phase_class(
                target=self.target,
                source=self.source,
                output_dir=self.output_dir,
                config={
                    "target_url": self.target_url,
                    "llm_mode": self.llm_mode,
                    "guardrail_level": phase_config.get("guardrail_level", 1),
                    "interactive": self.interactive,
                    "accepted_risks": self.accepted_risks,
                    "bounty_mode": self.bounty_mode,
                    "auth_token": self.auth_token,
                    "known_endpoints": self.known_endpoints,
                },
            )

            output_path = phase.execute()
            self.results.append(phase.get_summary())

        end_time = datetime.now(timezone.utc)

        # Write metadata.json
        self._write_metadata(start_time, end_time)

        # Print summary
        self._print_summary()

    def _write_metadata(self, start_time: datetime, end_time: datetime):
        """Write metadata.json for this assessment."""
        metadata = {
            "target": self.target,
            "source": self.source,
            "target_url": self.target_url,
            "date": start_time.isoformat(),
            "duration": f"{(end_time - start_time).total_seconds():.1f}s",
            "phases_run": self.requested_phases,
            "findings": self._aggregate_findings(),
            "status": "completed",
            "redblade_version": "0.1.0",
        }

        metadata_path = self.output_dir / "metadata.json"
        metadata_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    def _aggregate_findings(self) -> dict:
        """Aggregate finding counts across all phases."""
        totals: dict[str, int] = {}
        for result in self.results:
            for sev, count in result.get("severities", {}).items():
                totals[sev] = totals.get(sev, 0) + count
        return totals

    def _print_summary(self):
        """Print a summary table of the assessment."""
        console.print(f"\n[bold]{'='*60}[/bold]")
        console.print("[bold green]ASSESSMENT COMPLETE[/bold green]")
        console.print(f"[bold]{'='*60}[/bold]\n")

        table = Table(title="Phase Results")
        table.add_column("Phase", style="cyan")
        table.add_column("Findings", justify="right")
        table.add_column("Duration", justify="right")

        for result in self.results:
            table.add_row(
                result["phase"],
                str(result["findings_count"]),
                result["duration"],
            )

        console.print(table)

        findings = self._aggregate_findings()
        if findings:
            console.print("\n[bold]Finding Summary:[/bold]")
            for sev in ["critical", "high", "medium", "low", "info"]:
                if sev in findings:
                    color = {
                        "critical": "red",
                        "high": "yellow",
                        "medium": "blue",
                        "low": "cyan",
                        "info": "dim",
                    }.get(sev, "white")
                    console.print(f"  [{color}]{sev.upper()}: {findings[sev]}[/{color}]")

        console.print(f"\n  Results saved to: [bold]{self.output_dir}[/bold]\n")
