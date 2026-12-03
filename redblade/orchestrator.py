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
        llm_mode: str = "hybrid",
        model: str = "",
        model_local: str = "",
        interactive: bool = True,
        accepted_risks: str = "",
        bounty_mode: bool = False,
        auth_token: str = "",
        known_endpoints: str = "",
        autofix: bool = False,
        approval_bridge=None,
        llm_bridge=None,
        on_phase_start=None,
        on_phase_complete=None,
    ):
        self.target = target
        self.source = source
        self.target_url = target_url
        self.llm_mode = llm_mode
        self.model = model
        self.model_local = model_local
        self.interactive = interactive
        self.accepted_risks = accepted_risks
        self.bounty_mode = bounty_mode
        self.auth_token = auth_token
        self.known_endpoints = known_endpoints
        self.autofix = autofix
        self.output_dir = (output_dir or OUTPUT_DIR) / target
        self.requested_phases = phases or list(PHASES.keys())
        self.results: list[dict] = []
        # Full findings collected across all phases (for ledger + auto-fix).
        self.all_findings: list[dict] = []
        # Web UI hooks — bridges route guardrail/LLM prompts to the browser
        # instead of the terminal; callbacks report phase progress in
        # real time (see redblade/web/server.py's background scan runner).
        self.approval_bridge = approval_bridge
        self.llm_bridge = llm_bridge
        self.on_phase_start = on_phase_start
        self.on_phase_complete = on_phase_complete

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

        # SQLite ledger — scan history, API cost tracking, cross-run dedup.
        ledger = None
        scan_id = 0
        try:
            from redblade.core.ledger import Ledger

            ledger = Ledger()
            scan_id = ledger.start_scan(
                self.target, self.source, self.requested_phases, self.llm_mode
            )
        except Exception as e:
            console.print(f"[dim]  Ledger unavailable: {e}[/dim]")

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
                    "model": self.model,
                    "model_local": self.model_local,
                    "guardrail_level": phase_config.get("guardrail_level", 1),
                    "interactive": self.interactive,
                    "accepted_risks": self.accepted_risks,
                    "bounty_mode": self.bounty_mode,
                    "auth_token": self.auth_token,
                    "known_endpoints": self.known_endpoints,
                    "approval_bridge": self.approval_bridge,
                    "llm_bridge": self.llm_bridge,
                    "ledger": ledger,
                    "scan_id": scan_id,
                },
            )

            if self.on_phase_start:
                self.on_phase_start(phase_name)

            output_path = phase.execute()
            summary = phase.get_summary()
            self.results.append(summary)
            self.all_findings.extend(phase.findings)

            if self.on_phase_complete:
                self.on_phase_complete(phase_name, summary)

        end_time = datetime.now(timezone.utc)

        # Optional auto-fix: generate patches for CRITICAL/HIGH findings and,
        # when GITHUB_TOKEN + a github source are present, open a review PR.
        if self.autofix and self.all_findings:
            self._run_autofix(ledger, scan_id)

        # Close out the ledger with the findings summary + a cost line.
        if ledger is not None:
            duration = (end_time - start_time).total_seconds()
            ledger.end_scan(scan_id, self.all_findings, duration_sec=duration)
            for f in self.all_findings:
                ledger.record_finding(scan_id, f)
            cost = ledger.get_cost_summary(scan_id)
            console.print(
                f"[dim]  Cost: ${cost['total_cost_usd']:.4f} "
                f"({cost['total_calls']} API calls, "
                f"{cost['total_tokens_in']}+{cost['total_tokens_out']} tokens)[/dim]"
            )
            ledger.close()

        # Consolidated report: assemble 12-full-assessment.md from all phase
        # outputs. Best-effort — the scan already succeeded, so a report failure
        # must not break the run.
        try:
            from redblade.report.generator import generate_full_report
            report_path = generate_full_report(self.output_dir)
            console.print(f"[green]  ✓ Consolidated report → {report_path}[/green]")
        except Exception as e:
            console.print(f"[yellow]  ⚠ Could not generate consolidated report: {e}[/yellow]")

        # Write metadata.json
        self._write_metadata(start_time, end_time)

        # Print summary
        self._print_summary()

    def _run_autofix(self, ledger, scan_id: int):
        """Generate auto-fix suggestions and optionally open a GitHub PR."""
        try:
            from redblade.core.autofix import AutoFixGenerator
            from redblade.core.llm_client import LLMClient

            console.print("\n[bold]═══ Auto-Fix ═══[/bold]")
            llm = LLMClient(
                mode=self.llm_mode,
                output_dir=self.output_dir,
                phase_config={"dual_use": False},
                llm_bridge=self.llm_bridge,
                ledger=ledger,
                scan_id=scan_id,
            )
            generator = AutoFixGenerator(llm)
            fixes = generator.generate_fixes(self.all_findings)
            if not fixes:
                console.print("[dim]  Auto-fix: no fixes generated.[/dim]")
                return
            path = generator.save_fixes(fixes, self.output_dir)
            console.print(f"[green]  ✓ Auto-fixes saved → {path}[/green]")
            # Opt-in PR creation (needs GITHUB_TOKEN + a github source).
            generator.create_github_pr(fixes, self.source)
        except Exception as e:
            console.print(f"[yellow]  ⚠ Auto-fix failed: {e}[/yellow]")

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
