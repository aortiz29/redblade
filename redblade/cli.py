"""Redblade CLI — main entry point."""

import csv
from pathlib import Path

import click
from rich.console import Console

from redblade import __version__
from redblade.config import PHASES, OUTPUT_DIR, WEB_HOST, WEB_PORT
from redblade.orchestrator import PipelineOrchestrator

console = Console()

PHASE_NAMES = list(PHASES.keys())


@click.group()
@click.version_option(version=__version__, prog_name="redblade")
def main():
    """Redblade — Autonomous Cybersecurity Assessment Pipeline."""
    pass


@main.command()
@click.option("--target", "-t", required=False, help="Target name (e.g., portal-api)")
@click.option(
    "--source", "-s", required=False,
    help="Source: git URL, local path to zip, or target URL"
)
@click.option(
    "--target-url", "-u", default="",
    help="Target URL for active testing phases (e.g., https://staging.company.com)"
)
@click.option(
    "--phases", "-p", default="all",
    help=(
        "Comma-separated phases to run. "
        f"Options: {', '.join(PHASE_NAMES)}, all. Default: all"
    ),
)
@click.option(
    "--batch", "-b", type=click.Path(exists=True),
    help="CSV file with multiple targets"
)
@click.option(
    "--output-dir", "-o", type=click.Path(),
    default=None, help="Output directory (default: ./redblade-outputs)"
)
@click.option(
    "--llm-mode", "-m", default="hybrid",
    type=click.Choice(["hybrid", "api", "manual", "local", "auto"]),
    help="LLM mode: hybrid (recommended — free for passive phases, api for dual-use), "
         "api ($$$, forces the Anthropic API), manual (export prompts), "
         "local (Ollama/LM Studio), auto (legacy: api if key available, else manual)"
)
@click.option(
    "--bounty", is_flag=True, default=False,
    help="Bug bounty mode: enables scope/RoE parsing and submission draft generation"
)
@click.option(
    "--brief", type=click.Path(exists=True),
    help="[Bounty mode] Path to program brief/description file"
)
@click.option(
    "--accepted-risks", type=click.Path(exists=True), default=None,
    help="Path to accepted risks file (vendor's known by-design behaviors)"
)
@click.option(
    "--dry-run", is_flag=True, default=False,
    help="Run ingestion and recon, show generated prompts, then STOP (no LLM calls)"
)
@click.option(
    "--no-interactive", is_flag=True, default=False,
    help="Non-interactive mode: skip guardrail prompts (deny all Level 2+3 phases)"
)
@click.option(
    "--auth-token", default="",
    help="Bearer token for authenticated API requests (Authorization: Bearer {token})"
)
@click.option(
    "--endpoints", "endpoints", default="",
    help="Comma-separated known endpoints to fuzz FIRST, before the generic "
         "wordlist (e.g. --endpoints /oky/open-service/status,/oky/open-service/exchange)"
)
@click.option(
    "--autofix", is_flag=True, default=False,
    help="Generate code-fix suggestions for CRITICAL/HIGH findings (and open a "
         "GitHub PR when GITHUB_TOKEN is set and the source is a github repo)"
)
def scan(target, source, target_url, phases, batch, output_dir, llm_mode, bounty, brief,
         accepted_risks, dry_run, no_interactive, auth_token, endpoints, autofix):
    """Run a security assessment against one or more targets."""
    out_dir = Path(output_dir) if output_dir else OUTPUT_DIR

    if batch:
        _run_batch(batch, phases, out_dir)
        return

    if not target or not source:
        console.print(
            "[bold red]Error:[/bold red] --target and --source are required "
            "(or use --batch for CSV input)"
        )
        raise SystemExit(1)

    phase_list = PHASE_NAMES if phases == "all" else [p.strip() for p in phases.split(",")]

    orchestrator = PipelineOrchestrator(
        target=target,
        source=source,
        phases=phase_list,
        output_dir=out_dir,
        target_url=target_url,
        llm_mode=llm_mode,
        interactive=not no_interactive,
        accepted_risks=accepted_risks or "",
        bounty_mode=bounty,
        auth_token=auth_token,
        known_endpoints=endpoints,
        autofix=autofix,
    )
    orchestrator.run()


def _run_batch(csv_path: str, default_phases: str, output_dir: Path):
    """Run assessments for multiple targets from a CSV file."""
    console.print(f"\n[bold cyan]BATCH MODE[/bold cyan] — Loading targets from {csv_path}\n")

    with open(csv_path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        targets = list(reader)

    console.print(f"  Found [bold]{len(targets)}[/bold] targets\n")

    for i, row in enumerate(targets, 1):
        console.print(f"\n[bold]{'─'*60}[/bold]")
        console.print(f"  Target {i}/{len(targets)}: [bold]{row['name']}[/bold]")
        console.print(f"[bold]{'─'*60}[/bold]")

        row_phases = row.get("phases", default_phases)
        if row_phases == "all":
            phase_list = PHASE_NAMES
        else:
            phase_list = [p.strip() for p in row_phases.replace("|", ",").split(",")]

        orchestrator = PipelineOrchestrator(
            target=row["name"],
            source=row["source"],
            phases=phase_list,
            output_dir=output_dir,
            target_url=row.get("target_url", ""),
            auth_token=row.get("auth_token", ""),
            known_endpoints=row.get("known_endpoints", ""),
        )
        orchestrator.run()

    console.print(f"\n[bold green]BATCH COMPLETE[/bold green] — {len(targets)} targets processed\n")


@main.command()
@click.option("--input", "-i", "input_dir", required=True, type=click.Path(exists=True),
              help="Path to assessment output directory")
@click.option("--format", "-f", "output_format", default="md", type=click.Choice(["md"]),
              help="Output format (only 'md' for now; html/pdf reserved for future use)")
@click.option("--llm-summary", is_flag=True, default=False,
              help="Use the Anthropic API to generate the executive summary (requires ANTHROPIC_API_KEY)")
def report(input_dir, output_format, llm_summary):
    """Generate a consolidated, executive-ready full-assessment.md report."""
    from redblade.report.generator import generate_full_report

    input_path = Path(input_dir)
    output_path = generate_full_report(input_path, llm_summary=llm_summary)
    console.print(f"\n[bold green]✓[/bold green] Full report generated → {output_path}\n")


@main.command()
@click.option("--scan-id", "-s", "scan_id", type=int, default=None,
              help="Show costs for a specific scan ID (default: all scans)")
def costs(scan_id):
    """Show API cost summary and scan history from the ledger."""
    from redblade.core.ledger import Ledger

    ledger = Ledger()
    cost = ledger.get_cost_summary(scan_id)
    if scan_id:
        console.print(f"[bold]Scan #{scan_id}:[/bold] ${cost['total_cost_usd']:.4f} "
                      f"({cost['total_calls']} calls)")
    else:
        console.print(f"[bold]All scans:[/bold] ${cost['total_cost_usd']:.4f} "
                      f"({cost['total_calls']} calls, "
                      f"{cost['total_tokens_in']}+{cost['total_tokens_out']} tokens)")

    history = ledger.get_scan_history()
    if history:
        console.print("\n[bold]Recent scans:[/bold]")
        for scan in history:
            console.print(
                f"  #{scan['id']} {scan['target']} — {scan.get('total_findings', 0)} findings "
                f"(C:{scan.get('critical', 0)} H:{scan.get('high', 0)} "
                f"M:{scan.get('medium', 0)} L:{scan.get('low', 0)})"
            )
    ledger.close()


@main.command()
@click.option("--host", "-h", default=WEB_HOST, help=f"Host to bind (default: {WEB_HOST})")
@click.option("--port", "-p", default=WEB_PORT, type=int,
              help=f"Port to bind (default: {WEB_PORT})")
def serve(host, port):
    """Launch the Redblade Web UI."""
    console.print(f"\n[bold cyan]REDBLADE[/bold cyan] Web UI starting on http://{host}:{port}\n")

    import uvicorn
    from redblade.web.server import app

    uvicorn.run(app, host=host, port=port)


@main.command()
@click.option("--target", "-t", required=True, help="Target name (must have existing scan results)")
@click.option("--question", "-q", required=True, help="Question about the scan results")
def ask(target, question):
    """Ask questions about scan results — interrogation chat.

    Examples:
      redblade ask -t myapp --question "Why didn't you find any XSS?"
      redblade ask -t myapp -q "What are the most critical findings?"
    """
    from redblade.core.llm_client import LLMClient

    target_dir = OUTPUT_DIR / target
    if not target_dir.exists():
        console.print(f"[bold red]✗ No results found for target '{target}'[/bold red]")
        raise SystemExit(1)

    # Load all .md outputs
    context_parts = []
    for md_file in sorted(target_dir.glob("*.md")):
        content = md_file.read_text(encoding="utf-8")
        context_parts.append(f"## {md_file.name}\n\n{content[:3000]}")  # Limit per file

    if not context_parts:
        console.print(f"[yellow]No assessment results found for target '{target}'[/yellow]")
        raise SystemExit(1)

    full_context = "\n\n---\n\n".join(context_parts)

    llm = LLMClient(mode="auto")

    system_prompt = (
        "You are Redblade's interrogation assistant. You have access to scan results "
        "for a security assessment. Answer the user's questions based on the data.\n\n"
        "If asked 'why didn't you find X?', explain:\n"
        "1. Whether the vulnerability type was in scope\n"
        "2. Whether the relevant code/endpoints were analyzed\n"
        "3. What might have caused it to be missed\n\n"
        "Be honest about limitations and trade-offs."
    )

    response = llm.analyze(
        system_prompt=system_prompt,
        user_prompt=f"## Scan Results\n\n{full_context[:50000]}\n\n## Question\n\n{question}",
        phase_name="interrogation",
        chunk_id=0,
        max_tokens=3000,
    )

    if llm.mode == "api":
        console.print(f"\n[bold]Answer:[/bold]\n\n{response}\n")
    else:
        console.print(f"\n[yellow]Prompt exported to manual mode. Execute it to get the answer.[/yellow]\n")


@main.command(name="phases")
def list_phases():
    """List all available assessment phases."""
    from rich.table import Table

    table = Table(title="Redblade Assessment Phases")
    table.add_column("#", justify="right", style="bold")
    table.add_column("Phase", style="cyan", no_wrap=True)
    table.add_column("Description")
    table.add_column("Needs Code", justify="center")
    table.add_column("Needs Auth", justify="center")
    table.add_column("Dual-Use", justify="center")

    for name, config in PHASES.items():
        table.add_row(
            f"{config['number']:02d}",
            name,
            config["description"],
            "✓" if config["requires_source_code"] else "",
            "✓" if config["requires_authorization"] else "",
            "⚠" if config["dual_use"] else "",
        )

    console.print()
    console.print(table)
    console.print()


if __name__ == "__main__":
    main()
