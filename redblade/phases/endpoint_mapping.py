"""Phase 01 — Endpoint Mapping: Extract endpoints, map attack surface, detect Shadow APIs."""

from pathlib import Path

from rich.console import Console

from redblade.phases.base import BasePhase
from redblade.core.ingestion import SourceIngestion
from redblade.core.file_scanner import FileScanner
from redblade.core.llm_client import LLMClient

console = Console()

SYSTEM_PROMPT_PATH = Path(__file__).parent.parent / "prompts" / "endpoint_mapping" / "system.md"


class EndpointMappingPhase(BasePhase):
    name = "endpoint-mapping"
    number = 1
    filename = "01-endpoint-mapping.md"
    requires_source_code = True
    requires_authorization = False
    dual_use = False

    def run(self):
        # 1. Acquire source code
        ingestion = SourceIngestion(self.source)
        try:
            source_dir = ingestion.acquire()
        except Exception as e:
            console.print(f"[bold red]✗ Source acquisition failed: {e}[/bold red]")
            return

        # 2. Scan files
        scanner = FileScanner(source_dir)
        files = scanner.scan()

        if not files:
            console.print("[yellow]No source code files found. Nothing to analyze.[/yellow]")
            return

        # 3. Load system prompt
        system_prompt = SYSTEM_PROMPT_PATH.read_text(encoding="utf-8")

        # 4. Initialize LLM client
        llm = LLMClient(
            mode=self.config.get("llm_mode", "hybrid"),
            output_dir=self.output_dir,
            phase_config=self.llm_phase_config(),
            llm_bridge=self.config.get("llm_bridge"),
            ledger=self.config.get("ledger"),
            scan_id=self.config.get("scan_id", 0),
        )

        # 5. Build chunks and analyze
        chunks = scanner.build_context_chunks(max_tokens_per_chunk=80000)
        all_endpoints = []

        for i, chunk in enumerate(chunks):
            console.print(
                f"[cyan]  Analyzing chunk {i + 1}/{len(chunks)} "
                f"({len(chunk)} files, "
                f"{sum(f['lines'] for f in chunk):,} lines)...[/cyan]"
            )

            # Build user prompt with code
            user_prompt = self._build_user_prompt(chunk, scanner)

            # Call LLM
            response = llm.analyze(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                phase_name="endpoint-mapping",
                chunk_id=i,
                max_tokens=8000,
            )

            # Parse endpoints from response
            if llm.returns_real_response:
                endpoints = llm.parse_findings_from_response(response)
                all_endpoints.extend(endpoints)

        # 6. Convert endpoints to findings
        if all_endpoints:
            for ep in all_endpoints:
                shadow_label = " [SHADOW API]" if ep.get("shadow_api") else ""
                method = ep.get("method", "?")
                path = ep.get("path", ep.get("title", "unknown"))

                self.add_finding(
                    title=f"{method} {path}{shadow_label}",
                    severity="HIGH" if ep.get("shadow_api") else "INFO",
                    description=ep.get("notes", ep.get("description", f"Endpoint: {method} {path}")),
                    location=ep.get("location", ""),
                    evidence=self._format_endpoint_evidence(ep),
                    remediation=(
                        "Review this shadow API. Add authentication, document it, "
                        "or remove it if not needed."
                        if ep.get("shadow_api")
                        else ""
                    ),
                )

            console.print(
                f"[green]  Found {len(all_endpoints)} endpoints "
                f"({sum(1 for e in all_endpoints if e.get('shadow_api'))} shadow APIs)[/green]"
            )
        else:
            console.print("[yellow]  No endpoints found or running in manual mode.[/yellow]")

        # Cleanup
        ingestion.cleanup()

    def _build_user_prompt(self, files: list[dict], scanner: FileScanner) -> str:
        """Build the user prompt with code files."""
        parts = [
            "# Source Code Analysis Request",
            "",
            "## Project Structure",
            scanner.get_file_tree(),
            "",
            "## Files to Analyze",
            "",
        ]

        for f in files:
            parts.append(f"### {f['path']} ({f['language']}, {f['lines']} lines)")
            parts.append(f"```{f['extension'].lstrip('.')}")
            parts.append(f["content"])
            parts.append("```")
            parts.append("")

        return "\n".join(parts)

    def _format_endpoint_evidence(self, ep: dict) -> str:
        """Format endpoint details as evidence text."""
        lines = []
        if ep.get("method"):
            lines.append(f"Method: {ep['method']}")
        if ep.get("path"):
            lines.append(f"Path: {ep['path']}")
        if ep.get("parameters"):
            params = ", ".join(
                f"{p.get('name', '?')} ({p.get('in', '?')}: {p.get('type', '?')})"
                for p in ep["parameters"]
            )
            lines.append(f"Parameters: {params}")
        if ep.get("auth"):
            auth = ep["auth"]
            lines.append(f"Auth required: {auth.get('required', '?')} ({auth.get('type', '?')})")
        if ep.get("framework"):
            lines.append(f"Framework: {ep['framework']}")
        if ep.get("shadow_reason"):
            lines.append(f"Shadow reason: {ep['shadow_reason']}")
        return "\n".join(lines)
