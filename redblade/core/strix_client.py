"""Strix integration — runs Strix as external pentest tool via Kali MCP.

Strix is an OPTIONAL third-party pentest tool. If not installed or disabled,
Redblade uses its own pentest engine (PentestSpecialist._test_vector).

To enable:
  1. Install Strix on Kali (per its own instructions)
  2. Set REDBLADE_USE_STRIX=true and REDBLADE_STRIX_PATH in .env
  3. Redblade will call Strix via Kali MCP for Phase 07
"""

import json

from rich.console import Console

from redblade.mcp.kali_client import KaliMCPClient
from redblade.config import USE_STRIX, STRIX_PATH

console = Console()


class StrixClient:
    """Interface to Strix pentest tool running on Kali."""

    def __init__(self, kali: KaliMCPClient):
        self.kali = kali
        self.available = False

        if not USE_STRIX:
            console.print("[dim]  Strix: disabled (REDBLADE_USE_STRIX=false)[/dim]")
            return

        if not kali.connected:
            console.print("[yellow]  Strix: enabled but Kali MCP not connected[/yellow]")
            return

        result = kali.execute(
            "custom_script",
            {"command": f"test -f {STRIX_PATH} && echo 'installed' || echo 'not_found'"},
            description="Check Strix installation",
        )
        if result.get("success") and "installed" in result.get("output", ""):
            self.available = True
            console.print("[green]  ✓ Strix available on Kali[/green]")
        else:
            console.print(
                "[yellow]  ⚠ Strix enabled but not found on Kali. "
                f"Install at {STRIX_PATH} or set REDBLADE_USE_STRIX=false[/yellow]"
            )

    def run_pentest(
        self,
        target_url: str,
        auth_token: str = "",
        endpoints: list[str] | None = None,
        output_dir: str = "/tmp/strix-output",
    ) -> dict:
        """Run Strix pentest via Kali MCP."""
        if not self.available:
            return {"success": False, "error": "Strix not available", "findings": []}

        cmd_parts = [
            STRIX_PATH,
            "--target", target_url,
            "--output", output_dir,
            "--format", "json",
        ]
        if auth_token:
            cmd_parts.extend(["--auth-token", auth_token])
        if endpoints:
            cmd_parts.extend(["--endpoints", ",".join(endpoints)])

        command = " ".join(cmd_parts)

        console.print("[cyan]  🤖 Running Strix pentest via Kali MCP...[/cyan]")
        result = self.kali.execute(
            "custom_script",
            {"command": command},
            description=f"Strix pentest against {target_url}",
        )

        if not result.get("success"):
            return {"success": False, "error": result.get("error", ""), "findings": []}

        read_result = self.kali.execute(
            "custom_script",
            {"command": f"cat {output_dir}/results.json 2>/dev/null || echo '{{}}'"},
            description="Read Strix results",
        )
        try:
            findings_doc = json.loads(read_result.get("output", "{}"))
        except (json.JSONDecodeError, ValueError):
            return {"success": True, "findings": [], "raw": read_result.get("output", "")}

        findings = findings_doc.get("findings", []) if isinstance(findings_doc, dict) else []
        console.print(f"[green]  ✓ Strix complete: {len(findings)} findings[/green]")
        return {"success": True, "findings": findings, "raw": findings_doc}


def is_strix_enabled() -> bool:
    """Check if Strix integration is enabled."""
    return USE_STRIX
