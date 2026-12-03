"""Kali MCP Client — connects to the MCP server running on Kali Linux.

The MCP server exposes security tools as callable functions.
This client sends commands and receives results.

If the Kali MCP is not available, commands are exported as a .md file
with instructions for manual execution.
"""

import json
import os
import httpx
from pathlib import Path
from rich.console import Console

from redblade.config import KALI_MCP_HOST, KALI_MCP_PORT

console = Console()


class KaliMCPClient:
    """Client for the Kali MCP server."""

    # Maps common LLM-proposed short names to the MCP server's canonical tool names.
    TOOL_ALIASES = {
        # Recon / scanning
        "nmap": "nmap_scan",
        "nuclei": "nuclei_scan",
        "openvas": "openvas_scan",
        "whatweb": "whatweb_scan",
        # Enumeración
        "smbclient": "smbclient_run",
        "smb": "smbclient_run",
        "enum4linux": "enum4linux_run",
        "enum4linux-ng": "enum4linux_run",
        "gobuster": "gobuster_run",
        "ffuf": "ffuf_run",
        "nikto": "nikto_scan",
        # Web exploitation
        "curl": "curl_run",
        "wget": "wget_run",
        "sqlmap": "sqlmap_run",
        "wpscan": "wpscan_run",
        # Credenciales
        "hydra": "hydra_run",
        "john": "john_run",
        "john the ripper": "john_run",
        # AD / lateral
        "bloodhound": "bloodhound_collect",
        "crackmapexec": "crackmapexec_run",
        "cme": "crackmapexec_run",
        "impacket": "impacket_run",
        "certipy": "certipy_run",
        # Exploit framework
        "metasploit": "metasploit_run",
        "msf": "metasploit_run",
    }

    def __init__(self, output_dir: Path | None = None):
        self.host = KALI_MCP_HOST
        self.port = KALI_MCP_PORT
        self.base_url = f"http://{self.host}:{self.port}" if self.host else ""
        self.connected = False
        self.output_dir = output_dir
        self.command_log: list[dict] = []

        if self.base_url:
            self._check_connection()
        else:
            console.print(
                "[yellow]  ⚠ Kali MCP not configured. "
                "Commands will be exported for manual execution.[/yellow]"
            )

    def _check_connection(self):
        """Check if the Kali MCP server is reachable."""
        try:
            with httpx.Client(timeout=5) as client:
                response = client.get(f"{self.base_url}/health")
                if response.status_code == 200:
                    self.connected = True
                    console.print(
                        f"[green]  ✓ Kali MCP connected — {self.host}:{self.port}[/green]"
                    )
        except Exception:
            console.print(
                f"[yellow]  ⚠ Kali MCP at {self.host}:{self.port} is not reachable. "
                f"Commands will be exported for manual execution.[/yellow]"
            )

    def execute(self, tool: str, params: dict, description: str = "") -> dict:
        """Execute a tool on the Kali MCP server.

        Args:
            tool: Tool name (nmap_scan, nuclei_scan, metasploit_run, etc.)
            params: Tool parameters
            description: Human-readable description of what this command does

        Returns:
            Dict with: success, output, error
        """
        # Normalize common short names to the MCP server's canonical tool names.
        tool = self.TOOL_ALIASES.get(tool.strip().lower(), tool)
        command = {"tool": tool, "params": params, "description": description}
        self.command_log.append(command)

        if self.connected:
            return self._execute_remote(tool, params)
        else:
            return self._export_command(command)

    def _execute_remote(self, tool: str, params: dict) -> dict:
        """Send command to the Kali MCP server."""
        try:
            with httpx.Client(timeout=300) as client:  # Long timeout for scans
                response = client.post(
                    f"{self.base_url}/execute",
                    json={"tool": tool, "params": params},
                    headers={"X-Redblade-Token": os.getenv("REDBLADE_MCP_TOKEN", "")},
                )
                if response.status_code == 200:
                    result = response.json()
                    console.print(f"[green]  ✓ [{tool}] completed[/green]")
                    return {"success": True, "output": result.get("output", ""), "error": ""}
                else:
                    error = response.text
                    console.print(f"[red]  ✗ [{tool}] failed: {error}[/red]")
                    return {"success": False, "output": "", "error": error}
        except Exception as e:
            console.print(f"[red]  ✗ [{tool}] connection error: {e}[/red]")
            return {"success": False, "output": "", "error": str(e)}

    def _export_command(self, command: dict) -> dict:
        """Export command for manual execution on Kali."""
        if self.output_dir:
            export_dir = self.output_dir / "kali-commands"
            export_dir.mkdir(parents=True, exist_ok=True)

            idx = len(list(export_dir.glob("*.md"))) + 1
            filename = f"{idx:03d}-{command['tool']}.md"
            filepath = export_dir / filename

            content = (
                f"# Kali Manual Command — {command['tool']}\n\n"
                f"**Description:** {command.get('description', 'N/A')}\n\n"
                f"## Command\n\n"
                f"Execute this on your Kali Linux:\n\n"
                f"```bash\n{self._tool_to_command(command['tool'], command['params'])}\n```\n\n"
                f"## Parameters\n\n```json\n{json.dumps(command['params'], indent=2)}\n```\n\n"
                f"## After Execution\n\n"
                f"Save the output to: `{export_dir}/{idx:03d}-{command['tool']}-result.txt`\n"
            )

            filepath.write_text(content, encoding="utf-8")
            console.print(f"[yellow]  📋 Command exported → {filepath}[/yellow]")

        return {
            "success": False,
            "output": f"[MANUAL MODE] Command exported. Execute on Kali manually.",
            "error": "Kali MCP not connected",
        }

    def _tool_to_command(self, tool: str, params: dict) -> str:
        """Convert a tool name + params to a Kali CLI command."""
        commands = {
            "nmap_scan": f"nmap {params.get('flags', '-sV -sC')} {params.get('target', '')}",
            "nuclei_scan": f"nuclei -u {params.get('target', '')} {params.get('flags', '-severity critical,high')}",
            "openvas_scan": f"# OpenVAS scan against {params.get('target', '')}\n# Use Greenbone web UI or gvm-cli",
            "bloodhound_collect": f"bloodhound-python -u {params.get('username', 'user')} -p {params.get('password', 'pass')} -d {params.get('domain', '')} -c All",
            "metasploit_run": f"msfconsole -x \"use {params.get('module', '')}; set RHOSTS {params.get('target', '')}; {params.get('extra', '')}; run\"",
            "sqlmap_run": f"sqlmap -u \"{params.get('url', '')}\" {params.get('flags', '--batch --dbs')}",
            "crackmapexec_run": f"crackmapexec {params.get('protocol', 'smb')} {params.get('target', '')} {params.get('flags', '')}",
            "impacket_run": f"{params.get('tool', 'GetUserSPNs.py')} {params.get('domain', '')}/{params.get('username', '')}:{params.get('password', '')} {params.get('flags', '')}",
            "gobuster_run": f"gobuster dir -u {params.get('url', '')} -w {params.get('wordlist', '/usr/share/wordlists/dirb/common.txt')} {params.get('flags', '')}",
            "nikto_scan": f"nikto -h {params.get('target', '')} {params.get('flags', '')}",
            "certipy_run": f"certipy find -u {params.get('username', '')}@{params.get('domain', '')} -p {params.get('password', '')} {params.get('flags', '')}",
            "custom_script": f"{params.get('command', 'echo No command specified')}",
        }
        return commands.get(tool, f"# Unknown tool: {tool}\n# Params: {json.dumps(params)}")

    def export_all_commands(self) -> Path | None:
        """Export all logged commands as a single .md file."""
        if not self.output_dir or not self.command_log:
            return None

        filepath = self.output_dir / "kali-commands-all.md"
        lines = ["# Kali MCP — All Commands\n"]

        for i, cmd in enumerate(self.command_log, 1):
            lines.append(f"## {i}. {cmd['tool']}")
            lines.append(f"**Description:** {cmd.get('description', '')}\n")
            lines.append(f"```bash\n{self._tool_to_command(cmd['tool'], cmd['params'])}\n```\n")

        filepath.write_text("\n".join(lines), encoding="utf-8")
        return filepath
