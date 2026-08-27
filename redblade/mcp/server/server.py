#!/usr/bin/env python3
"""Redblade MCP Server — runs on Kali Linux and exposes security tools.

Usage:
  python server.py --host 0.0.0.0 --port 3000
"""

import sys
import argparse
import json
import subprocess
import logging
from pathlib import Path
from datetime import datetime

try:
    from fastapi import FastAPI, HTTPException
    from uvicorn import run as run_uvicorn
except ImportError:
    print("Error: FastAPI and Uvicorn are required. Install with: pip install fastapi uvicorn")
    sys.exit(1)

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('redblade-mcp.log'),
        logging.StreamHandler(),
    ]
)
logger = logging.getLogger(__name__)

app = FastAPI(title="Redblade MCP Server", version="0.1.0")

# Whitelisted tools
ALLOWED_TOOLS = {
    "nmap_scan",
    "nuclei_scan",
    "openvas_scan",
    "bloodhound_collect",
    "metasploit_run",
    "sqlmap_run",
    "crackmapexec_run",
    "impacket_run",
    "gobuster_run",
    "nikto_scan",
    "certipy_run",
    "custom_script",
}

DEFAULT_TIMEOUT = 300  # seconds


@app.get("/health")
async def health():
    """Health check endpoint."""
    return {
        "status": "ok",
        "timestamp": datetime.utcnow().isoformat(),
        "tools": sorted(list(ALLOWED_TOOLS)),
    }


@app.post("/execute")
async def execute(request: dict):
    """Execute a security tool.

    Request JSON:
    {
        "tool": "nmap_scan",
        "params": {"target": "10.0.1.0/24", "flags": "-sV"}
    }
    """
    tool = request.get("tool", "").lower()
    params = request.get("params", {})

    if not tool or tool not in ALLOWED_TOOLS:
        logger.warning(f"Rejected execution of unknown tool: {tool}")
        raise HTTPException(status_code=400, detail=f"Tool '{tool}' not allowed")

    logger.info(f"Executing {tool} with params: {params}")

    try:
        # Build command based on tool
        command = _build_command(tool, params)
        if not command:
            raise HTTPException(status_code=400, detail=f"Cannot build command for {tool}")

        # Execute command
        result = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            text=True,
            timeout=DEFAULT_TIMEOUT,
        )

        output = result.stdout if result.returncode == 0 else result.stderr
        logger.info(f"{tool} completed with exit code {result.returncode}")

        return {
            "tool": tool,
            "exit_code": result.returncode,
            "output": output[:50000],  # Limit output to 50KB
            "timestamp": datetime.utcnow().isoformat(),
        }

    except subprocess.TimeoutExpired:
        logger.error(f"{tool} timed out after {DEFAULT_TIMEOUT}s")
        raise HTTPException(status_code=504, detail=f"Tool execution timed out")
    except Exception as e:
        logger.error(f"Error executing {tool}: {e}")
        raise HTTPException(status_code=500, detail=str(e))


def _build_command(tool: str, params: dict) -> str | None:
    """Build shell command from tool name and parameters."""
    try:
        if tool == "nmap_scan":
            target = params.get("target", "")
            flags = params.get("flags", "-sV -sC")
            return f"nmap {flags} {target}"

        elif tool == "nuclei_scan":
            target = params.get("target", "")
            flags = params.get("flags", "-severity critical,high")
            return f"nuclei -u {target} {flags}"

        elif tool == "openvas_scan":
            # OpenVAS typically requires interactive setup; this is a placeholder
            return "# OpenVAS scan must be run via Greenbone web UI or gvm-cli"

        elif tool == "bloodhound_collect":
            domain = params.get("domain", "")
            username = params.get("username", "")
            password = params.get("password", "")
            flags = params.get("flags", "-c All")
            return f"bloodhound-python -u {username} -p {password} -d {domain} {flags}"

        elif tool == "metasploit_run":
            module = params.get("module", "")
            target = params.get("target", "")
            extra = params.get("extra", "")
            return f"msfconsole -q -x \"use {module}; set RHOSTS {target}; {extra}; run; exit\""

        elif tool == "sqlmap_run":
            url = params.get("url", "")
            flags = params.get("flags", "--batch --dbs")
            return f"sqlmap -u \"{url}\" {flags}"

        elif tool == "crackmapexec_run":
            protocol = params.get("protocol", "smb")
            target = params.get("target", "")
            flags = params.get("flags", "")
            return f"crackmapexec {protocol} {target} {flags}"

        elif tool == "impacket_run":
            tool_name = params.get("tool", "GetUserSPNs.py")
            domain = params.get("domain", "")
            username = params.get("username", "")
            password = params.get("password", "")
            flags = params.get("flags", "")
            return f"{tool_name} {domain}/{username}:{password} {flags}"

        elif tool == "gobuster_run":
            url = params.get("url", "")
            wordlist = params.get("wordlist", "/usr/share/wordlists/dirb/common.txt")
            flags = params.get("flags", "-t 50")
            return f"gobuster dir -u {url} -w {wordlist} {flags}"

        elif tool == "nikto_scan":
            target = params.get("target", "")
            flags = params.get("flags", "")
            return f"nikto -h {target} {flags}"

        elif tool == "certipy_run":
            username = params.get("username", "")
            domain = params.get("domain", "")
            password = params.get("password", "")
            flags = params.get("flags", "")
            return f"certipy find -u {username}@{domain} -p {password} {flags}"

        elif tool == "custom_script":
            command = params.get("command", "")
            if not command:
                logger.warning("custom_script called with empty command")
                return None
            return command

    except Exception as e:
        logger.error(f"Error building command for {tool}: {e}")

    return None


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(description="Redblade MCP Server for Kali Linux")
    parser.add_argument("--host", default="127.0.0.1", help="Server host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=3000, help="Server port (default: 3000)")
    parser.add_argument("--workers", type=int, default=1, help="Number of workers (default: 1)")

    args = parser.parse_args()

    logger.info(f"Starting Redblade MCP Server on {args.host}:{args.port}")
    run_uvicorn(
        app,
        host=args.host,
        port=args.port,
        workers=args.workers,
        log_level="info",
    )


if __name__ == "__main__":
    main()
