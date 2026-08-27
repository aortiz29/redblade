"""Placeholder for the Kali MCP server.

This module will implement a Model Context Protocol (MCP) server
that runs on a Kali Linux machine and exposes security tools as
callable functions:

- nmap_scan: Network scanning and service detection
- nuclei_scan: Template-based vulnerability scanning
- metasploit_run: Exploit execution via Metasploit RPC
- bloodhound_collect: AD data collection via SharpHound/BloodHound
- openvas_scan: Full CVE vulnerability scan
- crackmapexec_run: AD/SMB enumeration and attack
- impacket_run: AD exploitation (Kerberoasting, DCSync, etc.)
- certipy_run: AD Certificate Services exploitation
- gobuster_run: Directory/DNS brute force
- nikto_scan: Web server scanner
- sqlmap_run: SQL injection exploitation
- custom_script: Run arbitrary scripts in sandbox

Implementation will follow the MCP specification.
"""


def placeholder():
    """Placeholder — Kali MCP server will be implemented in Etapa 6."""
    raise NotImplementedError("Kali MCP server is not yet implemented.")
