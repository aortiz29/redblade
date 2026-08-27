# Redblade MCP Server — Install on Kali Linux

## Overview

The Redblade MCP Server exposes security tools running on Kali Linux as callable functions accessible to the Redblade client.

## Setup

### Prerequisites

- Kali Linux with the following tools installed:
  - `nmap`
  - `nuclei`
  - `metasploit-framework` (msfconsole)
  - `sqlmap`
  - `gobuster`
  - `nikto`
  - `crackmapexec`
  - `impacket`
  - `certipy`
  - `bloodhound-python`
  - `openvas` (optional, for full scanning)

- Python 3.10+
- Network access from your workstation to Kali on port 3000 (configurable)

### Installation

1. **Copy the server to Kali:**
```bash
scp -r redblade/mcp/server root@kali:/opt/redblade-mcp
```

2. **Install dependencies:**
```bash
cd /opt/redblade-mcp
pip install fastapi uvicorn
```

3. **Start the server:**
```bash
python server.py --host 0.0.0.0 --port 3000
```

4. **Verify connectivity from your workstation:**
```bash
curl http://kali-ip:3000/health
# Should return: {"status": "ok", "tools": ["nmap_scan", "nuclei_scan", ...]}
```

## Configuration

**On your workstation**, set environment variables:

```bash
export REDBLADE_KALI_MCP_HOST=192.168.1.100  # Your Kali IP
export REDBLADE_KALI_MCP_PORT=3000
```

Or in `redblade/config.py`:

```python
KALI_MCP_HOST = "192.168.1.100"
KALI_MCP_PORT = 3000
```

## Available Tools

### Network Scanning

- **nmap_scan**: Port scanning and service detection
  - Params: `target` (IP/CIDR), `flags` (optional, e.g., "-sV -sC --top-ports 1000")

- **nuclei_scan**: Template-based vulnerability scanning
  - Params: `target` (URL/IP), `flags` (e.g., "-severity critical,high")

### Active Directory / Windows

- **bloodhound_collect**: AD data collection
  - Params: `domain`, `username`, `password`, `flags` (optional)

- **crackmapexec_run**: SMB enumeration and attack
  - Params: `protocol` (smb/ssh), `target`, `flags`

- **impacket_run**: AD exploitation (Kerberoasting, DCSync, etc.)
  - Params: `tool` (GetUserSPNs.py, secretsdump.py, etc.), `domain`, `username`, `password`, `flags`

- **certipy_run**: AD Certificate Services exploitation
  - Params: `username`, `domain`, `password`, `flags`

### Web Application

- **sqlmap_run**: SQL injection exploitation
  - Params: `url`, `flags` (e.g., "--batch --dbs")

- **gobuster_run**: Directory/DNS brute force
  - Params: `url`, `wordlist`, `flags`

- **nikto_scan**: Web server vulnerability scanner
  - Params: `target`, `flags`

### Exploitation

- **metasploit_run**: Metasploit exploitation via msfconsole
  - Params: `module`, `target`, `extra` (additional commands)

- **openvas_scan**: Full CVE scan (optional, long-running)
  - Params: `target`, `flags`

### Custom

- **custom_script**: Run arbitrary commands
  - Params: `command` (bash command to execute)
  - **WARNING**: Only use for commands you trust

## Security Considerations

1. **Authentication**: The current implementation has no authentication. Restrict network access to the port to trusted machines only.

2. **Sandboxing**: Each tool is run in a subprocess with a configurable timeout (default 300s). Long-running scans may be killed if they exceed this.

3. **Logging**: All executed commands are logged to `server.log` for audit purposes.

4. **Whitelisted Tools Only**: Only the tools listed above are allowed. Any attempt to execute other tools is rejected.

## Testing

```bash
# Test nmap scan
curl -X POST http://localhost:3000/execute \
  -H "Content-Type: application/json" \
  -d '{"tool": "nmap_scan", "params": {"target": "10.0.1.0/24", "flags": "-sV"}}'

# Expected response:
# {"output": "Starting Nmap...", "exit_code": 0}
```

## Troubleshooting

- **"Connection refused"**: Server is not running or firewall is blocking port 3000
- **"Tool not found"**: Tool is not installed on Kali or misspelled
- **"Command timeout"**: Scan took too long; increase timeout in server.py or break into smaller scans

## License

Same as Redblade — MIT
