# 🗡️ Redblade

Autonomous cybersecurity assessment pipeline that orchestrates LLM agents, Python scripts, and real pentesting tools across 11 phases — from reconnaissance to post-exploitation.

Redblade automates the repetitive 80% of a security assessment (recon, fingerprinting, SAST, fuzzing) so you can focus on the creative 20% (exploit chains, logic bugs, report writing). A guardrail system ensures destructive actions always require human approval.

---

## Quick Start (5 minutes)

### 1. Clone and install

```bash
git clone https://github.com/aortiz29/redblade.git
cd redblade
python3 -m venv venv
source venv/bin/activate
pip install -e ".[all]"
```

### 2. Verify installation

```bash
redblade --version    # Should show 0.1.0
redblade phases       # Should list 11 phases
```

### 3. Run your first scan (no API key needed)

```bash
redblade scan \
  --target my-first-scan \
  --source https://example.com \
  --target-url https://example.com \
  --phases fingerprint \
  --llm-mode manual

# View results
cat redblade-outputs/my-first-scan/03-fingerprint.md
```

This runs Phase 03 (Fingerprint) which uses only Python scripts — no LLM, no API key, no Kali required. You'll see DNS records, SSL details, security headers with A-F grade, open ports with banners, and technology detection.

### 4. Run a code audit (no API key needed)

```bash
# Clone a target repo
git clone https://github.com/juice-shop/juice-shop.git /tmp/juice-shop

# Run static analysis
redblade scan \
  --target juice-shop \
  --source /tmp/juice-shop \
  --phases endpoint-mapping,static-analysis \
  --llm-mode manual

# View exported prompts (paste these into Claude Code for free analysis)
ls redblade-outputs/juice-shop/prompts/
```

In manual mode, Redblade exports prompts as `.md` files. Open them in Claude Code (or any LLM) and paste the response back. This costs $0 — uses your Claude plan tokens.

---

## Configuration

### Environment variables

Copy the example and edit:

```bash
cp .env.example .env
nano .env    # or use any editor
```

**Required variables:**

| Variable | Required? | Default | Description |
|----------|-----------|---------|-------------|
| `REDBLADE_LLM_MODE` | No | `hybrid` | How Redblade uses LLMs (see LLM Modes below) |

**Optional variables (enable more features):**

| Variable | What it enables | Example |
|----------|----------------|---------|
| `ANTHROPIC_API_KEY` | Automated LLM analysis (no copy/paste) | `sk-ant-api03-xxxxx` |
| `KALI_MCP_HOST` | Kali Linux integration for phases 09-11 | `192.168.64.2` |
| `KALI_MCP_PORT` | Kali MCP server port | `3000` |
| `REDBLADE_LOCAL_MODEL_URL` | Local model (Ollama) endpoint | `http://localhost:11434/v1` |
| `REDBLADE_LOCAL_MODEL_NAME` | Local model name | `qwen2.5-coder:14b` |
| `REDBLADE_LLM_MODEL` | Claude model for standard analysis | `claude-sonnet-4-6` |
| `REDBLADE_LLM_MODEL_STRONG` | Claude model for deep analysis | `claude-sonnet-4-6` |
| `REDBLADE_USE_STRIX` | Enable Strix pentest integration | `false` |
| `REDBLADE_DOCKER_ENABLED` | Enable Docker sandbox for DAST | `false` |
| `GITHUB_TOKEN` | Auto-fix PR creation | `ghp_xxxxx` |

**Minimal `.env` for basic usage (no API key, no Kali):**

```bash
REDBLADE_LLM_MODE=manual
```

**Full `.env` for automated assessments:**

```bash
REDBLADE_LLM_MODE=hybrid
ANTHROPIC_API_KEY=sk-ant-api03-your-key-here
KALI_MCP_HOST=192.168.64.2
KALI_MCP_PORT=3000
```

---

## LLM Modes

Redblade supports 4 modes for LLM analysis. Choose based on your budget and setup:

### `manual` — Free, no API key needed

```bash
redblade scan --target app --source ./code --llm-mode manual
```

- Python scripts run and generate findings automatically
- LLM prompts are exported as `.md` files in `redblade-outputs/{target}/prompts/`
- You copy the prompt into Claude Code (or any LLM), paste the response back
- Cost: $0 (uses your Claude plan tokens)
- Best for: getting started, budget-conscious, learning

### `hybrid` — Recommended, smart cost optimization

```bash
redblade scan --target app --source ./code --llm-mode hybrid
```

- Non-offensive phases (01-06, 08-09): exports prompts for free manual analysis
- Offensive phases (07 pentest, 10-11 exploitation): uses Anthropic API automatically
- Requires: `ANTHROPIC_API_KEY` for offensive phases (otherwise exports with a warning)
- Cost: $2-5 per full assessment (only pays for offensive phases)
- Best for: production use, real assessments

### `api` — Fully automated, costs $$$

```bash
redblade scan --target app --source ./code --llm-mode api
```

- All phases use the Anthropic API automatically
- No user intervention needed
- Requires: `ANTHROPIC_API_KEY`
- Cost: $15-25 per full assessment
- Best for: batch scans, CI/CD integration, overnight runs

### `local` — Offline, private, free

```bash
redblade scan --target app --source ./code --llm-mode local
```

- Uses a local model via Ollama or LM Studio
- Requires: Ollama running with a model downloaded
- Cost: $0 (uses your GPU)
- Quality: ~70% of Claude's accuracy for security analysis
- Best for: air-gapped environments, privacy-sensitive code, experimentation

**Setting up Ollama for local mode:**

```bash
# Install Ollama
curl -fsSL https://ollama.com/install.sh | sh

# Download a model (choose based on your RAM)
ollama pull qwen2.5-coder:14b   # 16GB RAM
ollama pull qwen2.5-coder:7b    # 8GB RAM

# Verify
curl http://localhost:11434/v1/models

# Configure Redblade
echo 'REDBLADE_LLM_MODE=local' >> .env
echo 'REDBLADE_LOCAL_MODEL_URL=http://localhost:11434/v1' >> .env
echo 'REDBLADE_LOCAL_MODEL_NAME=qwen2.5-coder:14b' >> .env
```

---

## Assessment Types

### A. Code audit (have source code, no pentest authorization)

```bash
redblade scan \
  --target my-app \
  --source ./path/to/source-code \
  --phases endpoint-mapping,static-analysis \
  --llm-mode manual
```

Finds: SQL injection, XSS, RCE, SSRF, IDOR, hardcoded secrets, vulnerable dependencies (SCA), and 20+ vulnerability categories.

### B. External reconnaissance (have a URL, no authorization needed)

```bash
redblade scan \
  --target company-website \
  --source https://example.com \
  --target-url https://example.com \
  --phases fingerprint,reconnaissance \
  --llm-mode manual
```

Finds: open ports (100 scanned), security header grade (A-F), SSL issues, subdomains (5 sources), exposed files (.env, .git, backups, admin panels), technology stack.

### C. API security assessment (have a URL + endpoints + token)

```bash
redblade scan \
  --target my-api \
  --source https://api.example.com \
  --target-url https://api.example.com \
  --auth-token "your-bearer-token" \
  --endpoints /api/users,/api/orders,/api/admin \
  --phases fingerprint,api-discovery,threat-modeling \
  --llm-mode manual
```

Finds: unauthenticated endpoints, shadow APIs, CORS misconfiguration, missing rate limiting, method enumeration (GET/POST/PUT/DELETE), parameter discovery.

### D. Full assessment with source code + URL

```bash
redblade scan \
  --target full-assessment \
  --source ./path/to/source-code \
  --target-url https://app.example.com \
  --phases endpoint-mapping,static-analysis,fingerprint,reconnaissance,api-discovery,threat-modeling,pentest,vuln-hunting \
  --llm-mode hybrid
```

### E. Infrastructure scan + exploitation (requires Kali MCP)

```bash
redblade scan \
  --target network-scan \
  --source 10.0.1.0/24 \
  --phases infra-scan,exploitation,post-exploitation \
  --llm-mode hybrid
```

Each exploitation action requires individual human approval (Level 3 guardrail).

### F. Web UI

```bash
redblade serve --port 8081
# Open http://localhost:8081
```

The Web UI provides a dashboard with real-time progress, guardrail approval modals, agent activity monitoring, and report viewing.

---

## Setting Up Kali MCP (for phases 09-11)

Phases 09 (Infra Scan), 10 (Exploitation), and 11 (Post-Exploitation) execute real security tools via a Kali Linux machine. This is **optional** — if Kali is not connected, these phases export commands as `.md` files for you to run manually on any machine.

### Architecture

```
Your Mac/PC (Redblade)                Kali Linux (MCP Server)
┌─────────────────────┐               ┌─────────────────────┐
│ redblade scan       │               │ MCP server (:3000)  │
│ --phases infra-scan │    HTTP       │                     │
│                     │ ──────────→   │ Executes:           │
│ Receives results    │               │ • nmap              │
│ LLM analyzes        │ ←───────────  │ • nuclei            │
│ Generates report    │               │ • metasploit        │
└─────────────────────┘               │ • sqlmap            │
                                      │ • impacket          │
                                      │ • crackmapexec      │
                                      │ • bloodhound        │
                                      │ • gobuster          │
                                      │ • nikto             │
                                      │ • certipy           │
                                      └─────────────────────┘
```

### Step 1: Install Kali Linux

Any Kali installation works — VM, bare metal, WSL, cloud instance.

**For Mac with Apple Silicon (M1/M2/M3/M4/M5):**

```bash
# Install UTM (free, open source)
brew install --cask utm

# Download Kali ARM ISO
# https://www.kali.org/get-kali/#kali-installer-images → Apple Silicon (ARM64)

# In UTM: + → Virtualize → Linux → Use Apple Virtualization → select ISO
# RAM: 4096 MB, CPU: 4 cores, Disk: 40 GB, Network: Shared Network
```

**For Intel Mac or Windows:**

Use VMware Fusion, VirtualBox, or Hyper-V with the standard Kali x86_64 ISO.

### Step 2: Install the MCP server on Kali

```bash
# From your Mac/PC, copy the MCP server to Kali
ssh kali@YOUR_KALI_IP "mkdir -p /opt/redblade-mcp"
scp -r redblade/mcp/server/* kali@YOUR_KALI_IP:/opt/redblade-mcp/

# SSH into Kali
ssh kali@YOUR_KALI_IP

# Install dependencies
cd /opt/redblade-mcp
pip install fastapi uvicorn --break-system-packages

# Start the MCP server (must listen on 0.0.0.0, not 127.0.0.1)
python3 server.py --host 0.0.0.0 --port 3000
```

If SSH is not enabled on Kali:

```bash
# On Kali directly:
sudo systemctl start ssh
sudo systemctl enable ssh
```

### Step 3: Verify connection from your Mac/PC

```bash
curl http://YOUR_KALI_IP:3000/health
# Expected: {"status":"ok","tools":["nmap_scan","nuclei_scan",...]}
```

### Step 4: Configure Redblade

```bash
# In your .env file:
KALI_MCP_HOST=YOUR_KALI_IP    # e.g., 192.168.64.2
KALI_MCP_PORT=3000
```

### Step 5: Test

```bash
redblade scan --target test-kali --source YOUR_KALI_IP --phases infra-scan
# Should show: ✓ Kali MCP connected — YOUR_KALI_IP:3000
```

### Auto-start MCP server on Kali boot

```bash
# On Kali:
sudo tee /etc/systemd/system/redblade-mcp.service << EOF
[Unit]
Description=Redblade MCP Server
After=network.target

[Service]
Type=simple
User=kali
WorkingDirectory=/opt/redblade-mcp
ExecStart=/usr/bin/python3 server.py --host 0.0.0.0 --port 3000
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable redblade-mcp
sudo systemctl start redblade-mcp
```

### Without Kali (manual fallback)

If Kali MCP is not connected, phases 09-11 automatically export commands as `.md` files:

```bash
redblade scan --target network --source 10.0.1.0/24 --phases infra-scan

# Commands exported to:
ls redblade-outputs/network/kali-commands/
# 001-nmap_scan.md   — copy the command, run it on any Linux with nmap
# 002-nuclei_scan.md — copy the command, run it anywhere with nuclei installed
```

### Network setup

Redblade (on your Mac/PC) must be able to reach the Kali MCP server via HTTP. The Kali machine must be able to reach the targets you want to scan.

Common setups:

A) Everything on the same network (simplest): Mac + Kali + Targets on 192.168.1.0/24

B) UTM/VMware with shared/bridged network: Mac: 192.168.64.1 (host) Kali: 192.168.64.2 (VM) Targets: reachable from Kali

C) Remote Kali (cloud/VPN): Mac → SSH tunnel → Kali in cloud Kali → targets via VPN

---

## The 11 Phases

| # | Phase | What it does | Guardrail | Needs |
|---|-------|-------------|-----------|-------|
| 01 | Endpoint Mapping | Extracts API endpoints from source code | 🟢 Free | Source code |
| 02 | Static Analysis | Multi-agent code audit (24 specialists, adversarial validation, SCA) | 🟢 Free | Source code |
| 03 | Fingerprint | DNS, SSL, 100 ports with banners, 15 security headers (A-F grade), tech detection, WHOIS | 🟢 Free | URL |
| 04 | Reconnaissance | Subdomains (5 sources), 59 exposed paths, identity fabric, secrets | 🟢 Free | URL |
| 05 | API Discovery | Endpoint fuzzing, method enumeration, auth testing (sampled), CORS, parameter discovery | 🟡 Authorize once | URL |
| 06 | Threat Modeling | STRIDE-based attack path mapping, prioritized by probability × impact | 🟢 Free | Previous phases |
| 07 | Pentest | Multi-agent DAST: payload generation → execution → validation. Docker sandbox, Playwright | 🟡 Authorize once | URL |
| 08 | Vulnerability Hunting | Enterprise matrices (M365/Entra, Okta, VPN, Cloud IAM), 7-Question Validation Gate | 🟡 Authorize once | URL |
| 09 | Infra Scan | Nmap + Nuclei + BloodHound + OpenVAS via Kali MCP | 🟡 Authorize once | Kali MCP |
| 10 | Exploitation | Metasploit, impacket, sqlmap via Kali MCP | 🔴 Per action | Kali MCP |
| 11 | Post-Exploitation | Lateral movement, persistence, data discovery | 🔴 Per action | Kali MCP |

**Guardrail levels:**
- 🟢 **Free**: runs without asking permission
- 🟡 **Authorize once**: asks for authorization at the start of the phase
- 🔴 **Per action**: asks for authorization before EVERY action (never changes passwords, creates users, or modifies databases without your explicit approval)

---

## CLI Commands

```bash
# Run an assessment
redblade scan --target NAME --source PATH_OR_URL [options]

# Options:
#   --phases PHASE1,PHASE2    Which phases to run (default: all)
#   --target-url URL          Target URL for active testing
#   --auth-token TOKEN        Bearer token for authenticated API testing
#   --endpoints E1,E2         Known API endpoints (comma-separated)
#   --llm-mode MODE           hybrid|api|manual|local (default: hybrid)
#   --bounty                  Bug bounty mode (scope parsing)
#   --autofix                 Generate auto-fix suggestions
#   --no-interactive          Skip guardrail prompts (denies all active phases)
#   --dry-run                 Show what would run without executing

# List all phases
redblade phases

# Generate consolidated report
redblade report --input ./redblade-outputs/TARGET/

# Ask questions about results
redblade ask --target NAME --question "Why didn't you find XSS?"

# View API costs
redblade costs

# Start Web UI
redblade serve --port 8081
```

---

## Strix Integration (Optional)

Redblade can use [Strix](https://github.com/usestrix/strix) as its pentest engine for Phase 07, running it on your Kali via MCP.

```bash
# Enable in .env:
REDBLADE_USE_STRIX=true
REDBLADE_STRIX_PATH=/opt/strix/strix
```

When disabled (default), Redblade uses its built-in multi-agent pentest engine.

---

## Local Model Support

Redblade supports local models via Ollama for offline, private analysis.

| Model | RAM | Quality | Use case |
|-------|-----|---------|----------|
| `qwen2.5-coder:32b` | 20GB | ⭐⭐⭐⭐ | Best local option |
| `qwen2.5-coder:14b` | 10GB | ⭐⭐⭐ | 16GB RAM machines |
| `qwen2.5-coder:7b` | 5GB | ⭐⭐ | 8GB RAM machines |
| `deepseek-coder-v2:16b` | 10GB | ⭐⭐⭐⭐ | Good alternative |
| `codellama:34b` | 20GB | ⭐⭐⭐ | Meta's option |

Local models provide ~70% of Claude's accuracy for security analysis. Use for quick scans and private code; use Claude API for formal assessments.

---

## Output Structure

```
redblade-outputs/
└── {target-name}/
    ├── 01-endpoint-mapping.md
    ├── 02-static-analysis.md
    ├── 02-static-analysis-raw.json
    ├── 03-fingerprint.md
    ├── 03-fingerprint-raw.json
    ├── 04-reconnaissance.md
    ├── 04-reconnaissance-raw.json
    ├── 05-api-discovery.md
    ├── 05-api-discovery-raw.json
    ├── 06-threat-modeling.md
    ├── 07-pentest.md
    ├── 08-vuln-hunting.md
    ├── 09-infra-scan.md
    ├── 10-exploitation.md
    ├── 11-post-exploitation.md
    ├── 11-post-exploitation-evidence/
    ├── 12-full-assessment.md ← consolidated report
    ├── auto-fixes.md ← fix suggestions (if --autofix)
    ├── kali-commands/ ← exported commands (if no Kali MCP)
    ├── prompts/ ← exported LLM prompts (manual mode)
    └── metadata.json
```

---

## Troubleshooting

### "No source code files found"

Your source path doesn't contain recognized code files. Verify:

```bash
ls /path/to/your/source/    # Should have .py, .js, .java, .go, etc.
```

### "Kali MCP not connected"

Redblade can't reach your Kali. Check:

```bash
# Is the MCP server running on Kali?
ssh kali@YOUR_KALI_IP "ps aux | grep server.py"

# Can you reach it?
curl http://YOUR_KALI_IP:3000/health

# Common fix: server is listening on 127.0.0.1 instead of 0.0.0.0
# Restart with: python3 server.py --host 0.0.0.0 --port 3000
```

If Kali is not available, phases 09-11 export commands as `.md` files instead. You can run them manually on any machine with the required tools installed.

### "Phase skipped (not authorized)"

Active phases (05, 07-09) require authorization. Don't use `--no-interactive` if you want to run them.

### Port scan is slow

The fingerprint phase scans 100 ports. Each filtered port waits 2 seconds for timeout. Expected time: 1-3 minutes.

### "Authentication Data Unavailable" on API testing

Your `--auth-token` format might be wrong. Common formats:

```bash
# Bearer token (most common)
--auth-token "eyJhbGciOiJIUzI1NiIs..."

# API key (try different header names in the code)
# Redblade sends as: Authorization: Bearer {token}
# If your API uses a different header, this needs customization
```

### Local model not responding

```bash
# Is Ollama running?
ollama list

# Start it:
ollama serve

# Test it:
curl http://localhost:11434/v1/models
```

### "DUAL-USE PHASE" warning

Phases 07 and 10-11 generate offensive content. In `hybrid` mode without an API key, prompts are exported for manual execution. For automated offensive testing, set `ANTHROPIC_API_KEY`.

---

## Development

```bash
# Install dev dependencies
pip install -e ".[all]"

# Run tests
pytest tests/ -v

# Project structure
redblade/
├── cli.py                 # CLI commands
├── orchestrator.py        # Pipeline orchestration
├── config.py              # Configuration
├── core/                  # Core modules
│   ├── agents.py          # Multi-agent framework
│   ├── archetype.py       # Software classification
│   ├── llm_client.py      # LLM integration (4 modes)
│   ├── network.py         # Network recon (DNS, SSL, ports)
│   ├── api_enumerator.py  # API discovery engine
│   ├── guardrails.py      # 3-level guardrail system
│   ├── sca.py             # Dependency scanning
│   ├── cve_research.py    # CVE/advisory lookup
│   └── ...
├── phases/                # 11 assessment phases
├── prompts/               # LLM prompts and hunt skills
│   └── static_analysis/
│       └── hunts/         # 24 specialist hunt skills
├── mcp/
│   ├── kali_client.py     # Client (runs on your machine)
│   └── server/            # MCP server (runs on Kali)
├── web/                   # Web UI (dashboard, API)
└── report/                # Report generator
```

---

## License

MIT

---

## Credits

Built with knowledge from the open-source security ecosystem. Inspired by OWASP PTES, MITRE ATT&CK, and modern LLM-native security tools.
