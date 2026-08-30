# Redblade

**Autonomous Cybersecurity Assessment Pipeline**

Redblade is an open-source cybersecurity assessment toolkit that orchestrates multiple security analysis phases — from static code analysis to infrastructure exploitation — through a unified CLI and Web UI.

Redblade does not reinvent each tool. It acts as an **orchestration layer** that chains specialized security phases, feeds findings between them, and generates consolidated Markdown reports.

## Features

- **11 assessment phases** that run independently or as a full pipeline
- **CLI and Web UI** — terminal for power users, browser for visual orchestration
- **Filesystem-based storage** — all results in `.md` files, no database required
- **Single and batch targets** — analyze one repo or load a CSV with multiple targets
- **Kali MCP integration** — orchestrate real exploitation tools from your Kali Linux
- **LLM-native analysis** — uses AI for static analysis, vulnerability hunting, and reconnaissance

## Assessment Phases

| # | Phase | Internal Name | Guardrail | Description |
|---|-------|---------------|-----------|-------------|
| 01 | Endpoint Mapping | `endpoint-mapping` | 🟢 Passive | Extracts endpoints from source code, maps attack surface, detects Shadow APIs |
| 02 | Static Analysis | `static-analysis` | 🟢 Passive | Multi-agent LLM code audit: archetype classification, 13 vuln categories, adversarial validation, SCA, completeness critic |
| 03 | Fingerprint | `fingerprint` | 🟢 Passive | Quick target recon: DNS, SSL, headers, tech stack, WHOIS, open ports |
| 04 | Reconnaissance | `reconnaissance` | 🟢 Passive | Deep OSINT: subdomains, identity fabric mapping, secrets, breach intel |
| 05 | API Discovery | `api-discovery` | 🟡 Active | Live API enumeration: endpoint fuzzing, method testing (GET/POST/PUT/DELETE), auth validation, parameter discovery |
| 06 | Threat Modeling | `threat-modeling` | 🟢 Passive | Maps probable attack paths based on all recon data, prioritizes by business risk |
| 07 | Pentest | `pentest` | 🟡 Active | Multi-agent autonomous web pentest: DAST in Docker sandbox, Playwright browser testing, Caido proxy, real PoCs, auto-fix suggestions |
| 08 | Vulnerability Hunting | `vuln-hunting` | 🟡 Active | Tactical hunting with enterprise attack matrices (M365/Entra/Okta/VPN/vCenter), 7-Question Validation Gate |
| 09 | Infra Scanning | `infra-scan` | 🟡 Active | Network/host CVEs, misconfigs, AD/Entra attack paths via Nuclei + BloodHound + OpenVAS |
| 10 | Exploitation | `exploitation` | 🔴 Destructive | Guided exploitation via Kali MCP — each action requires individual human approval |
| 11 | Post-Exploitation | `post-exploitation` | 🔴 Destructive | Lateral movement, persistence simulation, data exfiltration simulation, IR detection evasion |

## When to Use Each Phase

| Scenario | Recommended Phases |
|----------|-------------------|
| Have source code + full pentest authorization | 01→02→03→04→05→06→07→08→09→10→11 (full) |
| Have source code, NO pentest authorization | 01→02 (static only) |
| No source code, only a URL, with authorization | 03→04→05→06→07→08 |
| No source code, only a URL, no authorization | 03→04 (passive recon only) |
| API security audit with source + URL | 01→02→03→04→05→06→07 |
| Infrastructure audit with exploitation | 09→10→11 |
| Bug bounty target (with --bounty flag) | 03→04→05→06→07→08 |
| Validate a specific finding on Kali | 10 standalone |
| Batch audit of multiple applications | CSV → phase selection per target |

## Installation

```bash
pip install redblade
```

Or from source:

```bash
git clone https://github.com/aortiz29/redblade.git
cd redblade
pip install -e .
```

## Quick Start

### CLI

```bash
# Full assessment from a git repo
redblade scan --target portal-api --source https://github.com/org/repo.git --phases all

# Static analysis only from a zip file
redblade scan --target my-app --source ./my-app.zip --phases endpoint-mapping,static-analysis

# Single phase against a URL
redblade scan --target my-site --source https://mysite.com --phases fingerprint,reconnaissance

# Batch scan from CSV
redblade scan --batch targets.csv

# Generate consolidated report from existing results
redblade report --input ./redblade-outputs/portal-api/

# Launch Web UI
redblade serve --port 8081
```

### Web UI

```bash
redblade serve --port 8081
# Open http://localhost:8081
```

### Batch CSV Format

```csv
name,source_type,source,target_url,phases
portal-api,git,https://git.company.com/apps/portal.git,https://portal-staging.company.com,all
erp-backend,zip,/path/to/erp.zip,,endpoint-mapping|static-analysis
mobile-app,git,https://git.company.com/apps/mobile.git,https://mobile.company.com,fingerprint|reconnaissance|pentest
```

## Authentication for Private Repos

Redblade uses your system's git credential helper for authentication. If credentials are not cached, it will prompt interactively.

To configure git credentials:

```bash
# HTTPS with credential caching
git config --global credential.helper cache

# Or use a personal access token
git config --global credential.helper store
```

## Strix Integration (Optional)

Redblade can optionally use [Strix](https://github.com/usestrix/strix) as its
pentest engine for Phase 07, running it on your Kali via MCP.

### Enable Strix

1. Install Strix on your Kali Linux
2. Set in your `.env`:

```bash
REDBLADE_USE_STRIX=true
REDBLADE_STRIX_PATH=/opt/strix/strix
```

3. Redblade will use Strix for Phase 07 when available

### Disable Strix

Set `REDBLADE_USE_STRIX=false` (default). Redblade uses its built-in
multi-agent pentest engine instead.

## Output Structure

All results are stored as Markdown files in `./redblade-outputs/`:

```
redblade-outputs/
├── portal-api/
│   ├── metadata.json
│   ├── 01-endpoint-mapping.md
│   ├── 02-static-analysis.md
│   ├── 03-fingerprint.md
│   ├── 04-reconnaissance.md
│   ├── 05-api-discovery.md
│   ├── 06-threat-modeling.md
│   ├── 07-pentest.md
│   ├── 08-vuln-hunting.md
│   ├── 09-infra-scan.md
│   ├── 10-exploitation.md
│   ├── 11-post-exploitation.md
│   └── 12-full-assessment.md
```

Each phase generates its own `.md` file. The `full-assessment.md` consolidates all findings. The `metadata.json` stores scan metadata for the history view.

## Dual-Use Disclaimer

Phases 05 (Pentest), 06 (Vulnerability Hunting), 07 (Infra Scanning), and 08 (Exploitation) contain offensive security capabilities. See [DUAL-USE-DISCLAIMER.md](DUAL-USE-DISCLAIMER.md) for details.

## License

MIT — see [LICENSE](LICENSE)

## Acknowledgments

See [CREDITS.md](CREDITS.md)
