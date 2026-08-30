"""Redblade configuration and constants."""

import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

# Phase definitions — ordered pipeline (11 phases)
PHASES = {
    "endpoint-mapping": {
        "number": 1,
        "module": "redblade.phases.endpoint_mapping",
        "class": "EndpointMappingPhase",
        "filename": "01-endpoint-mapping.md",
        "description": "Extract endpoints from source code, map attack surface, detect Shadow APIs",
        "requires_source_code": True,
        "requires_authorization": False,
        "dual_use": False,
        "guardrail_level": 1,
    },
    "static-analysis": {
        "number": 2,
        "module": "redblade.phases.static_analysis",
        "class": "StaticAnalysisPhase",
        "filename": "02-static-analysis.md",
        "description": "LLM-native code audit: archetype classification, multi-agent detection, adversarial validation, SCA, completeness critic",
        "requires_source_code": True,
        "requires_authorization": False,
        "dual_use": False,
        "guardrail_level": 1,
    },
    "fingerprint": {
        "number": 3,
        "module": "redblade.phases.fingerprint",
        "class": "FingerprintPhase",
        "filename": "03-fingerprint.md",
        "description": "Quick target recon: DNS, SSL, headers, tech stack, WHOIS, ports",
        "requires_source_code": False,
        "requires_authorization": False,
        "dual_use": False,
        "guardrail_level": 1,
    },
    "reconnaissance": {
        "number": 4,
        "module": "redblade.phases.reconnaissance",
        "class": "ReconnaissancePhase",
        "filename": "04-reconnaissance.md",
        "description": "Deep OSINT: subdomains, identity fabric, secrets, breach intel",
        "requires_source_code": False,
        "requires_authorization": False,
        "dual_use": False,
        "guardrail_level": 1,
    },
    "api-discovery": {
        "number": 5,
        "module": "redblade.phases.api_discovery",
        "class": "ApiDiscoveryPhase",
        "filename": "05-api-discovery.md",
        "description": "Live API enumeration: endpoint fuzzing, method testing, auth validation, parameter discovery",
        "requires_source_code": False,
        "requires_authorization": True,
        "dual_use": False,
        "guardrail_level": 2,
    },
    "threat-modeling": {
        "number": 6,
        "module": "redblade.phases.threat_modeling",
        "class": "ThreatModelingPhase",
        "filename": "06-threat-modeling.md",
        "description": "Map probable attack paths based on all previous recon, prioritize by business risk",
        "requires_source_code": False,
        "requires_authorization": False,
        "dual_use": False,
        "guardrail_level": 1,
    },
    "pentest": {
        "number": 7,
        "module": "redblade.phases.pentest",
        "class": "PentestPhase",
        "filename": "07-pentest.md",
        "description": "Autonomous web pentest: multi-agent DAST, Docker sandbox, Playwright, Caido proxy, real PoCs",
        "requires_source_code": False,
        "requires_authorization": True,
        "dual_use": True,
        "guardrail_level": 2,
    },
    "vuln-hunting": {
        "number": 8,
        "module": "redblade.phases.vuln_hunting",
        "class": "VulnHuntingPhase",
        "filename": "08-vuln-hunting.md",
        "description": "Tactical hunting: enterprise attack matrices (M365/Entra/Okta/VPN/vCenter), 7-Question Gate",
        "requires_source_code": False,
        "requires_authorization": True,
        "dual_use": True,
        "guardrail_level": 2,
    },
    "infra-scan": {
        "number": 9,
        "module": "redblade.phases.infra_scan",
        "class": "InfraScanPhase",
        "filename": "09-infra-scan.md",
        "description": "Network CVEs, misconfigs, AD/Entra attack paths via Nuclei + BloodHound + OpenVAS",
        "requires_source_code": False,
        "requires_authorization": True,
        "dual_use": True,
        "guardrail_level": 2,
    },
    "exploitation": {
        "number": 10,
        "module": "redblade.phases.exploitation",
        "class": "ExploitationPhase",
        "filename": "10-exploitation.md",
        "description": "Guided exploitation via Kali MCP — each action requires human approval",
        "requires_source_code": False,
        "requires_authorization": True,
        "dual_use": True,
        "guardrail_level": 3,
    },
    "post-exploitation": {
        "number": 11,
        "module": "redblade.phases.post_exploitation",
        "class": "PostExploitationPhase",
        "filename": "11-post-exploitation.md",
        "description": "Lateral movement, persistence, data exfiltration simulation, IR detection evasion — each action requires human approval",
        "requires_source_code": False,
        "requires_authorization": True,
        "dual_use": True,
        "guardrail_level": 3,
    },
}

# Paths
OUTPUT_DIR = Path(os.getenv("REDBLADE_OUTPUT_DIR", "./redblade-outputs"))

# Web UI
WEB_HOST = os.getenv("REDBLADE_HOST", "0.0.0.0")
WEB_PORT = int(os.getenv("REDBLADE_PORT", "8081"))

# LLM
LLM_MODEL = os.getenv("REDBLADE_LLM_MODEL", "claude-sonnet-4-6")
LLM_MODEL_STRONG = os.getenv("REDBLADE_LLM_MODEL_STRONG", "claude-opus-4-8")
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")

# LLM Mode: "auto" (API if key available, else manual), "api" (force API), "manual" (always export)
LLM_MODE = os.getenv("REDBLADE_LLM_MODE", "hybrid")

# Local model (Ollama / LM Studio) — used by LLM mode "local"
LOCAL_MODEL_URL = os.getenv("REDBLADE_LOCAL_MODEL_URL", "http://localhost:11434/v1")
LOCAL_MODEL_NAME = os.getenv("REDBLADE_LOCAL_MODEL_NAME", "qwen2.5-coder:32b")

# Kali MCP
KALI_MCP_HOST = os.getenv("KALI_MCP_HOST", "")
KALI_MCP_PORT = int(os.getenv("KALI_MCP_PORT", "3000"))

# Docker sandbox for DAST
DOCKER_ENABLED = os.getenv("REDBLADE_DOCKER_ENABLED", "false").lower() == "true"
DOCKER_NETWORK = os.getenv("REDBLADE_DOCKER_NETWORK", "none")

# Bug bounty mode
BUG_BOUNTY_MODE = False  # Set via CLI flag --bounty

# Accepted risks file
ACCEPTED_RISKS_FILE = os.getenv("REDBLADE_ACCEPTED_RISKS", "")

# Impact discipline (always on, can't disable)
IMPACT_DISCIPLINE = True

# Strix integration (optional third-party pentest tool — install on Kali, enable here)
USE_STRIX = os.getenv("REDBLADE_USE_STRIX", "false").lower() == "true"
STRIX_PATH = os.getenv("REDBLADE_STRIX_PATH", "/opt/strix/strix")

# GitHub token (optional — enables auto-fix PR creation via --autofix)
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")
