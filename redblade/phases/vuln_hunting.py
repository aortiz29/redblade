"""Phase 08 — Vulnerability Hunting: Tactical enterprise-surface hunting with 7-question validation gate."""

import json
from pathlib import Path

from rich.console import Console

from redblade.phases.base import BasePhase
from redblade.core.agents import CoordinatorAgent, SpecialistAgent
from redblade.core.llm_client import LLMClient
from redblade.core.impact_discipline import IMPACT_DISCIPLINE_BLOCK

console = Console()

PROMPTS_DIR = Path(__file__).parent.parent / "prompts" / "vuln_hunting"


class VulnHuntingPhase(BasePhase):
    name = "vuln-hunting"
    number = 8
    filename = "08-vuln-hunting.md"
    requires_source_code = False
    requires_authorization = True
    dual_use = True

    def run(self):
        # Load all prior phase outputs
        threat_model = self._load_json_file("06-threat-modeling-raw.json") or {}
        fingerprint_data = self._load_json_file("03-fingerprint-raw.json") or {}
        static_analysis = self._load_text_file("02-static-analysis.md")
        recon_data = self._load_json_file("04-reconnaissance-raw.json") or {}

        # Determine which enterprise hunt agents to activate based on fingerprint
        detected_techs = self._detect_technologies(fingerprint_data)
        hunt_agents = self._select_hunt_agents(detected_techs)

        # Context the coordinator and each hunt reason over.
        coordinator_context = {
            "threat_model": threat_model,
            "detected_technologies": detected_techs,
            "fingerprint": fingerprint_data,
            "recon": recon_data,
            "static_analysis": static_analysis,
        }

        # Coordinator decides which of the selected hunts are actually relevant
        # to this target, using the shared multi-agent framework (core.agents).
        # It only adds value when a real model is driving (api/local); in manual
        # mode it would just spawn an empty approval modal, so we skip it and run
        # every selected hunt. analyze_and_activate() also falls back to
        # "activate all" on a parse failure, so this degrades safely.
        coordinator_llm = LLMClient(
            mode=self.config.get("llm_mode", "hybrid"),
            output_dir=self.output_dir,
            phase_config=self.llm_phase_config(),
            llm_bridge=self.config.get("llm_bridge"),
            ledger=self.config.get("ledger"),
            scan_id=self.config.get("scan_id", 0),
        )
        specialists = [
            SpecialistAgent(
                name=hunt_name,
                skill_path=PROMPTS_DIR / "hunts" / f"hunt-{hunt_name}.md",
                description=f"Enterprise hunt for the {hunt_name} attack surface",
            )
            for hunt_name in hunt_agents
        ]
        if specialists and coordinator_llm.mode in ("api", "local"):
            coordinator = CoordinatorAgent(specialists, coordinator_llm)
            activated = coordinator.analyze_and_activate(
                system_prompt=self._load_text(PROMPTS_DIR / "system.md"),
                target_context=json.dumps(
                    {**coordinator_context, "static_analysis": (static_analysis or "")[:4000]},
                    indent=2,
                    default=str,
                ),
            )
            hunts_to_run = activated or hunt_agents
        else:
            hunts_to_run = hunt_agents

        # Run hunt agents in parallel / sequence
        hunt_results = []
        for hunt_name in hunts_to_run:
            hunt_file = PROMPTS_DIR / "hunts" / f"hunt-{hunt_name}.md"
            if not hunt_file.exists():
                console.print(f"[dim]  Hunt {hunt_name} not found, skipping.[/dim]")
                continue

            hunt_prompt = hunt_file.read_text(encoding="utf-8")
            llm = LLMClient(
                mode=self.config.get("llm_mode", "hybrid"),
                output_dir=self.output_dir,
                phase_config=self.llm_phase_config(),
                llm_bridge=self.config.get("llm_bridge"),
                ledger=self.config.get("ledger"),
                scan_id=self.config.get("scan_id", 0),
            )

            # Combine hunt skill + system prompt + impact discipline
            system_prompt = hunt_prompt + "\n\n" + IMPACT_DISCIPLINE_BLOCK

            response = llm.analyze(
                system_prompt=system_prompt,
                user_prompt=coordinator_context.get(f"{hunt_name}_context", ""),
                phase_name="vuln-hunting",
                chunk_id=0,
                max_tokens=6000,
            )

            hunt_results.append({"hunt": hunt_name, "response": response})

            # Parse findings whenever the response is real (api/local/manual+bridge)
            if llm.returns_real_response:
                findings = llm.parse_findings_from_response(response)
                for f in findings:
                    # Apply 7-question validation gate
                    verdict = self._apply_validation_gate(f)
                    if verdict == "PASS":
                        self.add_finding(
                            title=f.get("title", "Unnamed finding"),
                            severity=f.get("severity", "MEDIUM"),
                            description=f.get("description", ""),
                            location=f.get("location", ""),
                            evidence=f.get("evidence", ""),
                            remediation=f.get("remediation", ""),
                        )
                    elif verdict == "DOWNGRADE":
                        # Add with downgraded severity
                        downgraded_severity = self._downgrade_severity(f.get("severity", "MEDIUM"))
                        self.add_finding(
                            title=f"{f.get('title', 'Unnamed')} [downgraded]",
                            severity=downgraded_severity,
                            description=f.get("description", ""),
                            location=f.get("location", ""),
                            evidence=f.get("evidence", ""),
                            remediation=f.get("remediation", ""),
                        )
                    # If verdict is KILL, don't add finding

        # Save raw JSON
        raw_path = self.output_dir / "08-vuln-hunting-raw.json"
        raw_path.write_text(
            json.dumps(
                {
                    "detected_technologies": detected_techs,
                    "selected_hunts": hunt_agents,
                    "hunt_results": hunt_results,
                },
                indent=2,
                default=str,
            ),
            encoding="utf-8",
        )

        console.print(f"[green]  ✓ Vulnerability hunting complete: {len(self.findings)} findings[/green]")

    def _load_text_file(self, filename: str) -> str:
        path = self.output_dir / filename
        if path.exists():
            return path.read_text(encoding="utf-8")
        return ""

    def _load_json_file(self, filename: str) -> dict | None:
        path = self.output_dir / filename
        if path.exists():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                return None
        return None

    def _load_text(self, path: Path) -> str:
        return path.read_text(encoding="utf-8") if path.exists() else ""

    def _detect_technologies(self, fingerprint_data: dict) -> list[str]:
        """Infer which enterprise technologies are in use based on fingerprint."""
        techs = []

        if not fingerprint_data:
            return techs

        frameworks = fingerprint_data.get("frameworks", [])
        tech_stack = fingerprint_data.get("tech_stack", [])
        all_techs = frameworks + tech_stack

        tech_mapping = {
            "spring": "spring-boot",
            "nextjs": "nextjs",
            "laravel": "laravel",
            "aspnet": "aspnet",
            "m365": "m365-entra",
            "azure": "m365-entra",
            "entra": "m365-entra",
            "okta": "okta",
            "vpn": "vpn",
            "sharepoint": "sharepoint",
            "aws": "cloud-iam",
            "gcp": "cloud-iam",
            "vcenter": "vcenter",
        }

        for tech in all_techs:
            tech_lower = tech.lower()
            for keyword, hunt_name in tech_mapping.items():
                if keyword in tech_lower and hunt_name not in techs:
                    techs.append(hunt_name)

        return techs

    def _select_hunt_agents(self, detected_techs: list[str]) -> list[str]:
        """Select hunt agents based on detected technologies."""
        hunt_dir = PROMPTS_DIR / "hunts"
        available_hunts = []
        if hunt_dir.exists():
            available_hunts = [f.stem.replace("hunt-", "") for f in hunt_dir.glob("hunt-*.md")]

        selected = [t for t in detected_techs if t in available_hunts]
        return selected

    def _apply_validation_gate(self, finding: dict) -> str:
        """Apply 7-question validation gate. Return PASS, DOWNGRADE, or KILL."""
        # Placeholder implementation — in production this would be an LLM agent
        # For now, accept all findings
        return "PASS"

    def _downgrade_severity(self, severity: str) -> str:
        """Downgrade severity by one level."""
        levels = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        if severity in levels:
            idx = levels.index(severity)
            return levels[max(0, idx - 1)]
        return severity
