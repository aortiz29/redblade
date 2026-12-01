"""Phase 06 — Threat Modeling: consolidate everything found so far into a
prioritized attack plan that guides Phases 07-10.

Pipeline:
  1. Load every prior phase's .md and raw .json output that exists for this target.
  2. Build one consolidated context block from all of it.
  3. Hand that context to the LLM threat-modeling agent (system.md + stride.md +
     impact discipline).
  4. Parse the JSON object response (attack_paths / risk_matrix / recommendations —
     an object, not the usual findings array, since this phase's output is a plan,
     not a flat finding list).
  5. Convert each attack path into a finding, with severity derived from
     probability x impact.
  6. Save the raw JSON alongside the .md report.

This phase's output is meant to be read back by Phases 07-10 — Phase 07 should
prioritize testing whatever this phase ranked highest, Phase 08 should only test
enterprise vectors this phase's recommendations actually call out as relevant.
"""

import json
from pathlib import Path

from rich.console import Console

from redblade.phases.base import BasePhase
from redblade.core.llm_client import LLMClient
from redblade.core.impact_discipline import IMPACT_DISCIPLINE_BLOCK

console = Console()

PROMPTS_DIR = Path(__file__).parent.parent / "prompts" / "threat_modeling"

# Prior phases whose output this phase reads, in order
PRIOR_PHASE_FILES = [
    ("01-endpoint-mapping.md", None),
    ("02-static-analysis.md", "02-static-analysis-raw.json"),
    ("03-fingerprint.md", "03-fingerprint-raw.json"),
    ("04-reconnaissance.md", "04-reconnaissance-raw.json"),
    ("05-api-discovery.md", "05-api-discovery-raw.json"),
]

# probability x impact -> severity
RISK_MATRIX = {
    ("HIGH", "HIGH"): "CRITICAL",
    ("HIGH", "MEDIUM"): "HIGH",
    ("MEDIUM", "HIGH"): "HIGH",
    ("HIGH", "LOW"): "MEDIUM",
    ("LOW", "HIGH"): "MEDIUM",
    ("MEDIUM", "MEDIUM"): "MEDIUM",
    ("MEDIUM", "LOW"): "LOW",
    ("LOW", "MEDIUM"): "LOW",
    ("LOW", "LOW"): "LOW",
}


class ThreatModelingPhase(BasePhase):
    name = "threat-modeling"
    number = 6
    filename = "06-threat-modeling.md"
    requires_source_code = False
    requires_authorization = False
    dual_use = False

    def run(self):
        # 1 & 2. Load and consolidate every prior phase's output that exists
        context, phases_present = self._build_context()

        if not phases_present:
            console.print(
                "[yellow]  No prior phase output found for this target — "
                "threat modeling will run with minimal context.[/yellow]"
            )

        # 3. LLM Threat Modeling Agent
        llm = LLMClient(
            mode=self.config.get("llm_mode", "hybrid"),
            output_dir=self.output_dir,
            phase_config=self.llm_phase_config(),
            llm_bridge=self.config.get("llm_bridge"),
            ledger=self.config.get("ledger"),
            scan_id=self.config.get("scan_id", 0),
        )

        system_prompt = self._load_text(PROMPTS_DIR / "system.md")
        system_prompt += "\n\n" + self._load_text(PROMPTS_DIR / "stride.md")
        system_prompt += IMPACT_DISCIPLINE_BLOCK

        user_prompt = (
            f"## Phases With Available Data\n\n{', '.join(phases_present) or 'None'}\n\n"
            f"## Consolidated Context\n\n{context}"
        )

        response = llm.analyze(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            phase_name="threat-modeling",
            chunk_id=0,
            max_tokens=8000,
        )

        # 4. Parse the JSON OBJECT response (not the usual findings array)
        threat_model = self._parse_threat_model(response, llm.returns_real_response)

        # 5. Convert attack paths into findings
        for path in threat_model.get("attack_paths", []):
            severity = path.get("severity") or self._derive_severity(path)
            chain = path.get("chain", [])
            self.add_finding(
                title=path.get("title", "Unnamed attack path"),
                severity=severity,
                description=(
                    f"{path.get('description', '')}\n\n"
                    f"**Probability:** {path.get('probability', 'UNKNOWN')} | "
                    f"**Impact:** {path.get('impact', 'UNKNOWN')} | "
                    f"**Recommended phase:** {path.get('recommended_phase', 'N/A')}"
                ),
                location=" -> ".join(chain) if chain else "N/A",
                evidence="\n".join(f"- {step}" for step in chain),
                remediation=path.get("recommended_action", ""),
            )

        # 6. Save raw JSON
        raw_path = self.output_dir / "06-threat-modeling-raw.json"
        raw_path.write_text(json.dumps(threat_model, indent=2, default=str), encoding="utf-8")

        console.print(
            f"[green]  ✓ Threat modeling complete: "
            f"{len(threat_model.get('attack_paths', []))} attack paths identified[/green]"
        )

    # ------------------------------------------------------------------
    def _build_context(self) -> tuple[str, list[str]]:
        parts = []
        phases_present = []

        for md_name, json_name in PRIOR_PHASE_FILES:
            md_path = self.output_dir / md_name
            if md_path.exists():
                phases_present.append(md_name.replace(".md", ""))
                parts.append(f"### {md_name}\n\n{md_path.read_text(encoding='utf-8')[:6000]}")

            if json_name:
                json_path = self.output_dir / json_name
                if json_path.exists():
                    try:
                        data = json.loads(json_path.read_text(encoding="utf-8"))
                        parts.append(f"### {json_name} (raw data)\n\n```json\n{json.dumps(data, default=str)[:4000]}\n```")
                    except Exception:
                        pass

        return "\n\n---\n\n".join(parts), phases_present

    def _load_text(self, path: Path) -> str:
        return path.read_text(encoding="utf-8") if path.exists() else ""

    def _parse_threat_model(self, response: str, can_parse: bool) -> dict:
        empty = {"attack_paths": [], "risk_matrix": {}, "recommendations": {}}
        if not can_parse:
            return empty

        try:
            start = response.find("{")
            end = response.rfind("}") + 1
            if start == -1 or end <= start:
                return empty
            data = json.loads(response[start:end])
            if not isinstance(data, dict):
                return empty
            data.setdefault("attack_paths", [])
            data.setdefault("risk_matrix", {})
            data.setdefault("recommendations", {})
            return data
        except (json.JSONDecodeError, ValueError):
            console.print("[yellow]  Could not parse threat model JSON from LLM response[/yellow]")
            return empty

    def _derive_severity(self, path: dict) -> str:
        probability = (path.get("probability") or "MEDIUM").upper()
        impact = (path.get("impact") or "MEDIUM").upper()
        return RISK_MATRIX.get((probability, impact), "MEDIUM")
