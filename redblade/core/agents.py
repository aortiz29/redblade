"""Multi-agent framework — Coordinator spawns specialist agents based on target context.

Pattern from Strix + BugHunter: instead of one generalista agent trying to cover
everything, a Coordinator analyzes the target first, then spawns only the specialist
agents that are relevant (e.g., if no GraphQL endpoint exists, don't spawn the
GraphQL agent — saves tokens and improves depth).

Each specialist agent has its own skill (.md file) with deep knowledge of ONE
vulnerability class, including framework-specific patterns, bypass techniques,
payloads, and false positive indicators.
"""

import json
from pathlib import Path
from typing import Any

from rich.console import Console

from redblade.core.llm_client import LLMClient

console = Console()


class SpecialistAgent:
    """A specialist agent focused on one vulnerability class or task."""

    def __init__(
        self,
        name: str,
        skill_path: Path,
        description: str = "",
    ):
        self.name = name
        self.skill_path = skill_path
        self.description = description
        self.findings: list[dict] = []
        self.active = False

    def load_skill(self) -> str:
        """Load the specialist's skill (.md file)."""
        if self.skill_path.exists():
            return self.skill_path.read_text(encoding="utf-8")
        console.print(f"[yellow]  ⚠ Skill not found: {self.skill_path}[/yellow]")
        return ""

    def run(
        self,
        llm: LLMClient,
        system_prompt: str,
        user_prompt: str,
        chunk_id: int = 0,
        max_tokens: int = 8000,
    ) -> list[dict]:
        """Execute this specialist agent and return findings."""
        self.active = True
        console.print(f"[cyan]  🤖 Agent [{self.name}] analyzing...[/cyan]")

        # Combine the specialist skill with the base system prompt
        skill_content = self.load_skill()
        full_system = f"{system_prompt}\n\n## Specialist Focus: {self.name}\n\n{skill_content}"

        response = llm.analyze(
            system_prompt=full_system,
            user_prompt=user_prompt,
            phase_name=f"specialist-{self.name}",
            chunk_id=chunk_id,
            max_tokens=max_tokens,
        )

        if llm.returns_real_response and response:
            self.findings = llm.parse_findings_from_response(response)
            console.print(
                f"[green]  ✓ Agent [{self.name}]: {len(self.findings)} findings[/green]"
            )
        else:
            console.print(
                f"[yellow]  📋 Agent [{self.name}]: prompt exported (manual mode)[/yellow]"
            )

        return self.findings


class CoordinatorAgent:
    """Coordinator that analyzes the target and decides which specialists to activate.

    Pattern from Strix: the coordinator sees the big picture (file types, frameworks,
    endpoints, tech stack) and decides which specialist agents are relevant.
    This avoids wasting tokens on irrelevant specialists.
    """

    def __init__(
        self,
        specialists: list[SpecialistAgent],
        llm: LLMClient,
    ):
        self.specialists = {s.name: s for s in specialists}
        self.llm = llm
        self.activated: list[str] = []
        self.context: dict = {}

    def analyze_and_activate(
        self,
        system_prompt: str,
        target_context: str,
    ) -> list[str]:
        """Analyze target and decide which specialists to activate.

        Args:
            system_prompt: The coordinator's system prompt
            target_context: Description of what the target contains
                (languages, frameworks, endpoints, file types, etc.)

        Returns:
            List of activated specialist names
        """
        console.print("[bold cyan]  🧠 Coordinator analyzing target...[/bold cyan]")

        available = "\n".join(
            f"- {name}: {s.description}" for name, s in self.specialists.items()
        )

        user_prompt = (
            f"## Target Context\n\n{target_context}\n\n"
            f"## Available Specialist Agents\n\n{available}\n\n"
            f"## Your Task\n\n"
            f"Based on the target context, decide which specialist agents should be activated. "
            f"Only activate agents that are RELEVANT to this specific target. "
            f"Do not activate agents for vulnerability types that cannot exist in this codebase.\n\n"
            f"Respond ONLY with a JSON object:\n"
            f'```json\n{{"activate": ["agent-name-1", "agent-name-2"], '
            f'"reasoning": {{"agent-name-1": "why this agent is relevant", '
            f'"agent-name-2": "why this agent is relevant"}}, '
            f'"skip": {{"agent-name-3": "why this agent is NOT relevant"}}}}\n```'
        )

        response = self.llm.analyze(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            phase_name="coordinator",
            chunk_id=0,
            max_tokens=2000,
        )

        # Parse coordinator response. Honor BOTH an explicit `activate` list and
        # a `skip` map/list so an operator asking for `{"activate": []}` or
        # skipping agents is respected — not silently overridden into "run all".
        if self.llm.returns_real_response:
            data = None
            try:
                start = response.find("{")
                end = response.rfind("}") + 1
                if start != -1 and end > start:
                    data = json.loads(response[start:end])
            except (json.JSONDecodeError, ValueError):
                data = None

            if isinstance(data, dict):
                self.context = data
                raw_skip = data.get("skip")
                skip = set(raw_skip.keys()) if isinstance(raw_skip, dict) else set(raw_skip or [])
                if "activate" in data:
                    # Explicit positive list wins; skip still trims it.
                    self.activated = [n for n in (data.get("activate") or []) if n not in skip]
                elif skip:
                    # Only a skip list given → run everything except those.
                    self.activated = [n for n in self.specialists if n not in skip]
                else:
                    self.activated = list(self.specialists.keys())
            else:
                # Genuinely unparseable guidance → fail safe to all (loud).
                console.print("[yellow]  Coordinator response unparseable; activating all specialists.[/yellow]")
                self.activated = list(self.specialists.keys())
        else:
            # Manual without a bridge: no real decision available → activate all.
            self.activated = list(self.specialists.keys())

        # Keep only names we actually have a specialist for.
        self.activated = [name for name in self.activated if name in self.specialists]

        # Activate the selected specialists
        for name in self.activated:
            self.specialists[name].active = True

        active_count = len(self.activated)
        total_count = len(self.specialists)
        console.print(
            f"[green]  ✓ Coordinator activated {active_count}/{total_count} specialists: "
            f"{', '.join(self.activated)}[/green]"
        )

        return self.activated

    def run_activated(
        self,
        system_prompt: str,
        user_prompt: str,
        chunk_id: int = 0,
    ) -> list[dict]:
        """Run all activated specialist agents and collect findings."""
        all_findings = []

        for name in self.activated:
            if name in self.specialists:
                specialist = self.specialists[name]
                findings = specialist.run(
                    llm=self.llm,
                    system_prompt=system_prompt,
                    user_prompt=user_prompt,
                    chunk_id=chunk_id,
                )
                all_findings.extend(findings)

        return all_findings


class CompletenesssCritic:
    """Re-audits findings asking 'what did you miss?' and loops until dry.

    Pattern from Argo: after the initial audit, a critic re-examines the code
    focusing on what the specialists might have missed. This catches vulns
    that fell through the cracks.
    """

    def __init__(self, llm: LLMClient, max_passes: int = 2):
        self.llm = llm
        self.max_passes = max_passes

    def critique(
        self,
        system_prompt: str,
        code_context: str,
        existing_findings: list[dict],
        phase_name: str = "completeness-critic",
    ) -> list[dict]:
        """Run completeness critic passes."""
        new_findings = []

        for pass_num in range(self.max_passes):
            console.print(
                f"[cyan]  🔍 Completeness critic pass {pass_num + 1}/{self.max_passes}...[/cyan]"
            )

            findings_summary = json.dumps(
                [{"title": f["title"], "category": f.get("category", ""), "location": f.get("location", "")}
                 for f in existing_findings + new_findings],
                indent=2,
            )

            user_prompt = (
                f"## Already Found\n\n```json\n{findings_summary}\n```\n\n"
                f"## Code to Re-examine\n\n{code_context}\n\n"
                f"## Your Task\n\n"
                f"Look at the code again with fresh eyes. The findings above were already "
                f"discovered by specialist agents. Your job is to find what they MISSED.\n\n"
                f"Focus on:\n"
                f"- Vulnerability types not covered by any existing finding\n"
                f"- Subtle logic bugs that pattern matching would miss\n"
                f"- Interaction vulnerabilities (where two 'safe' features combine to create a vuln)\n"
                f"- Edge cases in error handling, race conditions, state management\n"
                f"- Framework-specific gotchas the specialists might not know about\n\n"
                f"If you find nothing new, respond with an empty JSON array: []\n"
                f"Only report genuinely NEW findings not already covered above."
            )

            response = self.llm.analyze(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                phase_name=phase_name,
                chunk_id=pass_num,
                max_tokens=4000,
            )

            if self.llm.returns_real_response:
                pass_findings = self.llm.parse_findings_from_response(response)
                if not pass_findings:
                    console.print(
                        f"[green]  ✓ Completeness critic pass {pass_num + 1}: "
                        f"no new findings (audit complete)[/green]"
                    )
                    break
                new_findings.extend(pass_findings)
                console.print(
                    f"[yellow]  ⚠ Completeness critic pass {pass_num + 1}: "
                    f"{len(pass_findings)} new findings[/yellow]"
                )

        return new_findings
