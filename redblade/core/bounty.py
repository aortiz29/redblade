"""Bug bounty mode — scope/RoE parsing, submission draft generation, resubmission tracking.

Pattern: parse program brief to extract scope, enforce it during assessment,
generate submission drafts per platform.
"""

import json
import re
from pathlib import Path

from rich.console import Console

from redblade.core.llm_client import LLMClient

console = Console()


class BountyMode:
    """Manages bug bounty program context."""

    def __init__(self, brief_path: str = "", llm: LLMClient | None = None):
        self.brief_path = brief_path
        self.llm = llm
        self.scope: dict = {"in_scope": [], "out_of_scope": [], "rules": []}
        self.submissions: list[dict] = []

        if brief_path:
            self._parse_brief()

    def _parse_brief(self):
        """Parse a bug bounty program brief to extract scope and rules."""
        path = Path(self.brief_path)
        if not path.exists():
            console.print(f"[yellow]  ⚠ Brief file not found: {self.brief_path}[/yellow]")
            return

        content = path.read_text(encoding="utf-8")
        console.print(f"[cyan]  Parsing bounty brief: {path.name}[/cyan]")

        # Try LLM parsing if available
        if self.llm and self.llm.mode == "api":
            self._llm_parse_brief(content)
        else:
            self._regex_parse_brief(content)

        console.print(
            f"[green]  ✓ Scope: {len(self.scope['in_scope'])} in-scope, "
            f"{len(self.scope['out_of_scope'])} out-of-scope, "
            f"{len(self.scope['rules'])} rules[/green]"
        )

    def _regex_parse_brief(self, content: str):
        """Basic regex-based brief parsing."""
        # Extract domains
        domains = re.findall(r'[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}', content)
        self.scope["in_scope"] = list(set(domains))

        # Look for out-of-scope markers
        lines = content.splitlines()
        in_out_section = False
        for line in lines:
            if "out of scope" in line.lower() or "out-of-scope" in line.lower():
                in_out_section = True
                continue
            if in_out_section and line.strip().startswith(("-", "*", "•")):
                self.scope["out_of_scope"].append(line.strip().lstrip("-*•").strip())
            elif in_out_section and line.strip() == "":
                in_out_section = False

    def _llm_parse_brief(self, content: str):
        """Use LLM to parse the brief intelligently."""
        response = self.llm.analyze(
            system_prompt=(
                "Parse this bug bounty program brief. Extract:\n"
                "1. In-scope domains/URLs\n"
                "2. Out-of-scope areas\n"
                "3. Rules of engagement\n"
                "Respond with JSON: {\"in_scope\": [], \"out_of_scope\": [], \"rules\": []}"
            ),
            user_prompt=content[:5000],
            phase_name="bounty-brief-parse",
            chunk_id=0,
            max_tokens=2000,
        )
        try:
            start = response.find("{")
            end = response.rfind("}") + 1
            if start != -1 and end > start:
                self.scope = json.loads(response[start:end])
        except (json.JSONDecodeError, ValueError):
            self._regex_parse_brief(content)

    def is_in_scope(self, target: str) -> bool:
        """Check if a target is in scope."""
        if not self.scope["in_scope"]:
            return True  # No scope defined = everything in scope

        target_lower = target.lower()
        for domain in self.scope["in_scope"]:
            if domain.lower() in target_lower:
                return True
        return False

    def is_out_of_scope(self, target: str) -> bool:
        """Check if a target is explicitly out of scope."""
        target_lower = target.lower()
        for item in self.scope["out_of_scope"]:
            if item.lower() in target_lower:
                return True
        return False

    def generate_submission_draft(self, finding: dict, platform: str = "hackerone") -> str:
        """Generate a submission draft for a finding."""
        if platform == "hackerone":
            return self._hackerone_draft(finding)
        elif platform == "bugcrowd":
            return self._bugcrowd_draft(finding)
        return self._generic_draft(finding)

    def _hackerone_draft(self, finding: dict) -> str:
        return (
            f"## Summary\n\n{finding.get('title', '')}\n\n"
            f"## Severity\n\n{finding.get('severity', 'MEDIUM')}\n\n"
            f"## Description\n\n{finding.get('description', '')}\n\n"
            f"## Steps to Reproduce\n\n"
            f"1. Navigate to {finding.get('location', '')}\n"
            f"2. [Steps from evidence]\n\n"
            f"## Impact\n\n{finding.get('description', '')}\n\n"
            f"## Evidence\n\n```\n{finding.get('evidence', '')}\n```\n\n"
            f"## Remediation\n\n{finding.get('remediation', '')}\n"
        )

    def _bugcrowd_draft(self, finding: dict) -> str:
        return self._hackerone_draft(finding)

    def _generic_draft(self, finding: dict) -> str:
        return self._hackerone_draft(finding)
