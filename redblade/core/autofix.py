"""Auto-fix generation — generates code patches for confirmed vulnerabilities."""

from pathlib import Path
import json
from rich.console import Console
from redblade.core.llm_client import LLMClient

console = Console()


class AutoFixGenerator:
    """Generates code fixes for confirmed vulnerabilities."""

    def __init__(self, llm: LLMClient, source_dir: Path | None = None):
        self.llm = llm
        self.source_dir = source_dir

    def generate_fixes(self, findings: list[dict]) -> list[dict]:
        """Generate fix suggestions for each finding."""
        console.print("[bold cyan]  🔧 Generating auto-fix suggestions...[/bold cyan]")

        fixes = []
        for finding in findings:
            if finding.get("severity") not in ("CRITICAL", "HIGH"):
                continue  # Only auto-fix critical and high
            if not finding.get("location") or not finding.get("evidence"):
                continue

            fix = self._generate_fix(finding)
            if fix:
                fixes.append(fix)

        console.print(f"[green]  ✓ Generated {len(fixes)} fix suggestions[/green]")
        return fixes

    def _generate_fix(self, finding: dict) -> dict | None:
        """Generate a fix for a single finding."""
        system_prompt = (
            "You are a security fix generator. Given a vulnerability finding with "
            "its location and evidence (vulnerable code), generate a SPECIFIC code fix.\n\n"
            "Rules:\n"
            "- The fix must be minimal — change only what's needed\n"
            "- Use the SAME language and framework as the original code\n"
            "- Prefer framework-native security features over custom solutions\n"
            "- Include the original code and the fixed code side by side\n\n"
            'Respond with JSON: {"original": "code", "fixed": "code", '
            '"explanation": "what changed and why", "file": "path"}'
        )

        user_prompt = (
            f"## Finding\n"
            f"**Title:** {finding['title']}\n"
            f"**Location:** {finding.get('location', '')}\n"
            f"**Category:** {finding.get('category', '')}\n\n"
            f"## Vulnerable Code\n```\n{finding.get('evidence', '')}\n```\n\n"
            f"## Remediation Hint\n{finding.get('remediation', '')}\n"
        )

        response = self.llm.analyze(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            phase_name="autofix",
            chunk_id=0,
            max_tokens=2000,
        )

        if self.llm.mode == "api":
            try:
                start = response.find("{")
                end = response.rfind("}") + 1
                if start != -1 and end > start:
                    fix = json.loads(response[start:end])
                    fix["finding_title"] = finding["title"]
                    return fix
            except Exception:
                pass
        return None

    def save_fixes(self, fixes: list[dict], output_dir: Path) -> Path:
        """Save all fixes to a .md file."""
        filepath = output_dir / "auto-fixes.md"
        lines = ["# Redblade — Auto-Fix Suggestions\n"]

        for i, fix in enumerate(fixes, 1):
            lines.append(f"## Fix {i}: {fix.get('finding_title', 'Unknown')}")
            lines.append(f"\n**File:** `{fix.get('file', 'unknown')}`\n")
            lines.append(f"**Explanation:** {fix.get('explanation', '')}\n")
            lines.append("### Original (vulnerable)")
            lines.append(f"```\n{fix.get('original', '')}\n```\n")
            lines.append("### Fixed")
            lines.append(f"```\n{fix.get('fixed', '')}\n```\n")
            lines.append("---\n")

        filepath.write_text("\n".join(lines), encoding="utf-8")
        return filepath
