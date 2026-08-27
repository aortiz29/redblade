"""Docs/VCS corroboration — cross-check findings against documentation and git history.

Pattern from Argo corroboration stage: for each finding, check:
1. Is this documented as intended/by-design behavior? → downgrade to design_accepted
2. Was this already fixed in a newer commit? → move to fixed_upstream
3. Is this a known accepted risk? → skip

Never silently deletes findings — only downgrades or annotates.
"""

import json
import subprocess
from pathlib import Path

from rich.console import Console

from redblade.core.llm_client import LLMClient

console = Console()


class Corroborator:
    """Cross-check findings against documentation and VCS history."""

    def __init__(self, llm: LLMClient, source_dir: Path | None = None):
        self.llm = llm
        self.source_dir = source_dir

    def corroborate(
        self,
        findings: list[dict],
        accepted_risks: list[str] | None = None,
    ) -> list[dict]:
        """Corroborate findings against docs, VCS history, and accepted risks.

        Returns findings with additional fields:
        - corroboration_status: "corroborated" | "design_accepted" | "fixed_upstream"
        - corroboration_notes: explanation
        """
        console.print("[bold cyan]  📚 Corroborating findings against docs/VCS...[/bold cyan]")

        # 1. Check against accepted risks
        if accepted_risks:
            findings = self._check_accepted_risks(findings, accepted_risks)

        # 2. Check VCS history for recent fixes
        if self.source_dir:
            findings = self._check_vcs_history(findings)

        # 3. Use LLM for docs corroboration (if API mode)
        if self.llm.mode == "api" and findings:
            findings = self._llm_corroborate(findings)

        corroborated = sum(1 for f in findings if f.get("corroboration_status") == "corroborated")
        design_accepted = sum(1 for f in findings if f.get("corroboration_status") == "design_accepted")
        fixed = sum(1 for f in findings if f.get("corroboration_status") == "fixed_upstream")

        console.print(
            f"[green]  ✓ Corroboration: {corroborated} corroborated, "
            f"{design_accepted} design-accepted, {fixed} fixed-upstream[/green]"
        )

        return findings

    def _check_accepted_risks(self, findings: list[dict], accepted_risks: list[str]) -> list[dict]:
        """Filter findings against accepted risks."""
        for finding in findings:
            title_lower = finding.get("title", "").lower()
            desc_lower = finding.get("description", "").lower()

            for risk in accepted_risks:
                risk_lower = risk.lower()
                if risk_lower in title_lower or risk_lower in desc_lower:
                    finding["corroboration_status"] = "design_accepted"
                    finding["corroboration_notes"] = f"Matches accepted risk: {risk}"
                    break

            if "corroboration_status" not in finding:
                finding["corroboration_status"] = "pending"

        return findings

    def _check_vcs_history(self, findings: list[dict]) -> list[dict]:
        """Check git history for recent fixes of reported issues."""
        if not self.source_dir or not (self.source_dir / ".git").exists():
            return findings

        for finding in findings:
            if finding.get("corroboration_status") != "pending":
                continue

            location = finding.get("location", "")
            if ":" in location:
                filepath = location.split(":")[0]
            else:
                filepath = location

            if not filepath:
                continue

            # Check recent git log for the file
            try:
                result = subprocess.run(
                    ["git", "log", "--oneline", "-10", "--", filepath],
                    cwd=str(self.source_dir),
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if result.returncode == 0:
                    commits = result.stdout.strip()
                    # Look for security-related fix keywords
                    fix_keywords = ["fix", "patch", "vuln", "secur", "sanitiz", "escap", "cve"]
                    for line in commits.splitlines():
                        if any(kw in line.lower() for kw in fix_keywords):
                            finding["corroboration_status"] = "fixed_upstream"
                            finding["corroboration_notes"] = f"Possible fix found in commit: {line.strip()}"
                            break
            except Exception:
                pass

            if finding.get("corroboration_status") == "pending":
                finding["corroboration_status"] = "corroborated"

        return findings

    def _llm_corroborate(self, findings: list[dict]) -> list[dict]:
        """Use LLM to check if findings are documented as by-design behavior."""
        # Only corroborate findings still pending
        pending = [f for f in findings if f.get("corroboration_status") in ("pending", "corroborated")]

        if not pending:
            return findings

        system_prompt = (
            "You are a security finding corroborator. For each finding, determine if it is:\n"
            "- 'corroborated': Real vulnerability, not documented as intentional\n"
            "- 'design_accepted': This is documented, intended, or by-design behavior\n"
            "- 'fixed_upstream': This was already patched in a recent version\n\n"
            "Be conservative: only mark as design_accepted if you are CERTAIN it is intended.\n"
            "When in doubt, keep as corroborated.\n\n"
            "Respond with a JSON array of objects with fields: title, status, notes"
        )

        findings_json = json.dumps(
            [{"title": f["title"], "description": f.get("description", ""),
              "location": f.get("location", "")} for f in pending],
            indent=2,
        )

        response = self.llm.analyze(
            system_prompt=system_prompt,
            user_prompt=f"Corroborate these findings:\n```json\n{findings_json}\n```",
            phase_name="corroboration",
            chunk_id=0,
            max_tokens=4000,
        )

        # Parse and apply corroboration results
        try:
            corr_results = self.llm.parse_findings_from_response(response)
            corr_map = {r.get("title", ""): r for r in corr_results}

            for finding in findings:
                if finding["title"] in corr_map:
                    corr = corr_map[finding["title"]]
                    status = corr.get("status", corr.get("corroboration_status", "corroborated"))
                    if status in ("corroborated", "design_accepted", "fixed_upstream"):
                        finding["corroboration_status"] = status
                        finding["corroboration_notes"] = corr.get("notes", corr.get("corroboration_notes", ""))
        except Exception:
            pass

        return findings
