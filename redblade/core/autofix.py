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

    def create_github_pr(
        self, fixes: list[dict], repo_url: str, branch_name: str = "redblade/auto-fix"
    ) -> str | None:
        """Create a GitHub PR carrying the auto-fix suggestions for review.

        Requires the GITHUB_TOKEN environment variable and a github.com repo.
        Returns the PR URL, or None if not possible / not configured.

        Note: rather than committing partial code snippets (which would corrupt
        files), this commits a single REDBLADE-AUTOFIX.md review document to a
        new branch and opens a PR from it — a real, non-empty, safe-to-review PR.
        Creating a PR is an outward-facing action, so it is fully opt-in
        (GITHUB_TOKEN + a github source + the --autofix flag).
        """
        import base64
        import os

        github_token = os.getenv("GITHUB_TOKEN", "")
        if not github_token:
            console.print(
                "[dim]  GitHub PR: GITHUB_TOKEN not set. Fixes saved to auto-fixes.md instead.[/dim]"
            )
            return None

        if not repo_url or "github.com" not in repo_url:
            console.print("[dim]  GitHub PR: not a GitHub repo. Skipping PR creation.[/dim]")
            return None

        if not fixes:
            console.print("[dim]  GitHub PR: no fixes to submit.[/dim]")
            return None

        try:
            import httpx

            parts = repo_url.rstrip("/").removesuffix(".git").split("/")
            owner, repo = parts[-2], parts[-1]

            headers = {
                "Authorization": f"Bearer {github_token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            }
            api = f"https://api.github.com/repos/{owner}/{repo}"

            with httpx.Client(timeout=30, headers=headers) as client:
                # Resolve the default branch (main → master fallback).
                base_branch = None
                base_sha = None
                for candidate in ("main", "master"):
                    ref = client.get(f"{api}/git/ref/heads/{candidate}")
                    if ref.status_code == 200:
                        base_branch = candidate
                        base_sha = ref.json()["object"]["sha"]
                        break
                if not base_branch:
                    repo_info = client.get(api)
                    if repo_info.status_code != 200:
                        console.print(f"[yellow]  ⚠ GitHub PR: cannot access repo ({repo_info.status_code}).[/yellow]")
                        return None
                    base_branch = repo_info.json().get("default_branch", "main")
                    ref = client.get(f"{api}/git/ref/heads/{base_branch}")
                    if ref.status_code != 200:
                        return None
                    base_sha = ref.json()["object"]["sha"]

                # Create the branch (tolerate "already exists").
                branch_resp = client.post(
                    f"{api}/git/refs",
                    json={"ref": f"refs/heads/{branch_name}", "sha": base_sha},
                )
                if branch_resp.status_code not in (201, 422):
                    console.print(f"[yellow]  ⚠ GitHub PR: branch creation failed ({branch_resp.status_code}).[/yellow]")
                    return None

                # Commit the review document so the PR has a real, safe diff.
                review_path = "REDBLADE-AUTOFIX.md"
                content_b64 = base64.b64encode(self._generate_pr_body(fixes).encode("utf-8")).decode("ascii")
                existing = client.get(f"{api}/contents/{review_path}", params={"ref": branch_name})
                put_body = {
                    "message": "Redblade auto-fix: security review suggestions",
                    "content": content_b64,
                    "branch": branch_name,
                }
                if existing.status_code == 200:
                    put_body["sha"] = existing.json().get("sha")
                put_resp = client.put(f"{api}/contents/{review_path}", json=put_body)
                if put_resp.status_code not in (200, 201):
                    console.print(f"[yellow]  ⚠ GitHub PR: could not commit review file ({put_resp.status_code}).[/yellow]")
                    return None

                # Open the PR.
                pr = client.post(
                    f"{api}/pulls",
                    json={
                        "title": "🔧 Redblade Auto-Fix: Security Vulnerability Patches",
                        "body": self._generate_pr_body(fixes),
                        "head": branch_name,
                        "base": base_branch,
                    },
                )
                if pr.status_code == 201:
                    pr_url = pr.json()["html_url"]
                    console.print(f"[green]  ✓ GitHub PR created: {pr_url}[/green]")
                    return pr_url

                console.print(f"[yellow]  ⚠ GitHub PR: PR creation returned {pr.status_code}: {pr.text[:200]}[/yellow]")
                return None

        except Exception as e:
            console.print(f"[yellow]  ⚠ GitHub PR failed: {e}[/yellow]")
            return None

    def _generate_pr_body(self, fixes: list[dict]) -> str:
        """Generate PR description / review document from fixes."""
        lines = [
            "## 🔧 Redblade Auto-Fix",
            "",
            "This PR contains automatically generated security fixes.",
            "**Review each change carefully before merging.**",
            "",
            "### Fixes included:",
            "",
        ]
        for i, fix in enumerate(fixes, 1):
            lines.append(f"{i}. **{fix.get('finding_title', 'Unknown')}** — `{fix.get('file', '?')}`")
            if fix.get("explanation"):
                lines.append(f"   {fix['explanation']}")
            if fix.get("original") or fix.get("fixed"):
                lines.append("")
                lines.append("   <details><summary>Suggested change</summary>")
                lines.append("")
                lines.append("   ```")
                lines.append(f"   - {fix.get('original', '').strip()}")
                lines.append(f"   + {fix.get('fixed', '').strip()}")
                lines.append("   ```")
                lines.append("   </details>")
            lines.append("")

        lines.append("---")
        lines.append("*Generated by [Redblade](https://github.com/aortiz29/redblade)*")
        return "\n".join(lines)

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
