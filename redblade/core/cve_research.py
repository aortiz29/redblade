"""CVE/Advisory research — Stage 0 OSINT on the target's vulnerability history.

Pattern from Argo Stage 0: before auditing code, research what CVEs and
security advisories already exist for the project. This makes the audit
threat-informed — the LLM knows what to look for based on real history.
"""

import json

import httpx
from rich.console import Console

console = Console()


class CVEResearcher:
    """Research CVEs and security advisories for a target project."""

    def __init__(self, timeout: int = 15):
        self.timeout = timeout
        self.cves: list[dict] = []
        self.advisories: list[dict] = []

    def research(self, project_name: str, repo_url: str = "", technologies: list[str] | None = None) -> dict:
        """Research CVEs and advisories for the target.

        Args:
            project_name: Name of the project/library (e.g., "django", "express")
            repo_url: GitHub/GitLab repo URL if available
            technologies: List of detected technologies (from archetype/fingerprint)

        Returns:
            Dict with cves, advisories, and summary for prompt injection
        """
        console.print(f"[bold cyan]  🔍 Stage 0: CVE/Advisory Research for '{project_name}'[/bold cyan]")

        results = {
            "project": project_name,
            "cves": [],
            "github_advisories": [],
            "summary": "",
        }

        # 1. Search NVD/CVE databases via APIs
        self._search_osv(project_name, results)

        # 2. Search GitHub Security Advisories if repo URL available
        if repo_url and "github.com" in repo_url:
            self._search_github_advisories(repo_url, results)

        # 3. Search for technology-specific CVEs
        if technologies:
            for tech in technologies[:5]:  # Limit to top 5
                self._search_osv(tech, results)

        # 4. Generate summary for prompt injection
        results["summary"] = self._generate_summary(results)

        total = len(results["cves"]) + len(results["github_advisories"])
        console.print(f"[green]  ✓ Stage 0 complete: {total} CVEs/advisories found[/green]")

        return results

    def _search_osv(self, package_name: str, results: dict):
        """Search OSV.dev (Google's open source vulnerability database)."""
        try:
            with httpx.Client(timeout=self.timeout) as client:
                response = client.post(
                    "https://api.osv.dev/v1/query",
                    json={"package": {"name": package_name}},
                )
                if response.status_code == 200:
                    data = response.json()
                    for vuln in data.get("vulns", [])[:20]:  # Limit
                        cve_entry = {
                            "id": vuln.get("id", ""),
                            "summary": vuln.get("summary", ""),
                            "severity": self._extract_severity(vuln),
                            "affected": [
                                af.get("package", {}).get("name", "")
                                for af in vuln.get("affected", [])
                            ],
                            "references": [
                                ref.get("url", "")
                                for ref in vuln.get("references", [])[:3]
                            ],
                        }
                        results["cves"].append(cve_entry)
        except Exception as e:
            console.print(f"[dim]  OSV lookup for '{package_name}': {e}[/dim]")

    def _search_github_advisories(self, repo_url: str, results: dict):
        """Search GitHub Security Advisories for a specific repo."""
        # Extract owner/repo from URL
        parts = repo_url.rstrip("/").rstrip(".git").split("/")
        if len(parts) >= 2:
            owner, repo = parts[-2], parts[-1]
        else:
            return

        try:
            with httpx.Client(timeout=self.timeout) as client:
                # GitHub public API for security advisories
                response = client.get(
                    f"https://api.github.com/repos/{owner}/{repo}/security-advisories",
                    headers={"Accept": "application/vnd.github+json"},
                )
                if response.status_code == 200:
                    for adv in response.json()[:10]:
                        results["github_advisories"].append({
                            "id": adv.get("ghsa_id", ""),
                            "summary": adv.get("summary", ""),
                            "severity": adv.get("severity", ""),
                            "cve_id": adv.get("cve_id", ""),
                        })
        except Exception as e:
            console.print(f"[dim]  GitHub advisories lookup: {e}[/dim]")

    def _extract_severity(self, vuln: dict) -> str:
        """Extract severity from OSV vulnerability entry."""
        for severity in vuln.get("severity", []):
            if severity.get("type") == "CVSS_V3":
                score = severity.get("score", "")
                if score:
                    return score
        return "UNKNOWN"

    def _generate_summary(self, results: dict) -> str:
        """Generate a text summary for injection into audit prompts."""
        lines = [f"## Known Vulnerability History for '{results['project']}'", ""]

        if results["cves"]:
            lines.append(f"### CVEs ({len(results['cves'])} found)")
            for cve in results["cves"][:10]:
                lines.append(f"- **{cve['id']}** ({cve['severity']}): {cve['summary']}")
            lines.append("")

        if results["github_advisories"]:
            lines.append(f"### GitHub Security Advisories ({len(results['github_advisories'])} found)")
            for adv in results["github_advisories"][:10]:
                lines.append(f"- **{adv['id']}** ({adv['severity']}): {adv['summary']}")
            lines.append("")

        if not results["cves"] and not results["github_advisories"]:
            lines.append("No known CVEs or advisories found for this project.")
            lines.append("")

        lines.append(
            "Use this history to inform your audit — look for similar vulnerability "
            "patterns and regressions of previously fixed issues."
        )

        return "\n".join(lines)
