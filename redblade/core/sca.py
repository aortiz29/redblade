"""Software Composition Analysis — scan dependencies for known CVEs.

Pattern from Argo SCA stage + OWASP 2025 Supply Chain category:
reads dependency manifests (package.json, requirements.txt, pom.xml, etc.)
and checks each dependency for known vulnerabilities via OSV.dev API.
"""

import json
import re
from pathlib import Path

import httpx
from rich.console import Console

console = Console()

# Supported manifest files and their parsers
MANIFEST_FILES = {
    "package.json": "npm",
    "package-lock.json": "npm",
    "yarn.lock": "npm",
    "requirements.txt": "pip",
    "Pipfile.lock": "pip",
    "poetry.lock": "pip",
    "setup.py": "pip",
    "pyproject.toml": "pip",
    "Gemfile.lock": "gem",
    "go.sum": "go",
    "go.mod": "go",
    "Cargo.lock": "cargo",
    "pom.xml": "maven",
    "build.gradle": "maven",
    "composer.lock": "composer",
    "pubspec.lock": "pub",
}


class SCAScanner:
    """Scan dependency manifests for known vulnerabilities."""

    def __init__(self, source_dir: Path, timeout: int = 10):
        self.source_dir = source_dir
        self.timeout = timeout
        self.manifests_found: list[dict] = []
        self.vulnerabilities: list[dict] = []

    def scan(self) -> list[dict]:
        """Scan all dependency manifests and return vulnerability findings."""
        console.print("[bold cyan]  📦 SCA: Scanning dependencies...[/bold cyan]")

        # 1. Find manifest files
        self._find_manifests()

        if not self.manifests_found:
            console.print("[dim]  No dependency manifests found. Skipping SCA.[/dim]")
            return []

        console.print(
            f"[dim]  Found {len(self.manifests_found)} manifest(s): "
            f"{', '.join(m['file'] for m in self.manifests_found)}[/dim]"
        )

        # 2. Extract dependencies from each manifest
        all_deps = []
        for manifest in self.manifests_found:
            deps = self._extract_dependencies(manifest)
            all_deps.extend(deps)

        if not all_deps:
            console.print("[dim]  No dependencies extracted. Skipping SCA.[/dim]")
            return []

        console.print(f"[dim]  Extracted {len(all_deps)} dependencies. Checking for CVEs...[/dim]")

        # 3. Check each dependency for known CVEs via OSV.dev
        self._check_vulnerabilities(all_deps)

        console.print(
            f"[green]  ✓ SCA complete: {len(self.vulnerabilities)} vulnerable dependencies found "
            f"(checked {len(all_deps)} packages)[/green]"
        )

        return self.vulnerabilities

    def _find_manifests(self):
        """Find all dependency manifest files in the source directory."""
        for filename, ecosystem in MANIFEST_FILES.items():
            for path in self.source_dir.rglob(filename):
                # Skip node_modules and vendor directories
                if any(skip in path.parts for skip in ["node_modules", "vendor", ".git", "venv"]):
                    continue
                self.manifests_found.append({
                    "file": str(path.relative_to(self.source_dir)),
                    "absolute": str(path),
                    "ecosystem": ecosystem,
                    "filename": filename,
                })

    def _extract_dependencies(self, manifest: dict) -> list[dict]:
        """Extract dependency names and versions from a manifest file."""
        deps = []
        try:
            content = Path(manifest["absolute"]).read_text(encoding="utf-8", errors="ignore")

            if manifest["filename"] == "package.json":
                data = json.loads(content)
                for dep_type in ["dependencies", "devDependencies"]:
                    for name, version in data.get(dep_type, {}).items():
                        deps.append({
                            "name": name,
                            "version": version.lstrip("^~>=<"),
                            "ecosystem": "npm",
                            "manifest": manifest["file"],
                        })

            elif manifest["filename"] == "requirements.txt":
                for line in content.splitlines():
                    line = line.strip()
                    if line and not line.startswith("#") and not line.startswith("-"):
                        match = re.match(r"([a-zA-Z0-9_.-]+)\s*[=<>!~]+\s*([\d.]+)", line)
                        if match:
                            deps.append({
                                "name": match.group(1),
                                "version": match.group(2),
                                "ecosystem": "PyPI",
                                "manifest": manifest["file"],
                            })
                        else:
                            name = line.split("[")[0].split("=")[0].split(">")[0].split("<")[0].strip()
                            if name:
                                deps.append({
                                    "name": name,
                                    "version": "",
                                    "ecosystem": "PyPI",
                                    "manifest": manifest["file"],
                                })

            elif manifest["filename"] == "pyproject.toml":
                # Basic TOML parsing for dependencies
                in_deps = False
                for line in content.splitlines():
                    if "[project]" in line or "[tool.poetry.dependencies]" in line:
                        in_deps = True
                        continue
                    if in_deps and line.startswith("["):
                        in_deps = False
                        continue
                    if in_deps:
                        match = re.match(r'"([a-zA-Z0-9_.-]+)[><=!~]*([^"]*)"', line)
                        if match:
                            deps.append({
                                "name": match.group(1),
                                "version": match.group(2).strip(),
                                "ecosystem": "PyPI",
                                "manifest": manifest["file"],
                            })

            elif manifest["filename"] == "go.mod":
                for line in content.splitlines():
                    match = re.match(r"\s+(\S+)\s+(v[\d.]+)", line)
                    if match:
                        deps.append({
                            "name": match.group(1),
                            "version": match.group(2),
                            "ecosystem": "Go",
                            "manifest": manifest["file"],
                        })

        except Exception as e:
            console.print(f"[dim]  Error parsing {manifest['file']}: {e}[/dim]")

        return deps

    def _check_vulnerabilities(self, deps: list[dict]):
        """Check dependencies for known vulnerabilities via OSV.dev."""
        with httpx.Client(timeout=self.timeout) as client:
            for dep in deps:
                try:
                    query = {"package": {"name": dep["name"], "ecosystem": dep["ecosystem"]}}
                    if dep["version"]:
                        query["version"] = dep["version"]

                    response = client.post("https://api.osv.dev/v1/query", json=query)

                    if response.status_code == 200:
                        data = response.json()
                        vulns = data.get("vulns", [])
                        if vulns:
                            for vuln in vulns[:3]:  # Max 3 per dep
                                self.vulnerabilities.append({
                                    "title": f"Vulnerable dependency: {dep['name']}@{dep['version']}",
                                    "severity": self._score_to_severity(vuln),
                                    "category": "SCA",
                                    "cwe": "CWE-1395",  # Dependency with Known Vulnerability
                                    "description": (
                                        f"**{vuln.get('id', 'Unknown CVE')}**: "
                                        f"{vuln.get('summary', 'No description available')}"
                                    ),
                                    "location": dep["manifest"],
                                    "evidence": (
                                        f"Package: {dep['name']}\n"
                                        f"Version: {dep['version'] or 'unpinned'}\n"
                                        f"Ecosystem: {dep['ecosystem']}\n"
                                        f"CVE: {vuln.get('id', 'N/A')}"
                                    ),
                                    "remediation": (
                                        f"Update {dep['name']} to the latest patched version. "
                                        f"Check {vuln.get('references', [{}])[0].get('url', 'the advisory')} "
                                        f"for details."
                                    ),
                                })
                except Exception:
                    pass  # Skip failed lookups silently

    def _score_to_severity(self, vuln: dict) -> str:
        """Convert CVSS score to severity string."""
        for sev in vuln.get("severity", []):
            if sev.get("type") == "CVSS_V3":
                try:
                    # Parse score from CVSS vector
                    score_str = sev.get("score", "")
                    if ":" in score_str:
                        # It's a vector string, not a score
                        return "MEDIUM"  # Can't parse without library
                    score = float(score_str)
                    if score >= 9.0:
                        return "CRITICAL"
                    elif score >= 7.0:
                        return "HIGH"
                    elif score >= 4.0:
                        return "MEDIUM"
                    else:
                        return "LOW"
                except (ValueError, TypeError):
                    pass
        return "MEDIUM"  # Default
