"""Professional assessment report generator.

Reads every phase's .md report (and, opportunistically, its -raw.json) out of
an assessment's output directory, computes cross-phase statistics (severity
totals, per-phase breakdown, category breakdown, top findings, coverage),
and assembles a consolidated 12-full-assessment.md with an executive
summary, risk rating, remediation roadmap, and methodology section.
"""

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from redblade.config import PHASES

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

# Keyword -> category label, checked against each finding's title+description.
# Order matters: more specific terms are checked before generic ones.
CATEGORY_KEYWORDS = [
    ("sql injection", "SQL Injection"), ("sqli", "SQL Injection"),
    ("cross-site scripting", "XSS"), ("xss", "XSS"),
    ("ssrf", "SSRF"), ("server-side request forgery", "SSRF"),
    ("idor", "IDOR / BOLA"), ("insecure direct object", "IDOR / BOLA"),
    ("csrf", "CSRF"), ("cross-site request forgery", "CSRF"),
    ("xxe", "XXE"), ("xml external entity", "XXE"),
    ("ssti", "SSTI"), ("template injection", "SSTI"),
    ("deserialization", "Insecure Deserialization"),
    ("path traversal", "Path Traversal"), ("lfi", "Path Traversal"),
    ("file upload", "File Upload"),
    ("command injection", "Command Injection"),
    ("nosql", "NoSQL Injection"),
    ("graphql", "GraphQL Security"),
    ("websocket", "WebSocket Security"),
    ("race condition", "Race Condition"),
    ("cache poison", "Cache Poisoning"),
    ("smuggling", "HTTP Request Smuggling"),
    ("open redirect", "Open Redirect"),
    ("cors", "CORS Misconfiguration"),
    ("rate limit", "Rate Limiting"), ("brute force", "Rate Limiting"),
    ("session", "Session Management"),
    ("authentication", "Authentication / Authorization"),
    ("authorization", "Authentication / Authorization"),
    ("jwt", "Authentication / Authorization"),
    ("shadow api", "Shadow API"),
    ("business logic", "Business Logic"),
    ("crypto", "Cryptographic Issues"), ("hardcoded secret", "Cryptographic Issues"),
    ("error handling", "Information Disclosure"), ("stack trace", "Information Disclosure"),
    ("misconfiguration", "Misconfiguration"),
]

REMEDIATION_EFFORT_BY_SEVERITY = {
    "CRITICAL": ("4-8 hours", "Immediate"),
    "HIGH": ("1-3 days", "1-2 weeks"),
    "MEDIUM": ("3-5 days", "30 days"),
    "LOW": ("1 day", "Next release cycle"),
    "INFO": ("< 1 day", "Best effort"),
}

_FINDING_HEADER_RE = re.compile(r"^###\s+\d+\.\s+\[(\w+)\]\s+(.+)$")
_LOCATION_RE = re.compile(r"^\*\*Location:\*\*\s+`(.+)`$")
_REMEDIATION_RE = re.compile(r"^\*\*Remediation:\*\*\s+(.+)$")


class ReportGenerator:
    """Builds the consolidated assessment report for one target's output dir."""

    def __init__(self, input_dir: Path, llm_summary: bool = False):
        self.input_dir = Path(input_dir)
        self.llm_summary = llm_summary
        self.metadata = self._load_json(self.input_dir / "metadata.json") or {}
        # phase_key ("fingerprint") -> {"file": "03-fingerprint.md", "findings": [...]}
        self.phase_reports: dict[str, dict] = {}
        self._load_phase_reports()

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------
    def _load_json(self, path: Path) -> dict | list | None:
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return None

    def _load_phase_reports(self):
        if not self.input_dir.exists():
            return
        for md_file in sorted(self.input_dir.glob("*.md")):
            if md_file.name.startswith("12-"):
                continue  # the full-assessment report itself
            phase_key = self._phase_key_from_filename(md_file.name)
            findings = self._parse_findings_md(md_file.read_text(encoding="utf-8"))
            self.phase_reports[phase_key] = {"file": md_file.name, "findings": findings}

    @staticmethod
    def _phase_key_from_filename(filename: str) -> str:
        # "03-fingerprint.md" -> "fingerprint"
        stem = filename[:-3] if filename.endswith(".md") else filename
        parts = stem.split("-", 1)
        return parts[1] if len(parts) == 2 and parts[0].isdigit() else stem

    def _parse_findings_md(self, text: str) -> list[dict]:
        """Parse the regular structure BasePhase._write_report() emits:
        `### N. [SEVERITY] Title`, optional `**Location:** \\`x\\``, a
        description paragraph, an optional evidence code block, and an
        optional `**Remediation:** ...` line, terminated by a `---` rule."""
        findings = []
        current = None
        description_lines: list[str] = []
        in_evidence = False

        def flush():
            if current is not None:
                current["description"] = "\n".join(description_lines).strip()
                findings.append(current)

        for line in text.split("\n"):
            header_match = _FINDING_HEADER_RE.match(line)
            if header_match:
                flush()
                current = {
                    "severity": header_match.group(1).upper(),
                    "title": header_match.group(2).strip(),
                    "location": "",
                    "description": "",
                    "remediation": "",
                }
                description_lines = []
                in_evidence = False
                continue

            if current is None:
                continue

            if line.strip() == "```":
                in_evidence = not in_evidence
                continue
            if in_evidence:
                continue

            loc_match = _LOCATION_RE.match(line)
            if loc_match:
                current["location"] = loc_match.group(1)
                continue

            rem_match = _REMEDIATION_RE.match(line)
            if rem_match:
                current["remediation"] = rem_match.group(1)
                continue

            if line.strip() in ("---", "**Evidence:**"):
                continue

            description_lines.append(line)

        flush()
        return findings

    # ------------------------------------------------------------------
    # Statistics
    # ------------------------------------------------------------------
    def _all_findings(self) -> list[dict]:
        all_findings = []
        for phase_key, data in self.phase_reports.items():
            for f in data["findings"]:
                all_findings.append({**f, "phase": phase_key})
        return all_findings

    def _severity_counts(self, findings: list[dict]) -> dict:
        counts = {}
        for f in findings:
            sev = f["severity"] if f["severity"] in SEVERITY_ORDER else "INFO"
            counts[sev] = counts.get(sev, 0) + 1
        return counts

    def _category_of(self, finding: dict) -> str:
        haystack = f"{finding['title']} {finding['description']}".lower()
        for keyword, label in CATEGORY_KEYWORDS:
            if keyword in haystack:
                return label
        return "Other"

    def _category_counts(self, findings: list[dict]) -> dict:
        counts = {}
        for f in findings:
            cat = self._category_of(f)
            counts[cat] = counts.get(cat, 0) + 1
        return counts

    def _top_findings(self, findings: list[dict], n: int = 5) -> list[dict]:
        rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
        ordered = sorted(findings, key=lambda f: rank.get(f["severity"], len(SEVERITY_ORDER)))
        return ordered[:n]

    def _coverage(self) -> tuple[int, int, float]:
        total = len(PHASES)
        phases_run = self.metadata.get("phases_run") or list(self.phase_reports.keys())
        done = len([p for p in phases_run if p in PHASES])
        pct = (done / total * 100) if total else 0.0
        return done, total, pct

    def _risk_rating(self, counts: dict) -> tuple[str, str]:
        if counts.get("CRITICAL"):
            return "CRITICAL", (
                f"{counts['CRITICAL']} critical finding(s) were identified that allow "
                f"immediate compromise, data exposure, or unauthorized control of the target."
            )
        if counts.get("HIGH"):
            return "HIGH", (
                f"{counts['HIGH']} high-severity finding(s) were identified. While none "
                f"reach critical impact, they represent significant risk if left unaddressed."
            )
        if counts.get("MEDIUM"):
            return "MEDIUM", (
                f"{counts['MEDIUM']} medium-severity finding(s) were identified — exploitable "
                f"under specific conditions or in combination with other weaknesses."
            )
        if counts.get("LOW"):
            return "LOW", f"{counts['LOW']} low-severity finding(s) were identified; limited standalone impact."
        return "LOW", "No significant findings were identified during this assessment."

    def _tech_stack(self) -> list[str]:
        fp_raw = self._load_json(self.input_dir / "03-fingerprint-raw.json")
        if not isinstance(fp_raw, dict):
            return []
        return [t.get("name", "") for t in (fp_raw.get("tech_detection") or []) if t.get("name")]

    # ------------------------------------------------------------------
    # Executive summary
    # ------------------------------------------------------------------
    def _executive_summary(self, counts: dict, top: list[dict], tech_stack: list[str]) -> str:
        if self.llm_summary:
            llm_text = self._llm_executive_summary(counts, top, tech_stack)
            if llm_text:
                return llm_text
        return self._template_executive_summary(counts, top, tech_stack)

    def _llm_executive_summary(self, counts: dict, top: list[dict], tech_stack: list[str]) -> str:
        from redblade.config import ANTHROPIC_API_KEY
        if not ANTHROPIC_API_KEY:
            return ""
        try:
            from redblade.core.llm_client import LLMClient
            llm = LLMClient(mode="api")
        except ValueError:
            return ""

        stats_block = "\n".join(f"- {sev}: {counts.get(sev, 0)}" for sev in SEVERITY_ORDER)
        top_block = "\n".join(
            f"- [{f['severity']}] {f['title']} ({f.get('location', 'N/A')})" for f in top
        ) or "- None"
        tech_block = ", ".join(tech_stack) or "Unknown"

        response = llm.analyze(
            system_prompt=(
                "You are a senior security consultant writing the executive summary of a "
                "penetration test report for a CISO audience. Be precise, avoid hype, and "
                "apply impact discipline — never inflate severity beyond the evidence."
            ),
            user_prompt=(
                f"## Finding Statistics\n{stats_block}\n\n"
                f"## Top Findings\n{top_block}\n\n"
                f"## Technology Stack\n{tech_block}\n\n"
                f"## Task\n"
                f"Write:\n"
                f"1. A 3-5 paragraph executive summary for a CISO audience.\n"
                f"2. An overall risk rating: Critical, High, Medium, or Low.\n"
                f"3. Three prioritized recommendations.\n"
                f"4. A suggested remediation timeline.\n"
                f"Respond in Markdown, no JSON."
            ),
            phase_name="report-executive-summary",
            max_tokens=2000,
        )
        return response if llm.mode == "api" else ""

    def _template_executive_summary(self, counts: dict, top: list[dict], tech_stack: list[str]) -> str:
        total = sum(counts.values())
        rating, justification = self._risk_rating(counts)
        parts = []

        parts.append(
            f"This assessment identified **{total} finding(s)** across the phases executed "
            f"against the target, breaking down as {counts.get('CRITICAL', 0)} critical, "
            f"{counts.get('HIGH', 0)} high, {counts.get('MEDIUM', 0)} medium, "
            f"{counts.get('LOW', 0)} low, and {counts.get('INFO', 0)} informational finding(s)."
        )

        if tech_stack:
            parts.append(f"The target's observed technology stack includes: {', '.join(tech_stack)}.")

        if top:
            top_titles = "; ".join(f"{f['severity']}: {f['title']}" for f in top[:3])
            parts.append(f"The most significant findings were: {top_titles}.")
        else:
            parts.append("No significant findings were identified during the phases executed.")

        parts.append(
            f"Overall risk is rated **{rating}**. {justification} "
            f"This summary was generated from assessment statistics; no LLM was used "
            f"(configure ANTHROPIC_API_KEY and pass --llm-summary for an LLM-authored summary)."
        )

        return "\n\n".join(parts)

    # ------------------------------------------------------------------
    # Report assembly
    # ------------------------------------------------------------------
    def generate(self) -> str:
        target = self.metadata.get("target", self.input_dir.name)
        all_findings = self._all_findings()
        counts = self._severity_counts(all_findings)
        categories = self._category_counts(all_findings)
        top = self._top_findings(all_findings, 5)
        done, total_phases, coverage_pct = self._coverage()
        rating, justification = self._risk_rating(counts)
        tech_stack = self._tech_stack()

        lines = []
        lines.append("# Redblade — Security Assessment Report")
        lines.append("")
        lines.append("## Assessment Overview")
        lines.append("")
        lines.append("| Field | Value |")
        lines.append("|-------|-------|")
        lines.append(f"| Target | {target} |")
        lines.append(f"| Date | {self.metadata.get('date', 'Unknown')} |")
        lines.append(f"| Duration | {self.metadata.get('duration', 'Unknown')} |")
        lines.append(f"| Phases Executed | {', '.join(self.metadata.get('phases_run', list(self.phase_reports.keys()))) or 'None'} |")
        lines.append(f"| Coverage | {done}/{total_phases} phases ({coverage_pct:.0f}%) |")
        lines.append(f"| LLM Mode | {self.metadata.get('llm_mode', 'Unknown')} |")
        lines.append("")

        lines.append("## Executive Summary")
        lines.append("")
        if not all_findings:
            lines.append(
                "*No findings were detected across the phases executed for this assessment.*"
            )
        else:
            lines.append(self._executive_summary(counts, top, tech_stack))
        lines.append("")

        lines.append("## Risk Rating")
        lines.append("")
        lines.append(f"**Overall: {rating}**")
        lines.append("")
        lines.append(justification)
        lines.append("")

        lines.append("## Finding Summary")
        lines.append("")
        lines.append("| Severity | Count |")
        lines.append("|----------|-------|")
        total_count = 0
        for sev in SEVERITY_ORDER:
            c = counts.get(sev, 0)
            total_count += c
            lines.append(f"| {sev} | {c} |")
        lines.append(f"| **TOTAL** | **{total_count}** |")
        lines.append("")

        if categories:
            lines.append("## Findings by Category")
            lines.append("")
            lines.append("| Category | Count |")
            lines.append("|----------|-------|")
            for cat, c in sorted(categories.items(), key=lambda kv: -kv[1]):
                lines.append(f"| {cat} | {c} |")
            lines.append("")

        lines.append("## Top Critical Findings")
        lines.append("")
        if not top:
            lines.append("*No findings recorded.*")
        else:
            for i, f in enumerate(top, 1):
                lines.append(f"### {i}. [{f['severity']}] {f['title']}")
                lines.append("")
                if f.get("location"):
                    lines.append(f"**Location:** `{f['location']}`")
                    lines.append("")
                lines.append(f"**Phase:** {f.get('phase', 'Unknown')}")
                lines.append("")
                if f.get("description"):
                    lines.append(f["description"])
                    lines.append("")
                if f.get("remediation"):
                    lines.append(f"**Remediation:** {f['remediation']}")
                    lines.append("")
        lines.append("")

        lines.append("## Findings by Phase")
        lines.append("")
        for phase_key, data in sorted(self.phase_reports.items(), key=lambda kv: kv[1]["file"]):
            findings = data["findings"]
            if not findings:
                continue
            lines.append(f"### {data['file'][:-3]}")
            lines.append("")
            for f in findings:
                loc = f" — `{f['location']}`" if f.get("location") else ""
                lines.append(f"- **[{f['severity']}]** {f['title']}{loc}")
            lines.append("")

        lines.append("## Remediation Roadmap")
        lines.append("")
        lines.append("| Priority | Finding | Estimated Effort | Timeline |")
        lines.append("|----------|---------|-------------------|----------|")
        for i, f in enumerate(top, 1):
            effort, timeline = REMEDIATION_EFFORT_BY_SEVERITY.get(f["severity"], ("Unknown", "TBD"))
            lines.append(f"| P{i} | {f['title']} | {effort} | {timeline} |")
        if not top:
            lines.append("| — | No findings requiring remediation | — | — |")
        lines.append("")

        lines.append("## Methodology")
        lines.append("")
        phases_run = self.metadata.get("phases_run", list(self.phase_reports.keys()))
        for p in phases_run:
            phase_info = PHASES.get(p, {})
            lines.append(f"- **{p}** (Phase {phase_info.get('number', '?')}): {phase_info.get('description', '')}")
        lines.append("")
        lines.append(f"LLM mode: {self.metadata.get('llm_mode', 'Unknown')}")
        lines.append("")

        lines.append("## Disclaimer")
        lines.append("")
        lines.append(
            f"This assessment was performed using Redblade v{self.metadata.get('redblade_version', '0.1.0')}. "
            f"Findings should be validated by a qualified security professional before taking "
            f"remediation action."
        )
        lines.append("")
        lines.append(
            f"*Report generated on {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}*"
        )

        return "\n".join(lines)

    def write(self) -> Path:
        """Generate the report and write it to 12-full-assessment.md."""
        output_path = self.input_dir / "12-full-assessment.md"
        output_path.write_text(self.generate(), encoding="utf-8")
        return output_path


def generate_full_report(input_dir: Path, llm_summary: bool = False) -> Path:
    """Backward-compatible entry point used by cli.py's `report` command."""
    return ReportGenerator(input_dir, llm_summary=llm_summary).write()
