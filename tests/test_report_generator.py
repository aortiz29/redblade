"""Tests for the consolidated assessment report generator (redblade/report/generator.py)."""

import json
import tempfile
from pathlib import Path

from redblade.report.generator import ReportGenerator, generate_full_report


def test_report_generator_exists():
    assert ReportGenerator is not None


def test_report_generator_empty_dir():
    rg = ReportGenerator(Path(tempfile.mkdtemp()))
    report = rg.generate()
    assert "No findings" in report or "0" in report


def test_report_generator_parses_findings_and_ranks_severity():
    tmp_dir = Path(tempfile.mkdtemp())
    (tmp_dir / "03-fingerprint.md").write_text(
        "# Redblade — Phase 03: Fingerprint\n\n"
        "**Target:** t\n\n---\n\n## Findings\n\n"
        "### 1. [HIGH] Missing security headers\n\n"
        "**Location:** `/`\n\n"
        "No CSP header present.\n\n"
        "**Remediation:** Add a Content-Security-Policy header.\n\n---\n\n"
        "### 2. [CRITICAL] SQL Injection in login\n\n"
        "**Location:** `/login`\n\n"
        "Raw SQL query built from user input.\n\n"
        "**Remediation:** Use parameterized queries.\n\n---\n",
        encoding="utf-8",
    )
    metadata = {
        "target": "acme",
        "date": "2026-01-01T00:00:00+00:00",
        "duration": "10.0s",
        "phases_run": ["fingerprint"],
        "findings": {"critical": 1, "high": 1},
        "redblade_version": "0.1.0",
        "llm_mode": "hybrid",
    }
    (tmp_dir / "metadata.json").write_text(json.dumps(metadata), encoding="utf-8")

    rg = ReportGenerator(tmp_dir)
    report = rg.generate()

    assert "SQL Injection in login" in report
    assert "Missing security headers" in report
    # The critical finding must be ranked first among the top findings.
    assert report.index("SQL Injection in login") < report.index("Missing security headers")
    assert "## Risk Rating" in report
    assert "**Overall: CRITICAL**" in report
    assert "| CRITICAL | 1 |" in report
    assert "| HIGH | 1 |" in report


def test_generate_full_report_writes_file():
    tmp_dir = Path(tempfile.mkdtemp())
    output_path = generate_full_report(tmp_dir)
    assert output_path.name == "12-full-assessment.md"
    assert output_path.exists()
