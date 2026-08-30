"""Tests for B18 (post-exploit tooling), B19 (auto-fix PRs), B20 (SQLite ledger)."""

import tempfile
from pathlib import Path


# ─────────────────────────── B20: Ledger ───────────────────────────
def test_ledger_init():
    from redblade.core.ledger import Ledger

    ledger = Ledger(Path(tempfile.mktemp(suffix=".db")))
    scan_id = ledger.start_scan("test", "https://example.com", ["fingerprint"], "manual")
    assert scan_id > 0
    ledger.end_scan(scan_id, [{"title": "test", "severity": "HIGH"}])
    history = ledger.get_scan_history()
    assert len(history) == 1
    assert history[0]["high"] == 1
    ledger.close()


def test_ledger_dedup():
    from redblade.core.ledger import Ledger

    ledger = Ledger(Path(tempfile.mktemp(suffix=".db")))
    finding = {"title": "SQLi", "location": "app.py:42", "severity": "HIGH"}
    assert ledger.check_duplicate(finding) is False
    ledger.record_finding(1, finding)
    assert ledger.check_duplicate(finding) is True
    ledger.close()


def test_ledger_cost_tracking():
    from redblade.core.ledger import Ledger

    ledger = Ledger(Path(tempfile.mktemp(suffix=".db")))
    scan_id = ledger.start_scan("t", "s", ["static-analysis"], "api")
    ledger.log_api_call(scan_id, "static-analysis", "", "claude-sonnet-4-6", 1000, 500)
    cost = ledger.get_cost_summary(scan_id)
    assert cost["total_calls"] == 1
    assert cost["total_tokens_in"] == 1000
    assert cost["total_tokens_out"] == 500
    # 1000 * 3/1e6 + 500 * 15/1e6 = 0.003 + 0.0075 = 0.0105
    assert abs(cost["total_cost_usd"] - 0.0105) < 1e-6
    ledger.close()


# ─────────────────── B18: Post-exploit tooling ───────────────────
def test_post_exploit_discovery_commands_for_os():
    from redblade.core.post_exploit_tools import discovery_commands_for_os

    linux = discovery_commands_for_os("linux")
    assert "linux_whoami" in linux
    assert all(k.startswith("linux_") for k in linux)

    windows = discovery_commands_for_os("windows")
    assert "windows_whoami" in windows
    assert all(k.startswith("windows_") for k in windows)


def test_post_exploit_build_lateral_command():
    from redblade.core.post_exploit_tools import build_lateral_command
    from redblade.core.guardrails import DESTRUCTIVE_ACTIONS

    cmd = build_lateral_command(
        "impacket_secretsdump", domain="CORP", user="admin", password="pw", target="10.0.0.5"
    )
    assert cmd is not None
    assert cmd["tool"] == "impacket_run"
    assert "secretsdump.py CORP/admin:pw@10.0.0.5" in cmd["params"]["command"]
    # Lateral actions must map to a per-action-approval guardrail action.
    assert cmd["guardrail_action"] in DESTRUCTIVE_ACTIONS

    assert build_lateral_command("nonexistent_key") is None


# ─────────────────── B19: Auto-fix GitHub PRs ───────────────────
def test_autofix_pr_no_token(monkeypatch):
    from redblade.core.autofix import AutoFixGenerator
    from redblade.core.llm_client import LLMClient

    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    gen = AutoFixGenerator(LLMClient(mode="manual"))
    result = gen.create_github_pr([{"finding_title": "x"}], "https://github.com/o/r")
    assert result is None


def test_autofix_pr_non_github(monkeypatch):
    from redblade.core.autofix import AutoFixGenerator
    from redblade.core.llm_client import LLMClient

    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")
    gen = AutoFixGenerator(LLMClient(mode="manual"))
    result = gen.create_github_pr([{"finding_title": "x"}], "https://gitlab.com/o/r")
    assert result is None


def test_autofix_pr_body():
    from redblade.core.autofix import AutoFixGenerator
    from redblade.core.llm_client import LLMClient

    gen = AutoFixGenerator(LLMClient(mode="manual"))
    body = gen._generate_pr_body([
        {"finding_title": "SQL Injection", "file": "app.py", "explanation": "use params"},
    ])
    assert "Redblade Auto-Fix" in body
    assert "SQL Injection" in body
    assert "app.py" in body
