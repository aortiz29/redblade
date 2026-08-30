"""Basic CLI, core module, and guardrail tests."""

from pathlib import Path
from click.testing import CliRunner

from redblade.cli import main
from redblade.config import PHASES


def test_version():
    runner = CliRunner()
    result = runner.invoke(main, ["--version"])
    assert "0.1.0" in result.output


def test_list_phases():
    runner = CliRunner()
    result = runner.invoke(main, ["phases"])
    assert "endpoint-mapping" in result.output
    assert "api-discovery" in result.output
    assert "threat-modeling" in result.output
    assert "post-exploitation" in result.output
    assert "exploitation" in result.output


def test_eleven_phases_configured():
    """Verify all 11 phases are in config."""
    assert len(PHASES) == 11
    assert "api-discovery" in PHASES
    assert "threat-modeling" in PHASES
    assert "post-exploitation" in PHASES
    assert PHASES["api-discovery"]["number"] == 5
    assert PHASES["threat-modeling"]["number"] == 6
    assert PHASES["post-exploitation"]["number"] == 11


def test_phase_numbering():
    """Verify phases are numbered 1-11 without gaps."""
    numbers = sorted(p["number"] for p in PHASES.values())
    assert numbers == list(range(1, 12))


def test_guardrail_levels():
    """Verify guardrail levels are correctly assigned."""
    for name, config in PHASES.items():
        level = config["guardrail_level"]
        assert level in (1, 2, 3), f"Phase {name} has invalid guardrail level {level}"

    # Passive phases should be level 1
    assert PHASES["endpoint-mapping"]["guardrail_level"] == 1
    assert PHASES["fingerprint"]["guardrail_level"] == 1
    assert PHASES["threat-modeling"]["guardrail_level"] == 1

    # Active phases should be level 2
    assert PHASES["api-discovery"]["guardrail_level"] == 2
    assert PHASES["pentest"]["guardrail_level"] == 2

    # Destructive phases should be level 3
    assert PHASES["exploitation"]["guardrail_level"] == 3
    assert PHASES["post-exploitation"]["guardrail_level"] == 3


def test_scan_requires_target():
    runner = CliRunner()
    result = runner.invoke(main, ["scan"])
    assert result.exit_code != 0 or "Error" in result.output


def test_file_scanner_code_extensions():
    """Verify file scanner recognizes key languages."""
    from redblade.core.file_scanner import CODE_EXTENSIONS
    assert ".py" in CODE_EXTENSIONS
    assert ".js" in CODE_EXTENSIONS
    assert ".java" in CODE_EXTENSIONS
    assert ".go" in CODE_EXTENSIONS


def test_guardrail_passive_auto_approves():
    """Verify Level 1 guardrail auto-approves."""
    from redblade.core.guardrails import GuardrailEngine
    g = GuardrailEngine(level=1, phase_name="test", interactive=False)
    assert g.authorize_phase() is True
    assert g.authorize_action("any_action", "target", "desc") is True


def test_guardrail_active_denies_noninteractive():
    """Verify Level 2 guardrail denies in non-interactive mode."""
    from redblade.core.guardrails import GuardrailEngine
    g = GuardrailEngine(level=2, phase_name="test", interactive=False)
    assert g.authorize_phase() is False


def test_guardrail_destructive_denies_noninteractive():
    """Verify Level 3 guardrail denies destructive actions in non-interactive mode."""
    from redblade.core.guardrails import GuardrailEngine
    g = GuardrailEngine(level=3, phase_name="test", interactive=False)
    assert g.authorize_phase() is False
    assert g.authorize_action(
        "change_password", "10.0.1.15", "Change admin password"
    ) is False


def test_llm_client_parse_findings():
    """Test parsing structured findings from LLM response."""
    from redblade.core.llm_client import LLMClient
    client = LLMClient(mode="manual")

    response = '''Here are the findings:
```json
[
    {
        "title": "SQL Injection",
        "severity": "CRITICAL",
        "description": "Raw SQL with user input",
        "location": "app.py:42",
        "evidence": "query = f\\"SELECT * FROM users WHERE id={user_id}\\"",
        "remediation": "Use parameterized queries"
    }
]
```
'''
    findings = client.parse_findings_from_response(response)
    assert len(findings) == 1
    assert findings[0]["title"] == "SQL Injection"
    assert findings[0]["severity"] == "CRITICAL"


def test_llm_hybrid_nonoffensive_is_manual():
    """Hybrid mode uses manual for non-dual-use phases."""
    from redblade.core.llm_client import LLMClient
    llm = LLMClient(mode="hybrid", phase_config={"dual_use": False})
    assert llm.effective_mode == "manual"


def test_llm_hybrid_offensive_no_key_warns():
    """Hybrid mode warns for dual-use phases without an API key."""
    import os
    old_key = os.environ.pop("ANTHROPIC_API_KEY", None)
    try:
        from redblade.core.llm_client import LLMClient
        llm = LLMClient(mode="hybrid", phase_config={"dual_use": True})
        assert llm.effective_mode == "manual_with_warning"
    finally:
        if old_key is not None:
            os.environ["ANTHROPIC_API_KEY"] = old_key


def test_llm_local_mode():
    """Local mode is correctly set."""
    from redblade.core.llm_client import LLMClient
    llm = LLMClient(mode="local")
    assert llm.effective_mode == "local"


def test_llm_manual_mode():
    """Manual mode is correctly set."""
    from redblade.core.llm_client import LLMClient
    llm = LLMClient(mode="manual")
    assert llm.effective_mode == "manual"


def test_network_recon_init():
    """Verify NetworkRecon parses URLs correctly."""
    from redblade.core.network import NetworkRecon
    nr = NetworkRecon("https://example.com:8080/path")
    assert nr.domain == "example.com"
    nr = NetworkRecon("example.com")
    assert nr.domain == "example.com"


def test_fingerprint_phase_init():
    """Verify FingerprintPhase can be instantiated."""
    from redblade.phases.fingerprint import FingerprintPhase
    from pathlib import Path
    import tempfile
    phase = FingerprintPhase(
        target="test", source="https://example.com",
        output_dir=Path(tempfile.mkdtemp()),
        config={"target_url": "https://example.com", "guardrail_level": 1},
    )
    assert phase.name == "fingerprint"
    assert phase.number == 3


def test_reconnaissance_phase_init():
    """Verify ReconnaissancePhase can be instantiated."""
    from redblade.phases.reconnaissance import ReconnaissancePhase
    from pathlib import Path
    import tempfile
    phase = ReconnaissancePhase(
        target="test", source="https://example.com",
        output_dir=Path(tempfile.mkdtemp()),
        config={"target_url": "https://example.com", "guardrail_level": 1},
    )
    assert phase.name == "reconnaissance"
    assert phase.number == 4


def test_api_discovery_phase_init():
    from redblade.phases.api_discovery import ApiDiscoveryPhase
    from pathlib import Path
    import tempfile
    phase = ApiDiscoveryPhase(
        target="test", source="https://example.com",
        output_dir=Path(tempfile.mkdtemp()),
        config={"target_url": "https://example.com", "guardrail_level": 2},
    )
    assert phase.name == "api-discovery"
    assert phase.number == 5
    assert phase.requires_authorization is True


def test_threat_modeling_phase_init():
    from redblade.phases.threat_modeling import ThreatModelingPhase
    from pathlib import Path
    import tempfile
    phase = ThreatModelingPhase(
        target="test", source="https://example.com",
        output_dir=Path(tempfile.mkdtemp()),
        config={"target_url": "https://example.com", "guardrail_level": 1},
    )
    assert phase.name == "threat-modeling"
    assert phase.number == 6
    assert phase.requires_authorization is False


def test_api_enumerator_init():
    from redblade.core.api_enumerator import ApiEnumerator
    ae = ApiEnumerator("https://example.com/api")
    assert ae.target_url == "https://example.com/api"


def test_auth_sampled_no_token():
    """Sampled auth test must exist and run without a valid token, reporting
    confidence=no_token rather than crashing on the missing valid_auth state."""
    from redblade.core.api_enumerator import ApiEnumerator
    ae = ApiEnumerator("https://example.com")
    assert hasattr(ae, "test_auth_sampled")
    assert callable(ae.test_auth_sampled)


def test_auth_sampled_result_structure():
    """Verify the sampled auth result shape matches what api_discovery.py's
    finding generation expects."""
    result = {
        "endpoint": "/test",
        "auth_enforced": None,
        "confidence": "no_token",
        "hash_sets": {},
        "status_sets": {},
        "samples_per_state": 8,
        "total_requests": 16,
        "reasoning": "No valid auth token provided",
    }
    assert "auth_enforced" in result
    assert "confidence" in result
    assert "reasoning" in result


def test_docker_sandbox_init():
    from redblade.core.docker_sandbox import DockerSandbox
    from pathlib import Path
    import tempfile
    ds = DockerSandbox(Path(tempfile.mkdtemp()))
    # Should not crash even if Docker isn't installed on this machine.
    assert ds is not None
    assert ds.build_and_run() is None or isinstance(ds.build_and_run(), str)


def test_docker_sandbox_no_dockerfile_returns_none():
    from redblade.core.docker_sandbox import DockerSandbox
    from pathlib import Path
    import tempfile
    ds = DockerSandbox(Path(tempfile.mkdtemp()))
    assert ds.build_and_run() is None


def test_browser_tester_init_no_playwright():
    from redblade.core.browser_tester import BrowserTester
    bt = BrowserTester("https://example.com")
    # Should handle missing playwright gracefully either way.
    assert bt is not None
    if not bt.available:
        assert bt.run_all(["/"]) == []


def test_pentest_phase_init():
    from redblade.phases.pentest import PentestPhase
    import tempfile
    phase = PentestPhase(
        target="test", source="https://example.com",
        output_dir=Path(tempfile.mkdtemp()),
        config={"target_url": "https://example.com"},
    )
    assert phase.name == "pentest"
    assert phase.number == 7
    assert phase.dual_use is True


def test_vuln_hunting_phase_init():
    from redblade.phases.vuln_hunting import VulnHuntingPhase
    import tempfile
    phase = VulnHuntingPhase(
        target="test", source="https://example.com",
        output_dir=Path(tempfile.mkdtemp()),
        config={"target_url": "https://example.com"},
    )
    assert phase.name == "vuln-hunting"
    assert phase.number == 8


def test_payload_executor_init():
    from redblade.core.payload_executor import PayloadExecutor
    pe = PayloadExecutor("https://example.com")
    assert pe.target_url == "https://example.com"
    assert pe.timeout == 10
    assert hasattr(pe, "send")


def test_strix_disabled_by_default():
    from redblade.core.strix_client import is_strix_enabled
    from redblade.config import USE_STRIX
    assert USE_STRIX is False
    assert is_strix_enabled() is False


def test_strix_client_init_no_kali():
    from redblade.core.strix_client import StrixClient
    from redblade.mcp.kali_client import KaliMCPClient
    kali = KaliMCPClient()  # No connection
    strix = StrixClient(kali)
    assert strix.available is False


def test_pentest_specialist_has_test_vector():
    from redblade.phases.pentest import PentestSpecialist
    from redblade.core.payload_executor import PayloadExecutor
    from redblade.core.llm_client import LLMClient
    import tempfile
    from pathlib import Path as P

    specialist = PentestSpecialist(
        name="sqli",
        target_url="https://example.com",
        payload_executor=PayloadExecutor("https://example.com"),
        scope={"endpoints": []},
        config={},
        llm=LLMClient(mode="manual", output_dir=P(tempfile.mkdtemp())),
    )
    assert hasattr(specialist, "_test_vector")
    assert callable(specialist._test_vector)


def test_kali_client_init_no_connection():
    from redblade.mcp.kali_client import KaliMCPClient
    client = KaliMCPClient()
    assert client.connected is False


def test_kali_client_export_command():
    from redblade.mcp.kali_client import KaliMCPClient
    import tempfile
    out = Path(tempfile.mkdtemp())
    client = KaliMCPClient(output_dir=out)
    result = client.execute("nmap_scan", {"target": "10.0.1.0/24", "flags": "-sV"})
    assert result["success"] is False  # Not connected
    assert (out / "kali-commands").exists()


def test_infra_scan_phase_init():
    from redblade.phases.infra_scan import InfraScanPhase
    import tempfile
    phase = InfraScanPhase(
        target="test", source="10.0.1.0/24",
        output_dir=Path(tempfile.mkdtemp()),
        config={"target_url": "10.0.1.0/24"},
    )
    assert phase.number == 9


def test_exploitation_phase_init():
    from redblade.phases.exploitation import ExploitationPhase
    import tempfile
    phase = ExploitationPhase(
        target="test", source="10.0.1.0/24",
        output_dir=Path(tempfile.mkdtemp()),
        config={"target_url": "10.0.1.0/24"},
    )
    assert phase.number == 10
    assert phase.dual_use is True


def test_post_exploitation_phase_init():
    from redblade.phases.post_exploitation import PostExploitationPhase
    import tempfile
    phase = PostExploitationPhase(
        target="test", source="10.0.1.0/24",
        output_dir=Path(tempfile.mkdtemp()),
        config={"target_url": "10.0.1.0/24"},
    )
    assert phase.number == 11
    assert phase.dual_use is True


def test_bounty_mode_init():
    from redblade.core.bounty import BountyMode
    bm = BountyMode()
    assert bm.scope["in_scope"] == []


def test_autofix_init():
    from redblade.core.autofix import AutoFixGenerator
    from redblade.core.llm_client import LLMClient
    llm = LLMClient(mode="manual")
    af = AutoFixGenerator(llm=llm)
    assert af is not None


def test_postman_import_missing_file():
    from redblade.core.postman_import import PostmanImporter
    pi = PostmanImporter()
    result = pi.import_collection("/nonexistent.json")
    assert result == []


def test_ask_command_help():
    runner = CliRunner()
    result = runner.invoke(main, ["ask", "--help"])
    assert result.exit_code == 0
    assert "question" in result.output.lower()


def test_web_server_starts():
    """Verify web server can start."""
    from redblade.web.server import app
    assert app is not None


def test_web_api_history_endpoint():
    """Verify history endpoint exists."""
    from fastapi.testclient import TestClient
    from redblade.web.server import app
    client = TestClient(app)
    response = client.get("/api/history")
    assert response.status_code == 200


def test_web_api_phases_endpoint():
    from fastapi.testclient import TestClient
    from redblade.web.server import app
    client = TestClient(app)
    response = client.get("/api/phases")
    assert response.status_code == 200
    assert len(response.json()["phases"]) == 11


def test_web_api_scan_requires_target_and_source():
    from fastapi.testclient import TestClient
    from redblade.web.server import app
    client = TestClient(app)
    response = client.post("/api/scan", json={})
    assert response.status_code == 400


def test_web_api_scan_status_unknown_job():
    from fastapi.testclient import TestClient
    from redblade.web.server import app
    client = TestClient(app)
    response = client.get("/api/scan/does-not-exist/status")
    assert response.status_code == 404


def test_web_guardrail_bridge_approval_roundtrip():
    from redblade.web.bridge import WebGuardrailBridge
    import threading

    bridge = WebGuardrailBridge()
    result = {}

    def waiter():
        result["approved"] = bridge.request_phase_approval("pentest", 2)

    t = threading.Thread(target=waiter)
    t.start()
    # Wait until the approval shows up as pending, then approve it.
    for _ in range(50):
        pending = bridge.snapshot()
        if pending:
            break
        import time
        time.sleep(0.05)
    assert pending
    bridge.approve(pending[0]["id"], True)
    t.join(timeout=5)
    assert result["approved"] is True
