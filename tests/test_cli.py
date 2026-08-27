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
