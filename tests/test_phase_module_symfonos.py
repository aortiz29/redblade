"""Symfonos regression gate for the PhaseModule refactor.

This is the permanent acceptance test for generalizing the infra-scan module into
a generic `PhaseModule` + pluggable `InfraScanLeadExtractor`. It is DETERMINISTIC
and NETWORK-FREE: it feeds the *recorded* validated Symfonos scan output
(tests/fixtures/symfonos/09-infra-scan-raw.json + findings.json) through the new
code and asserts the ModuleResult is byte-identical to the validated baseline —

    completion_reason = completed
    9 findings (severities as recorded), severity_source = llm_asserted
    exactly 2 leads:
        unknown-version   @ 192.168.100.21:25      ('Postfix smtpd' no precise version)
        nuclei-exposure   @ .../manual/style/build.properties  (build-properties)
    coverage = {ports_open:5, ports_closed_or_filtered:0, nuclei_structured_hits:28,
                structured_output_present:True, nuclei_template_errors:None,
                nuclei_version:None}
    source_module = "native-kali" on every finding/lead

If this test changes, the refactor regressed something. The live run against
Symfonos (192.168.100.21, --authorize, Kali MCP up) stays a separate manual
smoke; it is NOT this gate.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

# The refactor's logic needs the contract + config (dotenv); skip cleanly on an
# environment where the package deps / Python version are not available.
modules = pytest.importorskip("redblade.orchestrator.modules")
contract = pytest.importorskip("redblade.orchestrator.contract")

PhaseModule = modules.PhaseModule
InfraScanLeadExtractor = modules.InfraScanLeadExtractor
derive_spec = modules.derive_spec
CompletionReason = contract.CompletionReason

FIXTURES = Path(__file__).parent / "fixtures" / "symfonos"
RAW_JSON = "09-infra-scan-raw.json"
HOST = "192.168.100.21"
NATIVE_KALI = "native-kali"


def _native_kali_spec():
    """The infra-scan spec under its historical name, built via the generic
    derivation (same as registry / NativeModule)."""
    C = contract
    return C.ModuleSpec(
        name=NATIVE_KALI,
        kind=C.ModuleKind.NATIVE,
        exec_model=C.ExecModel.INPROCESS,
        requires_services=["kali_mcp"],
        accepts=[C.TargetKind.HOST, C.TargetKind.IP, C.TargetKind.URL],
        does_own_recon=True,
        cost_control=C.CostControl.NONE,
        leads_source=C.LeadsSource.DIRECT,
        requires_approval=True,
        dual_use=True,
    )


def _run_collect(tmp_path: Path):
    """Drive PhaseModule.collect over the recorded raw + findings, with a stub
    phase (authorized, no exception). Returns the ModuleResult."""
    out_dir = tmp_path / HOST
    out_dir.mkdir(parents=True, exist_ok=True)
    # Place the recorded raw where the extractor reads it.
    (out_dir / RAW_JSON).write_text(
        (FIXTURES / RAW_JSON).read_text(encoding="utf-8"), encoding="utf-8"
    )
    findings = json.loads((FIXTURES / "findings.json").read_text(encoding="utf-8"))

    phase = SimpleNamespace(
        findings=findings,
        guardrail=SimpleNamespace(phase_authorized=True),
        name="infra-scan",
        filename="09-infra-scan.md",
    )
    handle = SimpleNamespace(
        target=SimpleNamespace(value=HOST),
        hints=[],
        output_dir=out_dir,
        phase=phase,
        thread=SimpleNamespace(is_alive=lambda: False),
        ledger=None,
        scan_id=0,
        exception={},
    )
    module = PhaseModule(
        object,  # phase_class unused on the collect path
        spec=_native_kali_spec(),
        lead_extractor=InfraScanLeadExtractor(),
    )
    return module.collect(handle)


def test_symfonos_completion_and_findings(tmp_path):
    res = _run_collect(tmp_path)
    assert res.completion_reason == CompletionReason.COMPLETED
    assert len(res.findings) == 9
    assert [f.severity.value for f in res.findings] == [
        "medium", "high", "high", "high", "high", "medium", "low", "high", "high",
    ]
    assert all(f.severity_source.value == "llm_asserted" for f in res.findings)
    assert all(f.source_module == NATIVE_KALI for f in res.findings)


def test_symfonos_exactly_two_clean_leads(tmp_path):
    res = _run_collect(tmp_path)
    got = sorted((l.why_flagged, l.where) for l in res.leads)
    assert got == [
        ("nuclei-exposure", f"http://{HOST}/manual/style/build.properties"),
        ("unknown-version", f"{HOST}:25"),
    ]
    assert all(l.source_module == NATIVE_KALI for l in res.leads)
    # The Postfix:25 lead must survive even though :25 has findings (orthogonal
    # nmap-ambiguity concern), and the exposure lead must name Postfix / the file.
    by_rule = {l.why_flagged: l for l in res.leads}
    assert "Postfix" in by_rule["unknown-version"].what
    assert "build-properties" in by_rule["nuclei-exposure"].what


def test_symfonos_coverage(tmp_path):
    res = _run_collect(tmp_path)
    assert res.coverage == {
        "ports_open": 5,
        "ports_closed_or_filtered": 0,
        "nuclei_structured_hits": 28,
        "structured_output_present": True,
        "nuclei_template_errors": None,
        "nuclei_version": None,
    }


def test_symfonos_artifacts(tmp_path):
    res = _run_collect(tmp_path)
    refs = [a.ref for a in res.raw_artifacts]
    assert refs[0] == f"{NATIVE_KALI}:infra-scan-raw"
    # One combined artifact + one per recorded tool (nuclei, nmap, nmap_xml, nuclei_jsonl).
    assert set(refs) == {
        f"{NATIVE_KALI}:infra-scan-raw",
        f"{NATIVE_KALI}:nuclei",
        f"{NATIVE_KALI}:nmap",
        f"{NATIVE_KALI}:nmap_xml",
        f"{NATIVE_KALI}:nuclei_jsonl",
    }


def test_native_module_is_phase_module(tmp_path):
    """The back-compat alias must be a PhaseModule carrying the native-kali spec
    with the kali_mcp service requirement preserved."""
    native = pytest.importorskip("redblade.orchestrator.modules.native")
    NativeModule = native.NativeModule
    mod = NativeModule()
    assert isinstance(mod, PhaseModule)
    assert mod.spec.name == NATIVE_KALI
    assert mod.spec.requires_services == ["kali_mcp"]
    assert isinstance(mod.lead_extractor, InfraScanLeadExtractor)


# ---------------------------------------------------------------------------
# Spec derivation across all 11 phases (from the phases' own flags).
# ---------------------------------------------------------------------------

# (phase_name, accepts, requires_approval, dual_use, requires_services, leads_source)
_EXPECTED_SPECS = {
    "endpoint-mapping":  (["repo", "path"],       False, False, [],           "none"),
    "static-analysis":   (["repo", "path"],       False, False, [],           "none"),
    "fingerprint":       (["host", "ip", "url"],  False, False, [],           "none"),
    "reconnaissance":    (["host", "ip", "url"],  False, False, [],           "none"),
    "api-discovery":     (["host", "ip", "url"],  True,  False, [],           "none"),
    "threat-modeling":   (["host", "ip", "url"],  False, False, [],           "none"),
    "pentest":           (["host", "ip", "url"],  True,  True,  ["kali_mcp"], "none"),
    "vuln-hunting":      (["host", "ip", "url"],  True,  True,  [],           "none"),
    "infra-scan":        (["host", "ip", "url"],  True,  True,  ["kali_mcp"], "direct"),
    "exploitation":      (["host", "ip", "url"],  True,  True,  ["kali_mcp"], "none"),
    "post-exploitation": (["host", "ip", "url"],  True,  True,  ["kali_mcp"], "none"),
}


def test_derived_spec_table():
    """build_phase_modules derives each phase's spec straight from its flags.
    Phases that fail to import (optional deps) are skipped, not failed."""
    skipped = []
    mods = modules.build_phase_modules(on_skip=lambda n, e: skipped.append(n))
    assert mods, "no phase modules built"

    for phase_name, (accepts, appr, dual, svcs, leads_src) in _EXPECTED_SPECS.items():
        if phase_name in skipped or phase_name not in mods:
            continue
        spec = mods[phase_name].spec
        # infra-scan carries the native-kali name; the rest keep their phase name.
        expected_name = NATIVE_KALI if phase_name == "infra-scan" else phase_name
        assert spec.name == expected_name, phase_name
        assert [k.value for k in spec.accepts] == accepts, phase_name
        assert spec.requires_approval is appr, phase_name
        assert spec.dual_use is dual, phase_name
        assert spec.requires_services == svcs, phase_name
        assert spec.leads_source.value == leads_src, phase_name
        assert spec.cost_control.value == "none", phase_name
        assert spec.exec_model.value == "inprocess", phase_name

    # infra-scan must always be present and routable.
    assert "infra-scan" in mods and mods["infra-scan"].spec.name == NATIVE_KALI
