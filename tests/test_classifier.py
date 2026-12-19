"""Tests for the deterministic target classifier (routing framework, v1).

Synthetic fixtures only — NO network, NO LLM. Each test hands the classifier a
Target + pre-computed ReconSignals and asserts the branch(es), the ordered
phases, and the phase metadata (guardrail_level / dual_use) attached from the
registry.
"""

from __future__ import annotations

import pytest

contract = pytest.importorskip("redblade.orchestrator.contract")
classifier = pytest.importorskip("redblade.orchestrator.classifier")

Target = contract.Target
TargetKind = contract.TargetKind
ReconSignals = classifier.ReconSignals
classify = classifier.classify
SOURCE, WEB, INFRA, UNCLASSIFIED = (
    classifier.SOURCE, classifier.WEB, classifier.INFRA, classifier.UNCLASSIFIED,
)


def _phase_names(classification):
    return [p.name for p in classification.phases]


def _by_branch(results):
    return {c.branch: c for c in results}


# ---------------------------------------------------------------------------
# 1. repo / path → source
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("kind", [TargetKind.REPO, TargetKind.PATH])
def test_source_code_target(kind):
    res = classify(Target(kind=kind, value="/srv/app"), ReconSignals())
    assert len(res) == 1
    c = res[0]
    assert c.branch == SOURCE
    assert _phase_names(c) == ["endpoint-mapping", "static-analysis"]
    # metadata: both passive (gl=1), neither dual-use
    assert [p.guardrail_level for p in c.phases] == [1, 1]
    assert [p.dual_use for p in c.phases] == [False, False]


# ---------------------------------------------------------------------------
# 2. host with http + wordpress detected → web
# ---------------------------------------------------------------------------

def test_web_app_wordpress():
    recon = ReconSignals(
        ports=[{"port": 80, "service": "http"}],
        http_present=True,
        web_tech=["WordPress", "PHP"],
    )
    res = classify(Target(kind=TargetKind.HOST, value="app.example.com"), recon)
    branches = _by_branch(res)
    assert set(branches) == {WEB}
    web = branches[WEB]
    assert _phase_names(web) == [
        "fingerprint", "reconnaissance", "api-discovery",
        "threat-modeling", "pentest", "vuln-hunting",
    ]
    meta = {p.name: p for p in web.phases}
    assert meta["api-discovery"].guardrail_level == 2 and meta["api-discovery"].dual_use is False
    assert meta["pentest"].guardrail_level == 2 and meta["pentest"].dual_use is True
    assert meta["vuln-hunting"].dual_use is True
    assert "web_tech=WordPress, PHP" in web.hints


# ---------------------------------------------------------------------------
# 3. host with ssh + smb → infra
# ---------------------------------------------------------------------------

def test_infra_ssh_smb():
    recon = ReconSignals(ports=[
        {"port": 22, "service": "ssh"},
        {"port": 445, "service": "microsoft-ds"},
    ])
    res = classify(Target(kind=TargetKind.IP, value="192.168.1.10"), recon)
    branches = _by_branch(res)
    assert set(branches) == {INFRA}
    infra = branches[INFRA]
    assert _phase_names(infra) == [
        "fingerprint", "infra-scan", "exploitation", "post-exploitation",
    ]
    meta = {p.name: p for p in infra.phases}
    assert meta["infra-scan"].guardrail_level == 2 and meta["infra-scan"].dual_use is True
    assert meta["exploitation"].guardrail_level == 3 and meta["exploitation"].dual_use is True
    assert meta["post-exploitation"].guardrail_level == 3
    assert any("infra_ports=" in h for h in infra.hints)


# ---------------------------------------------------------------------------
# 4. host with http but no tech / no title → infra (http over the port)
# ---------------------------------------------------------------------------

def test_http_bare_server_is_infra():
    recon = ReconSignals(
        ports=[{"port": 80, "service": "http"}],
        http_present=True,
        web_tech=[],
        title=None,
    )
    res = classify(Target(kind=TargetKind.HOST, value="bare.example.com"), recon)
    branches = _by_branch(res)
    assert set(branches) == {INFRA}
    infra = branches[INFRA]
    assert _phase_names(infra) == [
        "fingerprint", "infra-scan", "exploitation", "post-exploitation",
    ]
    assert "server only" in infra.reason or "HTTP over the port" in infra.reason
    assert any("no app signal" in h for h in infra.hints)


def test_trivial_title_does_not_make_it_web():
    recon = ReconSignals(
        http_present=True,
        title="Apache2 Ubuntu Default Page: It works",
    )
    res = classify(Target(kind=TargetKind.HOST, value="default.example.com"), recon)
    assert set(_by_branch(res)) == {INFRA}


# ---------------------------------------------------------------------------
# 5. host with a web app AND smb → web AND infra (fingerprint once)
# ---------------------------------------------------------------------------

def test_web_app_plus_smb_returns_both():
    recon = ReconSignals(
        ports=[
            {"port": 443, "service": "https"},
            {"port": 445, "service": "microsoft-ds"},
        ],
        http_present=True,
        web_tech=["Django"],
    )
    res = classify(Target(kind=TargetKind.HOST, value="hybrid.example.com"), recon)
    branches = _by_branch(res)
    assert set(branches) == {WEB, INFRA}

    # fingerprint appears exactly ONCE across the returned set (kept in web,
    # dropped from infra), and web stays ahead of infra by branch priority.
    web_phases = _phase_names(branches[WEB])
    infra_phases = _phase_names(branches[INFRA])
    assert web_phases[0] == "fingerprint"
    assert "fingerprint" not in infra_phases
    assert infra_phases == ["infra-scan", "exploitation", "post-exploitation"]
    all_phases = web_phases + infra_phases
    assert all_phases.count("fingerprint") == 1


# ---------------------------------------------------------------------------
# 6. host with an unknown service → unclassified (not by elimination)
# ---------------------------------------------------------------------------

def test_unknown_service_is_unclassified():
    recon = ReconSignals(
        ports=[{"port": 12345, "service": "unknown"}],
        http_present=False,
    )
    res = classify(Target(kind=TargetKind.IP, value="10.0.0.5"), recon)
    assert len(res) == 1
    c = res[0]
    assert c.branch == UNCLASSIFIED
    assert c.phases == []
    # the unmatched service/port is carried as expediente detail
    assert any("12345" in h for h in c.hints)


def test_no_signals_is_unclassified():
    res = classify(Target(kind=TargetKind.HOST, value="silent.example.com"), ReconSignals())
    assert len(res) == 1 and res[0].branch == UNCLASSIFIED and res[0].phases == []


# ---------------------------------------------------------------------------
# Guard: a branch is dropped if its phases do not accept the target kind.
# ---------------------------------------------------------------------------

def test_guard_source_only_for_repo_path():
    # A repo target never routes to web/infra even if (hypothetically) HTTP
    # signals were present — source wins by kind, web/infra phases reject repo.
    recon = ReconSignals(http_present=True, web_tech=["WordPress"])
    res = classify(Target(kind=TargetKind.REPO, value="org/repo"), recon)
    branches = _by_branch(res)
    assert SOURCE in branches
    # web/infra phases accept host/ip/url, not repo → guard keeps them out.
    assert WEB not in branches and INFRA not in branches
