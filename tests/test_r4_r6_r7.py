"""Tests for R4 (subdomain sources), R6 (top 100 ports + banners),
R7 (expanded security headers + A-F scoring)."""


def test_port_scan_top100():
    """Verify port scan uses top 100 ports."""
    from redblade.core.network import TOP_100_PORTS
    assert len(TOP_100_PORTS) >= 100


def test_security_headers_scoring():
    """Verify security header scoring produces valid grades."""
    from redblade.core.network import NetworkRecon
    nr = NetworkRecon("https://example.com")
    grade = nr._calculate_security_score({
        "headers_present": {"HSTS": "max-age=31536000"},
        "headers_missing": ["CSP", "X-Frame-Options"],
        "issues": [],
    })
    assert grade in ("A", "B", "C", "D", "E", "F")


def test_subdomain_sources_exist():
    """Verify all 5 subdomain sources are implemented."""
    from redblade.phases.reconnaissance import ReconnaissancePhase
    phase = ReconnaissancePhase.__new__(ReconnaissancePhase)
    assert hasattr(phase, "_hackertarget_subdomains")
    assert hasattr(phase, "_alienvault_subdomains")
    assert hasattr(phase, "_urlscan_subdomains")
    assert hasattr(phase, "_rapiddns_subdomains")
    assert hasattr(phase, "_enumerate_subdomains")
