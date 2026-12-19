"""Deterministic target classifier (routing framework, v1 — NO LLM).

Given a `Target` plus pre-computed `ReconSignals`, decide which assessment
BRANCH(es) a target belongs to. A branch is an ORDERED list of phases (the 11
phases are a pipeline with dependencies, not independent units), so the output is
routing, not execution:

    source → [endpoint-mapping, static-analysis]
    web    → [fingerprint, reconnaissance, api-discovery, threat-modeling, pentest, vuln-hunting]
    infra  → [fingerprint, infra-scan, exploitation, post-exploitation]

This module ONLY routes and labels. It never calls the network (recon signals
arrive already computed), never gates (guardrail levels are attached as metadata,
not enforced here), and never runs a phase. A host can match more than one branch
(e.g. a real web app on a box that also exposes SMB) → both branches are returned,
with `fingerprint` kept once across the returned set.

Rules are POSITIVE matches, evaluated independently (order does not matter). A
target that matches no rule is `unclassified` — surfaced as expediente material,
NOT as a fallback bucket for leftover services when another branch did match.

────────────────────────────────────────────────────────────────────────────
DEFERRED (explicitly out of scope for v1 — do NOT implement here):
  * Calibrating the "real web app vs bare HTTP server" threshold. The v1
    app-signal (web_tech / non-trivial title / API spec) is deliberately simple;
    tuning it needs a varied corpus of real hosts. See `_has_app_signal`.
  * Wiring a Classification to the REAL execution of its phases (the scheduler /
    pipeline). classify() returns routing only.
  * The UI's per-group gate (approving a whole branch before it runs).
────────────────────────────────────────────────────────────────────────────
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from redblade.orchestrator.contract import Target, TargetKind

# ---------------------------------------------------------------------------
# Branches — each an ordered phase pipeline (phase names = pipeline keys).
# ---------------------------------------------------------------------------

SOURCE = "source"
WEB = "web"
INFRA = "infra"
UNCLASSIFIED = "unclassified"

BRANCHES: dict[str, list[str]] = {
    SOURCE: ["endpoint-mapping", "static-analysis"],
    WEB: ["fingerprint", "reconnaissance", "api-discovery", "threat-modeling", "pentest", "vuln-hunting"],
    INFRA: ["fingerprint", "infra-scan", "exploitation", "post-exploitation"],
}

# Stable priority for emitting multiple branches and for cross-branch dedup
# (fingerprint, shared by web+infra, is kept in the earlier branch).
_BRANCH_ORDER = [SOURCE, WEB, INFRA]


# ---------------------------------------------------------------------------
# Input: recon signals (pre-computed; this module never touches the network).
# ---------------------------------------------------------------------------

@dataclass
class ReconSignals:
    """Everything the classifier reads about a target, computed elsewhere.

    `ports` is a list of ``{"port": int, "service": str}`` (service as a tool
    like nmap labels it, e.g. "ssh", "microsoft-ds", "http"). The rest are flat
    booleans/strings so a caller can hand-build them in a test without a scan.
    """
    ports: list[dict] = field(default_factory=list)
    http_present: bool = False
    web_tech: list[str] = field(default_factory=list)   # detected frameworks/CMS/tech
    has_api_spec: bool = False                            # OpenAPI/Swagger found
    title: str | None = None                             # HTTP page <title>


# ---------------------------------------------------------------------------
# Output: a routing decision + attached phase metadata.
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PhaseRef:
    """A selected phase with the metadata the scheduler/UI will need. The
    classifier attaches it but does NOT act on it."""
    name: str
    guardrail_level: int    # 1 passive / 2 active / 3 destructive
    dual_use: bool


@dataclass
class Classification:
    """One routing decision: a branch and its ordered phases."""
    branch: str                       # source | web | infra | unclassified
    phases: list[PhaseRef]            # ordered; [] for unclassified
    reason: str
    hints: list[str] = field(default_factory=list)  # the recon that fired the rule(s)


# ---------------------------------------------------------------------------
# Signal helpers (pure, deterministic).
# ---------------------------------------------------------------------------

# Service names that mark an infrastructure box (file/remote/mail/transfer…).
_INFRA_SERVICES = {
    "smb", "microsoft-ds", "netbios-ssn", "netbios-ns",
    "ssh", "smtp", "smtps", "submission",
    "ftp", "ftp-data", "tftp",
    "telnet", "rdp", "ms-wbt-server",
    "rpcbind", "nfs", "ldap", "ldaps", "kerberos", "kerberos-sec",
}

# Database service names + the ports they usually sit on. A DB exposed anywhere
# is an infra signal even if nmap did not name the service.
_DB_SERVICES = {
    "mysql", "postgresql", "postgres", "ms-sql-s", "mssql", "oracle",
    "mongodb", "mongod", "redis", "couchdb", "cassandra", "memcached",
    "elasticsearch", "db2",
}
_DB_PORTS = {
    1433, 1521, 1830, 3306, 5432, 5984, 6379, 7000, 7001,
    9042, 9200, 11211, 27017, 27018, 50000,
}

# HTTP page titles that mean "default server page", NOT a real application.
_TRIVIAL_TITLES = {
    "", "welcome", "it works!", "apache2 ubuntu default page: it works",
    "apache2 debian default page: it works", "test page for the apache http server",
    "test page for the nginx http server on fedora", "nginx",
    "index of /", "400 bad request", "401 unauthorized", "403 forbidden",
    "404 not found", "home",
}


def _has_app_signal(recon: ReconSignals) -> bool:
    """Deterministic "is there a real web application here?" check.

    v1 heuristic (see DEFERRED note): any detected web tech/framework/CMS, OR an
    OpenAPI/Swagger spec, OR a non-trivial HTML title. Deliberately simple — the
    bare-server-vs-app threshold is NOT calibrated here."""
    if recon.web_tech:
        return True
    if recon.has_api_spec:
        return True
    return _is_nontrivial_title(recon.title)


def _is_nontrivial_title(title: str | None) -> bool:
    if title is None:
        return False
    t = title.strip().lower()
    return bool(t) and t not in _TRIVIAL_TITLES


def _infra_ports(recon: ReconSignals) -> list[dict]:
    """The port entries that look like an infrastructure/DB service."""
    hits: list[dict] = []
    for p in recon.ports or []:
        svc = str(p.get("service", "") or "").strip().lower()
        try:
            port = int(p.get("port")) if p.get("port") is not None else None
        except (TypeError, ValueError):
            port = None
        if svc in _INFRA_SERVICES or svc in _DB_SERVICES or (port is not None and port in _DB_PORTS):
            hits.append(p)
    return hits


def _fmt_ports(ports: list[dict]) -> str:
    out = []
    for p in ports:
        port = p.get("port")
        svc = p.get("service") or "?"
        out.append(f"{port}/{svc}" if port is not None else str(svc))
    return ", ".join(out)


# ---------------------------------------------------------------------------
# Rules — positive matches. `when` is a deterministic predicate.
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ClassifierRule:
    name: str
    select_branch: str                              # source | web | infra
    reason: str
    when: Callable[[Target, ReconSignals], bool]


def _is_source(target: Target, recon: ReconSignals) -> bool:
    return target.kind in (TargetKind.REPO, TargetKind.PATH)


def _is_web_app(target: Target, recon: ReconSignals) -> bool:
    return bool(recon.http_present) and _has_app_signal(recon)


def _is_infra_service(target: Target, recon: ReconSignals) -> bool:
    return bool(_infra_ports(recon))


def _is_http_bare(target: Target, recon: ReconSignals) -> bool:
    return bool(recon.http_present) and not _has_app_signal(recon)


RULES: list[ClassifierRule] = [
    ClassifierRule(
        "source-code", SOURCE,
        "target is a repository or local path (requires_source_code)",
        _is_source,
    ),
    ClassifierRule(
        "web-app", WEB,
        "HTTP/HTTPS present with an application signal (web tech / non-trivial title / API spec)",
        _is_web_app,
    ),
    ClassifierRule(
        "infra-service", INFRA,
        "an infrastructure service is exposed (smb/ssh/smtp/ftp/db ports)",
        _is_infra_service,
    ),
    ClassifierRule(
        "http-bare", INFRA,
        "HTTP/HTTPS present without an application signal (server only) — HTTP over the port",
        _is_http_bare,
    ),
]


# ---------------------------------------------------------------------------
# Phase metadata, pulled from the existing registry (derive_spec) + PHASES.
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class _PhaseMeta:
    guardrail_level: int
    dual_use: bool
    accepts: tuple[str, ...]


def _phase_metadata() -> dict[str, _PhaseMeta]:
    """`{phase_name: _PhaseMeta}` derived from the registry's ModuleSpecs
    (dual_use, accepts) plus PHASES (guardrail_level, which is not on the spec).

    Falls back to PHASES-only derivation for any phase whose class fails to
    import, so classification never breaks because one phase could not load."""
    from redblade.config import PHASES

    specs: dict = {}
    try:
        from redblade.orchestrator.modules.registry import build_phase_modules
        specs = {name: mod.spec for name, mod in build_phase_modules().items()}
    except Exception:
        specs = {}

    meta: dict[str, _PhaseMeta] = {}
    for name, cfg in PHASES.items():
        spec = specs.get(name)
        if spec is not None:
            dual_use = bool(spec.dual_use)
            accepts = tuple(k.value for k in spec.accepts)
        else:
            dual_use = bool(cfg.get("dual_use", False))
            accepts = ("repo", "path") if cfg.get("requires_source_code") else ("host", "ip", "url")
        meta[name] = _PhaseMeta(
            guardrail_level=int(cfg.get("guardrail_level", 1)),
            dual_use=dual_use,
            accepts=accepts,
        )
    return meta


def _branch_accepts_kind(branch: str, kind: TargetKind, meta: dict[str, _PhaseMeta]) -> bool:
    """Guard: a branch is only selectable if EVERY one of its phases accepts the
    target kind. A phase missing from `meta` is treated as not-accepting (safe)."""
    for pname in BRANCHES[branch]:
        pm = meta.get(pname)
        if pm is None or kind.value not in pm.accepts:
            return False
    return True


# ---------------------------------------------------------------------------
# Hints — the recon that fired a branch (additive; phases redo their own recon,
# so this is expediente material, NOT scope).
# ---------------------------------------------------------------------------

def _hints_for_branch(branch: str, target: Target, recon: ReconSignals) -> list[str]:
    hints: list[str] = []
    if branch == SOURCE:
        hints.append(f"target.kind={target.kind.value}")
    elif branch == WEB:
        if recon.web_tech:
            hints.append("web_tech=" + ", ".join(recon.web_tech))
        if recon.has_api_spec:
            hints.append("api_spec=present")
        if _is_nontrivial_title(recon.title):
            hints.append(f"title={recon.title!r}")
    elif branch == INFRA:
        infra = _infra_ports(recon)
        if infra:
            hints.append("infra_ports=" + _fmt_ports(infra))
        if recon.http_present and not _has_app_signal(recon):
            hints.append("http_present=true (no app signal)")
    return hints


# ---------------------------------------------------------------------------
# Public entry point.
# ---------------------------------------------------------------------------

def classify(target: Target, recon: ReconSignals | None = None) -> list[Classification]:
    """Route `target` to one or more branches using the v1 rules.

    Returns a list of `Classification`. A host can match several branches → all
    are returned (with `fingerprint` kept once across the set). A target that
    matches no rule returns a single `unclassified` Classification carrying the
    unmatched service/port detail as expediente material.
    """
    recon = recon or ReconSignals()
    meta = _phase_metadata()

    # Which branches fired, with the reason(s) each rule gave.
    reasons_by_branch: dict[str, list[str]] = {}
    for rule in RULES:
        if rule.when(target, recon):
            reasons_by_branch.setdefault(rule.select_branch, [])
            if rule.reason not in reasons_by_branch[rule.select_branch]:
                reasons_by_branch[rule.select_branch].append(rule.reason)

    classifications: list[Classification] = []
    seen_phases: set[str] = set()  # cross-branch dedup (fingerprint once)

    for branch in _BRANCH_ORDER:
        if branch not in reasons_by_branch:
            continue
        # Guard: skip a branch whose phases do not accept this target kind.
        if not _branch_accepts_kind(branch, target.kind, meta):
            continue

        phases: list[PhaseRef] = []
        for pname in BRANCHES[branch]:
            if pname in seen_phases:
                continue  # already emitted in an earlier branch (e.g. fingerprint)
            seen_phases.add(pname)
            pm = meta.get(pname)
            if pm is None:
                continue
            phases.append(PhaseRef(name=pname, guardrail_level=pm.guardrail_level, dual_use=pm.dual_use))

        classifications.append(Classification(
            branch=branch,
            phases=phases,
            reason="; ".join(reasons_by_branch[branch]),
            hints=_hints_for_branch(branch, target, recon),
        ))

    if not classifications:
        return [_unclassified(target, recon)]
    return classifications


def _unclassified(target: Target, recon: ReconSignals) -> Classification:
    """No rule matched → expediente material, not a fallback bucket. Carries the
    observed service/port detail so the target is not silently dropped."""
    detail_parts: list[str] = []
    if recon.ports:
        detail_parts.append("ports=" + _fmt_ports(recon.ports))
    if recon.http_present:
        detail_parts.append("http_present=true")
    if _is_nontrivial_title(recon.title):
        detail_parts.append(f"title={recon.title!r}")
    detail = "; ".join(detail_parts) if detail_parts else f"target.kind={target.kind.value}, no recon signals"
    return Classification(
        branch=UNCLASSIFIED,
        phases=[],
        reason="no classifier rule matched",
        hints=[detail],
    )
