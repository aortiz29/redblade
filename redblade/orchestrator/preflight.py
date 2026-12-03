"""Preflight service checks for a modular job.

The engine and Web UI must ALWAYS boot, with or without Kali — nothing here is
imported at boot, and boot must never depend on a module's services. Instead, a
job that is about to run a set of modules calls `preflight(enabled_modules)`
first: it gathers the `requires_services` of only the ENABLED modules, dedups
them, and verifies each. A job that doesn't enable the native module never checks
Kali.

Returns a `PreflightResult` (truthy when ok) rather than raising, so the caller
decides what to do (refuse THIS job, surface the error to the UI, etc.).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

import httpx

from redblade.config import KALI_MCP_HOST, KALI_MCP_PORT
from redblade.orchestrator.module import Module


@dataclass
class ServiceCheck:
    service: str
    ok: bool
    detail: str


@dataclass
class PreflightResult:
    ok: bool
    checks: list[ServiceCheck] = field(default_factory=list)
    error: str = ""

    def __bool__(self) -> bool:
        return self.ok


# How long to wait for a health endpoint before calling a service down.
_HEALTH_TIMEOUT_SEC = 5


def _check_kali_mcp() -> ServiceCheck:
    """Verify the Kali MCP server is reachable via its /health endpoint.

    Host/port come from the .env-backed config (KALI_MCP_HOST / KALI_MCP_PORT),
    never hardcoded.
    """
    host = (KALI_MCP_HOST or "").strip()
    port = KALI_MCP_PORT
    if not host:
        return ServiceCheck(
            service="kali_mcp",
            ok=False,
            detail=(
                "KALI_MCP_HOST is not set in .env — the native-kali module needs "
                "the Kali MCP server. Set KALI_MCP_HOST/KALI_MCP_PORT or disable "
                "the module for this job."
            ),
        )
    url = f"http://{host}:{port}/health"
    try:
        with httpx.Client(timeout=_HEALTH_TIMEOUT_SEC) as client:
            resp = client.get(url)
        if resp.status_code == 200:
            return ServiceCheck("kali_mcp", True, f"reachable at {url}")
        return ServiceCheck(
            "kali_mcp", False,
            f"módulo native-kali activo pero MCP de Kali respondió "
            f"HTTP {resp.status_code} en {url} — revisá el servidor MCP.",
        )
    except Exception as e:
        return ServiceCheck(
            "kali_mcp", False,
            f"módulo native-kali activo pero MCP de Kali inalcanzable en {url} "
            f"— levantalo o desactivá el módulo ({type(e).__name__}: {e}).",
        )


# Registry of service -> checker. New modules that need a new service register
# their checker here (keyed by the string they put in spec.requires_services).
_SERVICE_CHECKERS = {
    "kali_mcp": _check_kali_mcp,
}


def preflight(enabled_modules: Iterable[Module]) -> PreflightResult:
    """Check every service required by the ENABLED modules for this job.

    Args:
        enabled_modules: the Module instances this job will actually run.

    Returns:
        PreflightResult(ok=True) if all required services pass (or none are
        required). Otherwise ok=False with a clear, per-service error.
    """
    # Union of required services across only the enabled modules (deduped,
    # order preserved for stable reporting).
    required: list[str] = []
    for module in enabled_modules:
        for svc in getattr(module.spec, "requires_services", []) or []:
            if svc not in required:
                required.append(svc)

    if not required:
        return PreflightResult(ok=True, checks=[], error="")

    checks: list[ServiceCheck] = []
    for svc in required:
        checker = _SERVICE_CHECKERS.get(svc)
        if checker is None:
            # Unknown service requirement — fail loudly rather than silently
            # letting the job run without a check it asked for.
            checks.append(ServiceCheck(
                svc, False,
                f"no hay verificador de preflight para el servicio '{svc}' "
                f"(requerido por un módulo activo).",
            ))
            continue
        checks.append(checker())

    failed = [c for c in checks if not c.ok]
    if failed:
        error = " | ".join(f"[{c.service}] {c.detail}" for c in failed)
        return PreflightResult(ok=False, checks=checks, error=error)
    return PreflightResult(ok=True, checks=checks, error="")
