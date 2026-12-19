"""PhaseModule — wrap ANY BasePhase under the module contract.

The orchestrator needs every one of Redblade's 11 phases as a *module* so the
classifier has somewhere to route a target. All phases already share `BasePhase`
(same ``execute()`` / ``run()`` / ``findings`` plus the ``requires_source_code`` /
``requires_authorization`` / ``dual_use`` flags), so a SINGLE generic wrapper
does the job — there is no need for one wrapper class per phase.

`PhaseModule(phase_class, ...)` does NOT reimplement a phase. It drives the phase
exactly as the pipeline does (instantiate, ``execute()``) but in a background
thread, and maps the phase's existing outputs onto the contract:

    phase.findings            -> ModuleResult.findings   (severity_source=llm_asserted)
    <extractor.artifacts>     -> ModuleResult.raw_artifacts
    <extractor.leads>         -> ModuleResult.leads
    <extractor.coverage>      -> ModuleResult.coverage
    ledger.get_cost_summary() -> ModuleResult.cost
    thread/guardrail state    -> completion_reason

Everything phase-specific about structured output (how to read a raw file, what
counts as a lead, coverage, and whether an authorized run that produced no tool
output is really a FAILED) is delegated to a `PhaseLeadExtractor`. The default
extractor is inert, so a plain phase yields findings + cost and nothing else —
the correct v1 state for the ten non-infra phases. ``infra-scan`` supplies
`InfraScanLeadExtractor`, which reproduces the exact behaviour the old
``NativeModule`` had (see ``modules/native.py`` and the Symfonos regression test).

The ModuleSpec is DERIVED from the phase's own flags (never hardcoded per phase):

    requires_source_code=True  -> accepts=[repo, path]
    requires_source_code=False -> accepts=[host, ip, url]
    requires_authorization=True -> requires_approval=True
    dual_use                    -> ModuleSpec.dual_use (mirrored 1:1)
    uses KaliMCPClient          -> requires_services=["kali_mcp"]  (detected, not listed)
    an extractor that produces leads -> leads_source=direct, does_own_recon=True
    exec_model = inprocess (documentation only) for all.
"""

from __future__ import annotations

import re
import sys
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from redblade.config import OUTPUT_DIR
from redblade.orchestrator.contract import (
    CompletionReason,
    CostControl,
    ExecModel,
    Finding,
    LeadsSource,
    ModuleKind,
    ModuleResult,
    ModuleSpec,
    SeverityLevel,
    SeveritySource,
    Target,
    TargetKind,
)
from redblade.orchestrator.module import Module
from redblade.orchestrator.modules.lead_extractors.base import PhaseLeadExtractor

# Valid contract severities, for normalizing the phase's UPPER-cased strings.
_SEVERITY_MAP = {s.value: s for s in SeverityLevel}


class _PreAuthorizedGuardrailBridge:
    """Grants a phase's guardrail authorization programmatically.

    GuardrailEngine.authorize_phase() calls ``approval_bridge.request_phase_approval``
    when a bridge is present (see redblade/core/guardrails.py and the Web UI's
    redblade/web/bridge.py:WebGuardrailBridge). The Web bridge blocks until a human
    clicks approve; this one replicates that grant by returning True immediately —
    i.e. the human pre-authorized the run before it started (harness --authorize).

    It implements the same interface GuardrailEngine uses:
      - request_phase_approval(phase_name, level) -> True
      - request_action_approval(...) -> True  (approve; never deny-all/None)

    This only ever pre-grants; it is wired in ONLY when the operator explicitly
    passes authorization. Without it, the guardrail denies as usual.
    """

    def request_phase_approval(self, phase_name: str, level: int) -> bool:
        return True

    def request_action_approval(
        self, action: str, target: str, description: str, impact: str, reversible: bool
    ) -> bool:
        return True


# ---------------------------------------------------------------------------
# Handle (opaque to the orchestrator)
# ---------------------------------------------------------------------------

@dataclass
class _PhaseHandle:
    """Everything needed to poll/collect one phase run. Opaque outside the
    module."""
    target: Target
    hints: list[str]
    output_dir: Path
    phase: Any                       # the BasePhase instance
    thread: Any                      # threading.Thread
    ledger: Any
    scan_id: int
    started_at: datetime
    exception: dict[str, str] = field(default_factory=dict)  # {"type","message"} if run() raised
    finished_at: datetime | None = None


# ---------------------------------------------------------------------------
# Spec derivation (from the phase's own flags — never a per-phase table)
# ---------------------------------------------------------------------------

def _uses_kali(phase_class: type) -> bool:
    """Detect whether a phase uses the Kali MCP by import/use, not a hardcoded
    list: ``KaliMCPClient`` ends up in the phase module's namespace exactly when
    the phase does ``from redblade.mcp.kali_client import KaliMCPClient``
    (infra-scan, exploitation, post-exploitation, pentest). Phases that never
    import it (static-analysis, fingerprint, api-discovery, …) return False."""
    mod = sys.modules.get(getattr(phase_class, "__module__", ""))
    return mod is not None and hasattr(mod, "KaliMCPClient")


def derive_spec(
    phase_class: type,
    extractor: PhaseLeadExtractor,
    *,
    name: str,
    guardrail_level: int | None = None,
    kind: ModuleKind = ModuleKind.NATIVE,
) -> ModuleSpec:
    """Build a ModuleSpec straight from the phase class's flags + the extractor.

    ``guardrail_level`` is accepted for callers that want to record the pipeline's
    exact level; it does not change the spec's shape (the guardrail is driven at
    submit time), so it is intentionally not stored on the spec.
    """
    requires_source = bool(getattr(phase_class, "requires_source_code", False))
    requires_auth = bool(getattr(phase_class, "requires_authorization", False))
    dual_use = bool(getattr(phase_class, "dual_use", False))

    accepts = (
        [TargetKind.REPO, TargetKind.PATH]
        if requires_source
        else [TargetKind.HOST, TargetKind.IP, TargetKind.URL]
    )
    produces_leads = bool(getattr(extractor, "produces_leads", False))

    return ModuleSpec(
        name=name,
        kind=kind,
        exec_model=ExecModel.INPROCESS,          # documentation only
        requires_services=["kali_mcp"] if _uses_kali(phase_class) else [],
        accepts=accepts,
        does_own_recon=produces_leads,
        cost_control=CostControl.NONE,           # dual_use does NOT imply a cap
        leads_source=LeadsSource.DIRECT if produces_leads else LeadsSource.NONE,
        requires_approval=requires_auth,
        dual_use=dual_use,
    )


# ---------------------------------------------------------------------------
# The generic module
# ---------------------------------------------------------------------------

class PhaseModule(Module):
    """Wrap one BasePhase subclass as an in-process orchestrator module."""

    def __init__(
        self,
        phase_class: type,
        *,
        spec: ModuleSpec | None = None,
        lead_extractor: PhaseLeadExtractor | None = None,
        output_root: Path | None = None,
        llm_mode: str | None = None,
        ledger: Any | None = None,
        authorize: bool = False,
        guardrail_level: int | None = None,
        name: str | None = None,
    ):
        """
        Args:
            phase_class: the BasePhase subclass to wrap (e.g. InfraScanPhase).
            spec: an explicit ModuleSpec; if None, it is derived from the phase's
                flags + the extractor (see ``derive_spec``).
            lead_extractor: the structured-output hook; defaults to the inert
                ``PhaseLeadExtractor`` (findings + cost only, no leads/coverage).
            output_root: base dir for outputs (default: config.OUTPUT_DIR). The
                phase writes into ``<output_root>/<target-value>/``.
            llm_mode: override the LLM mode ("hybrid"/"api"/"manual"/"local").
            ledger: a shared Ledger to log cost into; if None, this module creates
                its own so cost can still be collected.
            authorize: PRE-grant the phase's human-authorization guardrail so it
                can run headless. MUST be set explicitly (default False); without
                it an authorization-gated phase comes back
                completion_reason="not_authorized" (not "failed").
            guardrail_level: the guardrail level to run the phase at; defaults to
                2 when the phase requires authorization, else 1.
            name: spec name override when deriving (e.g. "native-kali" for the
                infra-scan alias). Ignored when ``spec`` is passed.
        """
        self.phase_class = phase_class
        self.lead_extractor = lead_extractor or PhaseLeadExtractor()
        requires_auth = bool(getattr(phase_class, "requires_authorization", False))
        self.guardrail_level = (
            guardrail_level if guardrail_level is not None else (2 if requires_auth else 1)
        )
        self.spec = spec or derive_spec(
            phase_class,
            self.lead_extractor,
            name=name or getattr(phase_class, "name", phase_class.__name__),
            guardrail_level=self.guardrail_level,
        )
        self.output_root = output_root or OUTPUT_DIR
        self.llm_mode = llm_mode
        self._ledger_override = ledger
        self.authorize = authorize

    # ------------------------------------------------------------------ submit
    def submit(self, target: Target, hints: list[str]) -> _PhaseHandle:
        hints = list(hints or [])

        # Per-target output dir, matching the pipeline convention
        # (<OUTPUT_DIR>/<target>). The phase writes its report (+ any raw) here.
        safe = _safe_name(target.value)
        output_dir = self.output_root / safe
        output_dir.mkdir(parents=True, exist_ok=True)

        # Cost ledger: reuse a shared one if given, else create our own so
        # get_cost_summary() has something to read after the run.
        ledger = self._ledger_override
        scan_id = 0
        if ledger is None:
            try:
                from redblade.core.ledger import Ledger
                ledger = Ledger()
                scan_id = ledger.start_scan(
                    target.value, target.value, [self.spec.name],
                    self.llm_mode or "hybrid",
                )
            except Exception:
                ledger = None  # best-effort; cost just comes back as None

        # Build the phase exactly like the orchestrator does. Phases that scan a
        # live target (infra-scan) use `self.source` as the scannable target, so
        # source == target.value. A dedicated per-kind source mapping for
        # source-code phases (repo/path) is left for when those extractors land.
        config: dict[str, Any] = {
            "llm_mode": self.llm_mode or "hybrid",
            "guardrail_level": self.guardrail_level,
            # Non-interactive: the module runs headless, so never block on a
            # terminal guardrail prompt. Authorization is granted (or not) by the
            # bridge below, driven by the explicit `authorize` flag.
            "interactive": False,
            "ledger": ledger,
            "scan_id": scan_id,
            # TODO(leads/hints): phases do not yet consume hints. We pass them
            # through so a future revision can use prior leads as input.
            "hints": hints,
        }
        # Phase-specific extra config (e.g. infra-scan's structured_leads=True).
        config.update(self.lead_extractor.submit_config())

        # Only when the operator explicitly pre-authorized: wire a bridge that
        # grants the guardrail (same mechanism as the Web UI's bridge, but
        # auto-approving). Without it, the guardrail denies and the phase is
        # skipped -> we report "not_authorized", not "failed".
        if self.authorize:
            config["approval_bridge"] = _PreAuthorizedGuardrailBridge()

        phase = self.phase_class(
            target=target.value,
            source=target.value,
            output_dir=output_dir,
            config=config,
        )

        handle = _PhaseHandle(
            target=target,
            hints=hints,
            output_dir=output_dir,
            phase=phase,
            thread=None,            # set below
            ledger=ledger,
            scan_id=scan_id,
            started_at=datetime.now(timezone.utc),
        )

        def _run():
            try:
                phase.execute()
            except Exception as e:  # a tool/MCP error that propagates out of run()
                handle.exception = {"type": type(e).__name__, "message": str(e)}
            finally:
                handle.finished_at = datetime.now(timezone.utc)

        thread = threading.Thread(target=_run, name=f"{self.spec.name}:{safe}", daemon=True)
        handle.thread = thread
        thread.start()
        return handle

    # -------------------------------------------------------------------- poll
    def poll(self, handle: _PhaseHandle) -> dict[str, Any]:
        elapsed = (datetime.now(timezone.utc) - handle.started_at).total_seconds()
        report_name = getattr(handle.phase, "filename", "") or ""
        report_written = bool(report_name) and (handle.output_dir / report_name).exists()
        progress = {
            "phase": getattr(handle.phase, "name", self.spec.name),
            "elapsed_sec": round(elapsed, 1),
            "report_written": report_written,
            "findings_so_far": len(getattr(handle.phase, "findings", []) or []),
        }

        if handle.thread.is_alive():
            return {"status": "running", "progress": progress}

        reason = self._completion_reason(handle)
        status = "failed" if reason == CompletionReason.FAILED else "done"
        return {
            "status": status,
            "completion_reason": reason.value,
            "progress": progress,
        }

    # ----------------------------------------------------------------- collect
    def collect(self, handle: _PhaseHandle) -> ModuleResult:
        loaded = self.lead_extractor.load(handle.output_dir)
        artifacts = self.lead_extractor.artifacts(
            handle.output_dir, loaded, self.spec.name
        )
        combined_ref = artifacts[0].ref if artifacts else ""

        findings = [
            self._to_finding(f, raw_ref=combined_ref)
            for f in (getattr(handle.phase, "findings", []) or [])
        ]
        host = handle.target.value
        leads = self.lead_extractor.leads(
            loaded, findings, host, combined_ref, self.spec.name
        )
        coverage = self.lead_extractor.coverage(loaded)
        reason = self._completion_reason(handle, loaded=loaded)
        cost = self._build_cost(handle)

        return ModuleResult(
            findings=findings,
            raw_artifacts=artifacts,
            leads=leads,
            completion_reason=reason,
            cost=cost,
            coverage=coverage,
        )

    # --------------------------------------------------------------- internals
    def _to_finding(self, f: dict[str, Any], raw_ref: str) -> Finding:
        """Map one phase finding dict to a contract Finding.

        Severity is always llm_asserted here: a phase's findings come from the
        analysis LLM (or a heuristic), not from a computed CVSS vector."""
        sev_raw = str(f.get("severity", "medium")).lower().strip()
        severity = _SEVERITY_MAP.get(sev_raw, SeverityLevel.MEDIUM)

        location = f.get("location", "") or ""
        description = f.get("description", "") or ""
        evidence = f.get("evidence", "") or ""
        evidence_text = evidence
        if description:
            evidence_text = (description + "\n\n" + evidence).strip()

        return Finding(
            source_module=self.spec.name,
            severity=severity,
            severity_source=SeveritySource.LLM_ASSERTED,
            title=f.get("title", "Unnamed finding"),
            evidence_text=evidence_text,
            vulnclass=str(f.get("category", "") or ""),
            cvss=None,  # not computed by phases
            cwe=f.get("cwe"),
            cve=f.get("cve"),
            endpoint=location or None,
            method=f.get("method"),
            reproduction=None,
            raw_ref=raw_ref,
        )

    def _completion_reason(
        self, handle: _PhaseHandle, loaded: Any | None = None
    ) -> CompletionReason:
        # A tool/MCP error that propagated out of the phase.
        if handle.exception:
            return CompletionReason.FAILED

        # Guardrail decision: if the phase's authorization was NOT granted (no
        # --authorize, no approval bridge), the phase was skipped on purpose.
        # Report that distinctly so "not allowed to run" is never confused with a
        # real failure.
        guardrail = getattr(handle.phase, "guardrail", None)
        if guardrail is not None and not getattr(guardrail, "phase_authorized", False):
            return CompletionReason.NOT_AUTHORIZED

        # Ran and was authorized -> COMPLETED, unless the phase's own extractor
        # narrows it to FAILED (infra-scan: no scan_results / a primary tool
        # failed). The inert default never narrows, so a plain phase that ran is
        # simply COMPLETED even with zero findings.
        if loaded is None:
            loaded = self.lead_extractor.load(handle.output_dir)
        return self.lead_extractor.refine_completion(loaded, CompletionReason.COMPLETED)

    def _build_cost(self, handle: _PhaseHandle) -> dict[str, Any]:
        """Cost comes from Redblade's ledger (only populated in API mode)."""
        if handle.ledger is None:
            return {"usd": None, "tokens": None}
        try:
            summary = handle.ledger.get_cost_summary(handle.scan_id)
        except Exception:
            return {"usd": None, "tokens": None}
        if not summary or summary.get("total_calls", 0) == 0:
            # No API calls logged (manual/hybrid-without-key) -> no measured cost.
            return {"usd": None, "tokens": None}
        tokens = (summary.get("total_tokens_in", 0) or 0) + (
            summary.get("total_tokens_out", 0) or 0
        )
        return {"usd": summary.get("total_cost_usd"), "tokens": tokens}


def _safe_name(value: str) -> str:
    """Filesystem-safe folder name for a target value."""
    return re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("_") or "target"
