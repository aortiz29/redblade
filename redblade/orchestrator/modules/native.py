"""NativeModule — the existing infra-scan, wrapped under the module contract.

This does NOT reimplement scanning. It drives the real `InfraScanPhase`
(`redblade/phases/infra_scan.py`) exactly as the pipeline does — instantiate,
`execute()` — but in a background thread, and then maps the phase's existing
outputs onto the modular contract:

    phase.findings            -> ModuleResult.findings   (severity_source=llm_asserted)
    09-infra-scan-raw.json    -> ModuleResult.raw_artifacts (verbatim tool stdout)
    deterministic heuristics  -> ModuleResult.leads       (NEW channel, v1)
    ledger.get_cost_summary() -> ModuleResult.cost
    thread/scan state         -> completion_reason

The scan logic itself (form -> guardrail -> Kali MCP -> LLM analysis -> findings)
is untouched; this module is a thin adapter around it.
"""

from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from redblade.config import OUTPUT_DIR
from redblade.orchestrator.contract import (
    Artifact,
    CompletionReason,
    CostControl,
    ExecModel,
    Finding,
    Lead,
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

# Raw-output filename the infra-scan phase writes (verbatim scan_results).
RAW_JSON_NAME = "09-infra-scan-raw.json"


class _PreAuthorizedGuardrailBridge:
    """Grants a phase's guardrail authorization programmatically.

    GuardrailEngine.authorize_phase() calls `approval_bridge.request_phase_approval`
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

# Valid contract severities, for normalizing the phase's UPPER-cased strings.
_SEVERITY_MAP = {s.value: s for s in SeverityLevel}


# ---------------------------------------------------------------------------
# Handle (opaque to the orchestrator)
# ---------------------------------------------------------------------------

@dataclass
class _NativeHandle:
    """Everything needed to poll/collect one native-kali run. Opaque outside
    this module."""
    target: Target
    hints: list[str]
    output_dir: Path
    phase: Any                       # the InfraScanPhase instance
    thread: threading.Thread
    ledger: Any
    scan_id: int
    started_at: datetime
    exception: dict[str, str] = field(default_factory=dict)  # {"type","message"} if run() raised
    finished_at: datetime | None = None


class NativeModule(Module):
    """Wraps Redblade's own infra-scan as an in-process module."""

    spec = ModuleSpec(
        name="native-kali",
        kind=ModuleKind.NATIVE,
        exec_model=ExecModel.INPROCESS,          # documentation only
        requires_services=["kali_mcp"],
        accepts=[TargetKind.HOST, TargetKind.IP, TargetKind.URL],
        does_own_recon=True,
        cost_control=CostControl.NONE,
        leads_source=LeadsSource.DIRECT,
        requires_approval=False,
    )

    def __init__(
        self,
        output_root: Path | None = None,
        llm_mode: str | None = None,
        ledger: Any | None = None,
        authorize: bool = False,
    ):
        """
        Args:
            output_root: base dir for scan outputs (default: config.OUTPUT_DIR).
                The phase writes into `<output_root>/<target-value>/`.
            llm_mode: override the LLM mode ("hybrid"/"api"/"manual"/"local").
                Defaults to the phase/orchestrator default ("hybrid").
            ledger: a shared Ledger to log cost into. If None, this module
                creates its own so cost can still be collected.
            authorize: PRE-grant the infra-scan's Level-2 guardrail so it can run
                headless. MUST be set explicitly by the operator (default False);
                it is never on by default, because the guardrail exists on purpose.
                Without it the phase is gated and the run comes back
                completion_reason="not_authorized" (not "failed").
        """
        self.output_root = output_root or OUTPUT_DIR
        self.llm_mode = llm_mode
        self._ledger_override = ledger
        self.authorize = authorize

    # ------------------------------------------------------------------ submit
    def submit(self, target: Target, hints: list[str]) -> _NativeHandle:
        from redblade.phases.infra_scan import InfraScanPhase

        hints = list(hints or [])

        # Per-target output dir, matching the pipeline convention
        # (<OUTPUT_DIR>/<target>). The phase writes its raw JSON + report here.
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

        # Build the phase exactly like the orchestrator does. infra_scan uses
        # `self.source` as the scannable target, so source == target.value.
        config: dict[str, Any] = {
            "llm_mode": self.llm_mode or "hybrid",
            "guardrail_level": 2,
            # Non-interactive: the module runs headless, so never block on a
            # terminal guardrail prompt. requires_approval=False in the spec.
            "interactive": False,
            "ledger": ledger,
            "scan_id": scan_id,
            # TODO(leads/hints): infra_scan does not yet consume hints. We pass
            # them through so a future revision can use prior leads as input.
            "hints": hints,
        }
        # Only when the operator explicitly pre-authorized: wire a bridge that
        # grants the Level-2 guardrail (same mechanism as the Web UI's bridge,
        # but auto-approving). Without it, the guardrail denies and the phase is
        # skipped -> we report "not_authorized", not "failed".
        if self.authorize:
            config["approval_bridge"] = _PreAuthorizedGuardrailBridge()
        phase = InfraScanPhase(
            target=target.value,
            source=target.value,
            output_dir=output_dir,
            config=config,
        )

        handle = _NativeHandle(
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

        thread = threading.Thread(target=_run, name=f"native-kali:{safe}", daemon=True)
        handle.thread = thread
        thread.start()
        return handle

    # -------------------------------------------------------------------- poll
    def poll(self, handle: _NativeHandle) -> dict[str, Any]:
        elapsed = (datetime.now(timezone.utc) - handle.started_at).total_seconds()
        raw_exists = (handle.output_dir / RAW_JSON_NAME).exists()
        progress = {
            "phase": "infra-scan",
            "elapsed_sec": round(elapsed, 1),
            "raw_written": raw_exists,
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
    def collect(self, handle: _NativeHandle) -> ModuleResult:
        scan_results = self._load_scan_results(handle)
        artifacts = self._build_artifacts(handle, scan_results)
        combined_ref = artifacts[0].ref if artifacts else ""

        findings = [
            self._to_finding(f, raw_ref=combined_ref)
            for f in (getattr(handle.phase, "findings", []) or [])
        ]
        leads = self._build_leads(scan_results, combined_ref)
        reason = self._completion_reason(handle, scan_results=scan_results)
        cost = self._build_cost(handle)

        return ModuleResult(
            findings=findings,
            raw_artifacts=artifacts,
            leads=leads,
            completion_reason=reason,
            cost=cost,
        )

    # --------------------------------------------------------------- internals
    def _load_scan_results(self, handle: _NativeHandle) -> dict[str, Any]:
        raw_path = handle.output_dir / RAW_JSON_NAME
        if not raw_path.exists():
            return {}
        try:
            data = json.loads(raw_path.read_text(encoding="utf-8"))
            return data.get("scan_results", {}) or {}
        except Exception:
            return {}

    def _build_artifacts(
        self, handle: _NativeHandle, scan_results: dict[str, Any]
    ) -> list[Artifact]:
        """One combined Artifact (the verbatim 09-infra-scan-raw.json) plus one
        per tool, each pointing at the raw stdout saved on disk."""
        artifacts: list[Artifact] = []
        raw_path = handle.output_dir / RAW_JSON_NAME

        # Combined raw file — the canonical evidence the phase already wrote.
        artifacts.append(Artifact(
            ref="native-kali:infra-scan-raw",
            path=str(raw_path) if raw_path.exists() else None,
            tool="infra-scan",
            description="Verbatim scan_results for all infra-scan tools (as written by the phase).",
            media_type="application/json",
        ))

        # Per-tool verbatim stdout, written out so each has its own ref/path.
        raw_dir = handle.output_dir / "native-kali" / "raw"
        for tool, result in scan_results.items():
            if not isinstance(result, dict):
                continue
            output = result.get("output", "") or ""
            tool_path: str | None = None
            try:
                raw_dir.mkdir(parents=True, exist_ok=True)
                p = raw_dir / f"{tool}.txt"
                p.write_text(output, encoding="utf-8")  # verbatim, no normalization
                tool_path = str(p)
            except Exception:
                tool_path = None
            artifacts.append(Artifact(
                ref=f"native-kali:{tool}",
                path=tool_path,
                tool=tool,
                description=f"Verbatim stdout from {tool}.",
                content=output if tool_path is None else None,
                media_type="text/plain",
            ))
        return artifacts

    def _to_finding(self, f: dict[str, Any], raw_ref: str) -> Finding:
        """Map one infra-scan finding dict to a contract Finding.

        Severity is always llm_asserted here: the infra-scan's findings come from
        the analysis LLM reading nuclei+nmap output, not from a computed CVSS.
        """
        sev_raw = str(f.get("severity", "medium")).lower().strip()
        severity = _SEVERITY_MAP.get(sev_raw, SeverityLevel.MEDIUM)

        # location (host:port / host) is the closest thing infra findings have to
        # an endpoint; fold description into evidence so nothing is lost.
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
            # infra-scan findings have no structured vulnclass; pass through
            # category/cwe/cve when the LLM happened to include them.
            vulnclass=str(f.get("category", "") or ""),
            cvss=None,  # not computed by infra-scan
            cwe=f.get("cwe"),
            cve=f.get("cve"),
            endpoint=location or None,
            method=f.get("method"),
            reproduction=None,
            raw_ref=raw_ref,
        )

    # ---- leads (v1, deterministic) -----------------------------------------
    #
    # TODO(leads-v1): this whole section is the first, deliberately small cut of
    # the expediente channel. Known limitations to iterate on:
    #   * Port/service rules use a tiny hard-coded well-known map, not nmap-services.
    #   * nmap/nuclei parsing assumes default text output; -oX/JSON would be robust.
    #   * No dedup against confirmed findings (a lead may echo a real finding).
    #   * No severity/confidence on leads yet; no hints wiring back into the scan.

    # Minimal well-known ports per service name (lowercased nmap service field).
    _WELL_KNOWN: dict[str, set[int]] = {
        "http": {80, 8080, 8000, 8008, 8888},
        "https": {443, 8443},
        "ssh": {22},
        "ftp": {21},
        "ftp-data": {20},
        "smtp": {25, 587, 465},
        "domain": {53},
        "dns": {53},
        "mysql": {3306},
        "postgresql": {5432},
        "ms-sql-s": {1433},
        "rdp": {3389},
        "ms-wbt-server": {3389},
        "microsoft-ds": {445},
        "netbios-ssn": {139},
        "telnet": {23},
        "redis": {6379},
        "mongodb": {27017},
        "pop3": {110, 995},
        "imap": {143, 993},
        "snmp": {161},
        "ldap": {389, 636},
        "vnc": {5900, 5901},
    }
    _UNIDENTIFIED = {"", "unknown", "tcpwrapped", "unknown?"}

    _NMAP_PORT_RE = re.compile(
        r"^(\d{1,5})/(tcp|udp)\s+(\w+)\s+(\S+)(?:\s+(.*))?$"
    )
    # nuclei default text line: [tid] [proto] [severity] url ...
    _NUCLEI_RE = re.compile(
        r"\[([^\]]+)\]\s*\[([^\]]+)\]\s*\[([^\]]+)\]\s*(\S+)"
    )

    def _build_leads(self, scan_results: dict[str, Any], raw_ref: str) -> list[Lead]:
        leads: list[Lead] = []
        nmap_out = (scan_results.get("nmap", {}) or {}).get("output", "") or ""
        nuclei_out = (scan_results.get("nuclei", {}) or {}).get("output", "") or ""

        leads.extend(self._leads_from_nmap(nmap_out, raw_ref))
        leads.extend(self._leads_from_nuclei(nuclei_out, raw_ref))
        return leads

    def _leads_from_nmap(self, nmap_out: str, raw_ref: str) -> list[Lead]:
        leads: list[Lead] = []
        for line in nmap_out.splitlines():
            m = self._NMAP_PORT_RE.match(line.strip())
            if not m:
                continue
            port, proto, state, service, version = m.groups()
            if state.lower() != "open":
                continue
            port_i = int(port)
            svc = service.lower()
            version = (version or "").strip()

            # Rule C: unidentified banner/service.
            if svc in self._UNIDENTIFIED:
                leads.append(Lead(
                    what=f"Open {proto} port with unidentified service"
                         + (f" (banner: {version})" if version else ""),
                    where=f"{port}/{proto}",
                    why_flagged="unidentified-service",
                    hints=[
                        "Fingerprint manually (nmap -sV --version-all, banner grab, nc).",
                        "Could be a custom/internal service worth deeper probing.",
                    ],
                    source_module=self.spec.name,
                    raw_ref=raw_ref,
                ))
                continue

            # Rule A: known service on a non-standard port.
            known = self._WELL_KNOWN.get(svc)
            if known is not None and port_i not in known:
                leads.append(Lead(
                    what=f"Service '{svc}' on non-standard port {port}/{proto}"
                         + (f" ({version})" if version else ""),
                    where=f"{port}/{proto}",
                    why_flagged="non-standard-port",
                    hints=[
                        f"Well-known ports for '{svc}': "
                        f"{sorted(known)}.",
                        "Non-standard placement can indicate obfuscation, a dev/staging"
                        " instance, or a misconfiguration.",
                    ],
                    source_module=self.spec.name,
                    raw_ref=raw_ref,
                ))
        return leads

    def _leads_from_nuclei(self, nuclei_out: str, raw_ref: str) -> list[Lead]:
        leads: list[Lead] = []
        for line in nuclei_out.splitlines():
            m = self._NUCLEI_RE.search(line.strip())
            if not m:
                continue
            tid, proto, severity, url = m.groups()
            sev = severity.lower().strip()
            # Rule B: nuclei hit with info/unknown severity — not a finding, but a lead.
            if sev in ("info", "unknown"):
                leads.append(Lead(
                    what=f"Nuclei {sev} hit: {tid}",
                    where=url,
                    why_flagged="nuclei-info-severity",
                    hints=[
                        f"Template '{tid}' ({proto}) fired at {sev} severity.",
                        "Informational now; may chain into something exploitable.",
                    ],
                    source_module=self.spec.name,
                    raw_ref=raw_ref,
                ))
        return leads

    # ---- completion / cost --------------------------------------------------
    def _completion_reason(
        self, handle: _NativeHandle, scan_results: dict[str, Any] | None = None
    ) -> CompletionReason:
        # A tool/MCP error that propagated out of the phase.
        if handle.exception:
            return CompletionReason.FAILED

        # Guardrail decision: if the phase's Level-2 authorization was NOT granted
        # (no --authorize, no approval bridge), the phase was skipped on purpose.
        # Report that distinctly so "not allowed to run" is never confused with a
        # real failure. We read the guardrail's own outcome, so it holds whatever
        # the reason authorization was withheld.
        guardrail = getattr(handle.phase, "guardrail", None)
        if guardrail is not None and not getattr(guardrail, "phase_authorized", False):
            return CompletionReason.NOT_AUTHORIZED

        if scan_results is None:
            scan_results = self._load_scan_results(handle)

        # No raw output at all -> the phase produced nothing -> failed.
        if not scan_results:
            return CompletionReason.FAILED

        # failed if the Kali MCP did not respond or a tool blew up: any tool that
        # did not succeed counts (in manual/no-MCP mode every tool returns
        # success=False with "Kali MCP not connected", which preflight should
        # have caught first).
        tool_results = [v for v in scan_results.values() if isinstance(v, dict)]
        if tool_results and any(not r.get("success", False) for r in tool_results):
            return CompletionReason.FAILED

        # TODO(budget): native-kali has cost_control="none", so BUDGET_EXHAUSTED
        # and TIMEOUT are never emitted today. When a usd_cap/timeout is added to
        # the infra-scan's own LLM loop, surface it here.
        return CompletionReason.COMPLETED

    def _build_cost(self, handle: _NativeHandle) -> dict[str, Any]:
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
