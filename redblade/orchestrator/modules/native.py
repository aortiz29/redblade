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
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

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
        # Ask infra_scan for the ADDITIVE structured outputs (nmap -oX, nuclei
        # -jsonl) that v2 lead extraction parses. Opt-in: only the module path
        # sets this, so the pipeline/UI behavior is unchanged.
        config["structured_leads"] = True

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
        host = handle.target.value
        leads = self._build_leads(scan_results, findings, host, combined_ref)
        coverage = self._build_coverage(scan_results)
        reason = self._completion_reason(handle, scan_results=scan_results)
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

    # ---- leads (v2, deterministic, over STRUCTURED output) ------------------
    #
    # Philosophy: a lead marks AMBIGUITY about the target (not identified / no
    # version / no fingerprint), NEVER a mismatch against a hardcoded table. An
    # almost-empty expediente on a fully identified host is CORRECT — we never
    # force leads. Parsing is over nmap XML (-oX) and nuclei JSONL (-jsonl), not
    # text. Mandatory dedup runs before anything is emitted.
    #
    # Rules (each over structured fields):
    #   1 unidentified-service : open port, no/empty/"unknown" service name, or empty product.
    #   2 unknown-version      : product known but no version string.
    #   3 imprecise-version    : version with a range/wildcard (e.g. "3.X - 4.X").
    #   4 open-no-fingerprint  : state open|filtered, or service tcpwrapped.
    #   5 nuclei-info-severity : nuclei hit at info/unknown severity (never a finding).
    #
    # Dedup before emitting:
    #   - drop a lead if that host+port already produced a Finding;
    #   - collapse the same product across ports into ONE lead; if ANY instance
    #     of that product has a pinned version, suppress the unknown/imprecise ones.
    #
    # TODO(leads-v2): host+port finding dedup is heuristic (ports parsed out of
    # the finding endpoint/evidence text); a structured finding location would be
    # exact. nuclei runtime-error counts / tool version would need the MCP to
    # return stderr too (today it returns stdout only) — see coverage.

    def _build_leads(
        self,
        scan_results: dict[str, Any],
        findings: list[Finding],
        host: str,
        raw_ref: str,
    ) -> list[Lead]:
        nmap_xml = (scan_results.get("nmap_xml", {}) or {}).get("output", "") or ""
        nuclei_jsonl = (scan_results.get("nuclei_jsonl", {}) or {}).get("output", "") or ""

        ports = _parse_nmap_xml(nmap_xml)
        finding_ports = _finding_port_set(findings)

        leads: list[Lead] = []
        # nmap ambiguity leads are an ORTHOGONAL concern (can we identify the
        # service?), not a vuln claim, so they are NOT deduped against findings
        # (Fix 3): Postfix:25 unknown-version must survive even though :25 has
        # findings. nuclei exposure leads ARE deduped against findings by
        # canonical host:port (Fix 2).
        leads.extend(self._leads_from_ports(ports, host, raw_ref))
        leads.extend(self._leads_from_nuclei_jsonl(nuclei_jsonl, finding_ports, raw_ref))
        return leads

    def _leads_from_ports(
        self,
        ports: list["_PortInfo"],
        fallback_host: str,
        raw_ref: str,
    ) -> list[Lead]:
        # Which products are pinned (precise version) on at least one open port?
        # Used to suppress unknown/imprecise-version leads for that product.
        product_pinned: set[str] = set()
        for p in ports:
            if p.state == "open" and p.product and p.version and not _is_imprecise_version(p.version):
                product_pinned.add(p.product.lower())

        per_port: list[Lead] = []
        # product_lower -> {"ports": [(host,port,proto)], "reasons": set, "version_samples": []}
        grouped: dict[str, dict[str, Any]] = {}

        for p in ports:
            host = p.host or fallback_host

            # Rule 4: open|filtered or tcpwrapped -> no real fingerprint.
            if p.state == "open|filtered" or p.name == "tcpwrapped":
                per_port.append(Lead(
                    what=f"Port {p.port}/{p.proto} is {p.state}"
                         + (" (tcpwrapped)" if p.name == "tcpwrapped" else "")
                         + " — no usable service fingerprint",
                    where=f"{host}:{p.port}",
                    why_flagged="open-no-fingerprint",
                    hints=[
                        "Probe directly (nc/curl/banner grab) — filtering or a wrapper hid the service.",
                    ],
                    source_module=self.spec.name,
                    raw_ref=raw_ref,
                ))
                continue

            if p.state != "open":
                continue  # closed/filtered -> coverage, not a lead

            name = (p.name or "").lower()
            # Rule 1: no service name / unknown / empty product.
            if name in _UNIDENTIFIED_NAMES or not p.product:
                per_port.append(Lead(
                    what=f"Open port {p.port}/{p.proto} with an unidentified service"
                         + (f" (name='{p.name}')" if p.name else ""),
                    where=f"{host}:{p.port}",
                    why_flagged="unidentified-service",
                    hints=[
                        "nmap -sV got no product here — fingerprint it (banner grab, -sV --version-all).",
                    ],
                    source_module=self.spec.name,
                    raw_ref=raw_ref,
                ))
                continue

            # Product is known from here on. Rule 2 / Rule 3 are product-grouped.
            if not p.version:
                reason = "unknown-version"
            elif _is_imprecise_version(p.version):
                reason = "imprecise-version"
            else:
                continue  # precise version -> identified -> no lead

            g = grouped.setdefault(
                p.product.lower(),
                {"product": p.product, "ports": [], "reasons": set(), "versions": []},
            )
            g["ports"].append((host, p.port, p.proto))
            g["reasons"].add(reason)
            if p.version:
                g["versions"].append(p.version)

        grouped_leads: list[Lead] = []
        for prod_lower, g in grouped.items():
            # Suppress if the product is pinned on some other port.
            if prod_lower in product_pinned:
                continue
            reasons = g["reasons"]
            if reasons == {"unknown-version"}:
                why = "unknown-version"
            elif reasons == {"imprecise-version"}:
                why = "imprecise-version"
            else:
                why = "unknown-or-imprecise-version"
            where = ", ".join(f"{h}:{pt}" for (h, pt, _pr) in g["ports"])
            vers = f" (version seen: {', '.join(g['versions'])})" if g["versions"] else ""
            grouped_leads.append(Lead(
                what=f"'{g['product']}' without a precise version{vers}",
                where=where,
                why_flagged=why,
                hints=[
                    "Pin the exact version (banner, -sV --version-intensity 9) to enable CVE lookup.",
                ],
                source_module=self.spec.name,
                raw_ref=raw_ref,
            ))

        return per_port + grouped_leads

    def _leads_from_nuclei_jsonl(
        self, nuclei_jsonl: str, finding_ports: set[int], raw_ref: str
    ) -> list[Lead]:
        # Fix 1: a nuclei hit becomes a lead ONLY if its template is an
        # information-disclosure / exposure / exposed-file class (by tag or name).
        # Severity band is irrelevant — the info/unknown run is full of detection
        # ('*-detect') and header/method hygiene noise that is NOT a thread to
        # pull. The real signal at Symfonos was build-properties (an exposed
        # config file). See `_is_exposure_hit`.
        leads: list[Lead] = []
        seen: set[tuple[str, str]] = set()
        for hit in _parse_nuclei_jsonl(nuclei_jsonl):
            tid = str(hit.get("template-id") or hit.get("templateID") or hit.get("template") or "?")
            if not _is_exposure_hit(tid, hit):
                continue
            where = str(hit.get("matched-at") or hit.get("matched_at") or hit.get("host") or "")
            key = (tid, where)
            if key in seen:
                continue
            seen.add(key)
            # Fix 2: dedup against findings by CANONICAL host:port (http -> :80,
            # https -> :443, explicit :port kept). But EXEMPT path-specific
            # exposures: a real URL path (e.g. /manual/style/build.properties)
            # points at a specific file the port-level finding may not cover, so
            # it survives even when that port already has findings. Only bare
            # host/port-level hits (path "" or "/") are deduped.
            _hostport, port, path = _canonical_hostport(where)
            path_specific = path not in ("", "/")
            if not path_specific and port is not None and port in finding_ports:
                continue
            info = hit.get("info") or {}
            sev = str(info.get("severity", "")).lower().strip() or "info"
            leads.append(Lead(
                what=f"Nuclei exposure hit: {tid}",
                where=where,
                why_flagged="nuclei-exposure",
                hints=[
                    f"Template '{tid}' flags exposed info/files ({sev}) — fetch it and confirm what it leaks.",
                ],
                source_module=self.spec.name,
                raw_ref=raw_ref,
            ))
        return leads

    def _build_coverage(self, scan_results: dict[str, Any]) -> dict[str, Any]:
        """Run telemetry — NOT leads. Keeps closed ports / nuclei volume out of
        the expediente so leads[] stays clean."""
        nmap_xml = (scan_results.get("nmap_xml", {}) or {}).get("output", "") or ""
        nuclei_jsonl = (scan_results.get("nuclei_jsonl", {}) or {}).get("output", "") or ""
        ports = _parse_nmap_xml(nmap_xml)

        open_ports = [p for p in ports if p.state == "open"]
        closed_or_filtered = [p for p in ports if p.state not in ("open", "open|filtered")]
        nuclei_hits = _parse_nuclei_jsonl(nuclei_jsonl)

        return {
            "ports_open": len(open_ports),
            "ports_closed_or_filtered": len(closed_or_filtered),
            "nuclei_structured_hits": len(nuclei_hits),
            "structured_output_present": bool(nmap_xml) or bool(nuclei_jsonl),
            # TODO(coverage): nuclei template runtime-error count and the nuclei
            # tool version need the MCP to return stderr (it returns stdout only).
            "nuclei_template_errors": None,
            "nuclei_version": None,
        }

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

        # failed if the Kali MCP did not respond or a tool blew up: any PRIMARY
        # tool that did not succeed counts (in manual/no-MCP mode every tool
        # returns success=False with "Kali MCP not connected", which preflight
        # should have caught first). The ADDITIVE structured runs (nmap_xml,
        # nuclei_jsonl) are best-effort for leads only — their failure must not
        # fail the whole run, so they are excluded here.
        primary = [
            scan_results[t] for t in ("nuclei", "nmap")
            if isinstance(scan_results.get(t), dict)
        ]
        if primary and any(not r.get("success", False) for r in primary):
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


# ---------------------------------------------------------------------------
# Structured-output parsing helpers (module-level, pure functions)
# ---------------------------------------------------------------------------

@dataclass
class _PortInfo:
    host: str
    port: int
    proto: str
    state: str        # "open", "open|filtered", "filtered", "closed", ...
    name: str         # service name attr (ssh, http, tcpwrapped, ...)
    product: str
    version: str
    method: str       # "table" (port-table guess) or "probed" (-sV fingerprint)


# A service name that nmap could not resolve -> ambiguous.
_UNIDENTIFIED_NAMES = {"", "unknown", "tcpwrapped"}

# A version string that is a range/wildcard rather than a pinned value, e.g.
# "3.X", "2.2 - 2.4", "1.0 or later".
_IMPRECISE_VERSION_RE = re.compile(
    r"\d+\.[\d.]*[xX]"            # 3.X, 4.0.X
    r"|\d[\d.]*\s*[-–]\s*\d"  # 2.2 - 2.4  (hyphen or en-dash)
    r"|\bor\s+(?:later|earlier|above|below|newer|older)\b",
    re.IGNORECASE,
)

# Ports referenced inside a finding's text (host:PORT or PORT/tcp).
_PORT_IN_TEXT_RE = re.compile(r":(\d{1,5})\b|\b(\d{1,5})/(?:tcp|udp)\b", re.IGNORECASE)


def _is_imprecise_version(version: str) -> bool:
    return bool(version and _IMPRECISE_VERSION_RE.search(version))


def _parse_nmap_xml(xml_text: str) -> list[_PortInfo]:
    """Parse nmap -oX output into a list of _PortInfo. Returns [] on any error
    (missing/empty/truncated XML), so leads just come back empty."""
    if not xml_text or "<" not in xml_text:
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    out: list[_PortInfo] = []
    for host_el in root.findall("host"):
        host = ""
        for addr in host_el.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6"):
                host = addr.get("addr", "")
                break
        ports_el = host_el.find("ports")
        if ports_el is None:
            continue
        for port_el in ports_el.findall("port"):
            state_el = port_el.find("state")
            svc_el = port_el.find("service")
            try:
                portid = int(port_el.get("portid", "0"))
            except ValueError:
                continue
            out.append(_PortInfo(
                host=host,
                port=portid,
                proto=port_el.get("protocol", "tcp"),
                state=(state_el.get("state", "") if state_el is not None else ""),
                name=(svc_el.get("name", "") if svc_el is not None else ""),
                product=(svc_el.get("product", "") if svc_el is not None else ""),
                version=(svc_el.get("version", "") if svc_el is not None else ""),
                method=(svc_el.get("method", "") if svc_el is not None else ""),
            ))
    return out


def _parse_nuclei_jsonl(jsonl_text: str) -> list[dict[str, Any]]:
    """Parse nuclei -jsonl output (one JSON object per line). Skips blank/bad
    lines rather than failing the whole parse."""
    hits: list[dict[str, Any]] = []
    for line in (jsonl_text or "").splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(obj, dict):
            hits.append(obj)
    return hits


def _finding_port_set(findings: list[Finding]) -> set[int]:
    """Best-effort set of ports referenced by findings (for lead dedup). Parses
    host:PORT / PORT/tcp out of each finding's endpoint and evidence text."""
    ports: set[int] = set()
    for f in findings:
        text = f"{f.endpoint or ''} {f.evidence_text or ''}"
        for m in _PORT_IN_TEXT_RE.finditer(text):
            raw = m.group(1) or m.group(2)
            try:
                p = int(raw)
            except (TypeError, ValueError):
                continue
            if 1 <= p <= 65535:
                ports.add(p)
    return ports


# Template classes worth promoting to a lead: something EXPOSED / DISCLOSED, not
# merely detected. Matched against info.tags and (as a fallback) the template-id.
# A '*-detect' template is never a lead even if a tag coincidentally matches.
_NUCLEI_EXPOSURE_KEYWORDS = {"exposure", "disclosure", "config", "backup", "files"}


def _is_exposure_hit(tid: str, hit: dict[str, Any]) -> bool:
    """True only for information-disclosure / exposure / exposed-file templates.
    Detection templates ('*-detect', tech/discovery) and header/method hygiene
    (missing-security-headers, options-method, waf-detect, apache-detect,
    netbios-udp-detect at Symfonos) are coverage, not a thread to pull."""
    tid_l = (tid or "").lower()
    # Any detection template is excluded outright, whatever its tags say.
    if "-detect" in tid_l or tid_l.endswith("detect"):
        return False

    info = hit.get("info") or {}
    tags_raw = info.get("tags")
    if isinstance(tags_raw, str):
        tags = {t.strip().lower() for t in tags_raw.split(",") if t.strip()}
    elif isinstance(tags_raw, (list, tuple)):
        tags = {str(t).strip().lower() for t in tags_raw}
    else:
        tags = set()

    # Primary signal: an exposure/disclosure/config/backup/files tag
    # (build-properties carries 'exposure','config','files').
    if tags & _NUCLEI_EXPOSURE_KEYWORDS:
        return True
    # Fallback: the keyword appears in the template-id itself (e.g. a
    # "*-config"/"*-backup"/"git-config" template that lacks a clean tag).
    return any(kw in tid_l for kw in _NUCLEI_EXPOSURE_KEYWORDS)


def _canonical_hostport(where: str) -> tuple[str, int | None, str]:
    """Canonicalize a nuclei `where` to (host:port, port, path) for finding dedup.

    http -> :80, https -> :443, an explicit :port is kept; a bare host yields
    port=None. `path` is returned verbatim so callers can exempt path-specific
    exposures (a real URL path is not just a host-level hit)."""
    if not where:
        return ("", None, "")
    raw = where.strip()
    if "://" in raw:
        parsed = urlparse(raw)
        host = parsed.hostname or ""
        path = parsed.path or ""
        if parsed.port:
            port = parsed.port
        elif parsed.scheme == "https":
            port = 443
        elif parsed.scheme == "http":
            port = 80
        else:
            port = None
        hostport = f"{host}:{port}" if port is not None else host
        return (hostport, port, path)

    # No scheme: "host:port", "host:port/path", or a bare host.
    hostpart = raw
    path = ""
    if "/" in raw:
        hostpart, rest = raw.split("/", 1)
        path = "/" + rest
    m = re.search(r":(\d{1,5})$", hostpart)
    if m:
        try:
            port = int(m.group(1))
        except ValueError:
            port = None
        return (hostpart, port, path)
    return (hostpart, None, path)
