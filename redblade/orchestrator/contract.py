"""Module contract for the Redblade modular orchestrator.

This file defines the data shapes that every module (native or wrapper) speaks.
The orchestrator only ever sees these types — never a module's internals, and
never how a module runs (process / daemon_api / inprocess). See `module.py` for
the behavioural interface (submit/poll/collect) and `modules/native.py` for the
first implementation (the existing infra-scan, wrapped).

Everything here is a plain dataclass so it serializes cleanly to JSON
(`dataclasses.asdict`) for the test harness and, later, the ledger/expediente.

Enums are `str`-valued so `asdict()` + `json.dumps` produce readable strings.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


# ---------------------------------------------------------------------------
# Enumerations (str-valued for clean JSON)
# ---------------------------------------------------------------------------

class TargetKind(str, Enum):
    """What a Target *is*. A module declares which kinds it `accepts`."""
    HOST = "host"
    IP = "ip"
    URL = "url"
    CIDR = "cidr"
    REPO = "repo"
    PATH = "path"
    OPENAPI = "openapi"
    DOMAIN = "domain"
    EMAIL = "email"


class SeverityLevel(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class SeveritySource(str, Enum):
    """Where a Finding's severity came from — so downstream code can trust (or
    distrust) it accordingly.

    - COMPUTED_CVSS: derived from a CVSS vector/score by code (deterministic).
    - LLM_ASSERTED: the analysis LLM simply claimed this severity (soft).
    """
    COMPUTED_CVSS = "computed_cvss"
    LLM_ASSERTED = "llm_asserted"


class CompletionReason(str, Enum):
    """Why a module run ended. The orchestrator reads this, never the module's
    private state."""
    COMPLETED = "completed"
    BUDGET_EXHAUSTED = "budget_exhausted"
    TIMEOUT = "timeout"
    STOPPED = "stopped"
    FAILED = "failed"
    # The module was gated by a human-authorization guardrail and ran without
    # authorization, so it did no work. Distinct from FAILED (a real error) so a
    # caller can tell "not allowed to run" apart from "tried and broke".
    NOT_AUTHORIZED = "not_authorized"


class ModuleKind(str, Enum):
    NATIVE = "native"
    WRAPPER = "wrapper"


class ExecModel(str, Enum):
    """DOCUMENTATION ONLY. The orchestrator must never branch on this — it exists
    so a human reading a ModuleSpec knows roughly how the module runs. Routing is
    done through submit/poll/collect, not by inspecting this field."""
    PROCESS = "process"
    DAEMON_API = "daemon_api"
    INPROCESS = "inprocess"


class CostControl(str, Enum):
    USD_CAP = "usd_cap"
    TIMEOUT_ONLY = "timeout_only"
    NONE = "none"


class LeadsSource(str, Enum):
    DIRECT = "direct"
    FACTS_API = "facts_api"
    NONE = "none"


# ---------------------------------------------------------------------------
# Core data shapes
# ---------------------------------------------------------------------------

@dataclass
class Target:
    """What a job points a module at.

    `context` is a free-form bag for per-target extras (credentials handle,
    original URL when kind was normalized to host, scope notes, auth tokens…).
    Modules read only what they understand and ignore the rest.
    """
    kind: TargetKind
    value: str
    context: dict[str, Any] = field(default_factory=dict)


@dataclass
class Artifact:
    """A pointer to a RAW tool output, stored verbatim (never normalized).

    The point of an Artifact is forensic fidelity: the exact bytes a tool
    emitted (nmap/nuclei stdout, a JSON dump, a pcap…), so a finding or lead can
    always be traced back to primary evidence. `ref` is a stable id used by
    `Finding.raw_ref` and `Lead` hints; `path` is where it lives on disk.
    """
    ref: str                       # stable id, referenced by Finding.raw_ref
    path: str | None = None        # on-disk location of the verbatim output
    tool: str = ""                 # which tool produced it (nmap, nuclei, …)
    description: str = ""
    content: str | None = None     # optional inline copy of the raw bytes/text
    media_type: str = "text/plain"


@dataclass
class Lead:
    """An expediente entry — something worth a second look, NOT a confirmed vuln.

    This is the new channel that lets the orchestrator (later: a classifier +
    ledger) accumulate "threads to pull" that today get thrown away. v1 is
    deterministic and deliberately small (see modules/native.py).
    """
    what: str                      # what was observed
    where: str                     # host:port / url / location
    why_flagged: str               # which rule/heuristic raised it
    hints: list[str] = field(default_factory=list)
    source_module: str = ""
    raw_ref: str | None = None     # optional pointer to the Artifact it came from


@dataclass
class Finding:
    """A reported issue. Fields mirror what the modular contract needs so the
    orchestrator can merge findings from heterogeneous modules uniformly.

    `severity_source` is first-class on purpose: a native Kali scan's severity is
    `llm_asserted` (the analysis model said so), while a module that computes a
    CVSS vector would set `computed_cvss`. Downstream ranking can weigh them
    differently.
    """
    source_module: str
    severity: SeverityLevel
    severity_source: SeveritySource
    title: str
    evidence_text: str
    vulnclass: str = ""
    cvss: float | None = None
    cwe: str | None = None
    cve: str | None = None
    endpoint: str | None = None
    method: str | None = None
    reproduction: Any | None = None
    raw_ref: str = ""              # pointer to the Artifact of origin


@dataclass
class ModuleResult:
    """Everything a module hands back after a run."""
    findings: list[Finding] = field(default_factory=list)
    raw_artifacts: list[Artifact] = field(default_factory=list)
    leads: list[Lead] = field(default_factory=list)
    completion_reason: CompletionReason = CompletionReason.COMPLETED
    cost: dict[str, Any] = field(
        default_factory=lambda: {"usd": None, "tokens": None}
    )
    # Coverage/telemetry about the run itself — NOT findings and NOT leads.
    # Things like templates that errored, an outdated tool version, ports probed
    # but closed. A separate channel on purpose so this signal never pollutes
    # leads[] (the expediente).
    coverage: dict[str, Any] = field(default_factory=dict)


@dataclass
class ModuleSpec:
    """Static declaration of a module's capabilities and requirements.

    The orchestrator uses `requires_services` (for preflight) and `accepts`
    (to route targets). `exec_model` is documentation only — nobody branches on
    it. The rest describe behaviour so a scheduler/classifier can reason about a
    module without running it.
    """
    name: str
    kind: ModuleKind
    exec_model: ExecModel                       # documentation only
    requires_services: list[str] = field(default_factory=list)  # the field that IS used
    accepts: list[TargetKind] = field(default_factory=list)
    does_own_recon: bool = False
    cost_control: CostControl = CostControl.NONE
    leads_source: LeadsSource = LeadsSource.NONE
    requires_approval: bool = False
    # Mirrors BasePhase.dual_use 1:1 (derived straight from the phase's flag).
    # A declaration only — nobody branches on it to run a module today; it is
    # here for the downstream scope/legal gate, the UI and the report to read.
    # NOT a cost signal: a dual-use phase does NOT imply a usd_cap (infra-scan
    # has no real cap), so cost_control stays independent of this.
    dual_use: bool = False
