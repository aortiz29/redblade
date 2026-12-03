"""Redblade orchestrator package.

Historically `redblade/orchestrator.py` was a single module that held the
pipeline. It is now a package so the modular orchestrator contract can live
alongside it (`contract`, `module`, `preflight`, `modules/`). The existing
pipeline code was moved **verbatim** into `pipeline.py`; this re-export keeps
`from redblade.orchestrator import PipelineOrchestrator` working for the CLI
(`redblade/cli.py`) and the Web UI (`redblade/web/server.py`), so the current
demo behaves exactly as before.
"""

from redblade.orchestrator.pipeline import PipelineOrchestrator

# New modular-orchestrator surface. Kept importable from the package root,
# but intentionally NOT re-exporting the module implementations here to avoid
# importing heavy phase/LLM/Kali dependencies just by touching the package.
from redblade.orchestrator.contract import (
    TargetKind,
    Target,
    Artifact,
    Lead,
    Finding,
    ModuleResult,
    ModuleSpec,
    CompletionReason,
    SeverityLevel,
    SeveritySource,
)

__all__ = [
    "PipelineOrchestrator",
    "TargetKind",
    "Target",
    "Artifact",
    "Lead",
    "Finding",
    "ModuleResult",
    "ModuleSpec",
    "CompletionReason",
    "SeverityLevel",
    "SeveritySource",
]
