"""Orchestrator modules — concrete Module implementations.

The generic `PhaseModule` wraps ANY `BasePhase` under the shared contract in
`redblade.orchestrator.contract` (submit/poll/collect). Everything phase-specific
about structured output is delegated to a `PhaseLeadExtractor` (the inert default,
or `InfraScanLeadExtractor` for infra-scan).

  * `PhaseModule`         — the generic wrapper.
  * `NativeModule`        — infra-scan as "native-kali" (thin alias over PhaseModule).
  * `build_phase_modules` — auto-register all 11 pipeline phases as modules.
  * `PhaseLeadExtractor`  — the pluggable per-phase lead/coverage/artifact hook.
  * `InfraScanLeadExtractor` — the validated infra-scan extractor.

Strix and other external-tool wrappers are intentionally NOT implemented yet.
"""

from redblade.orchestrator.modules.lead_extractors import (
    InfraScanLeadExtractor,
    PhaseLeadExtractor,
)
from redblade.orchestrator.modules.native import NativeModule
from redblade.orchestrator.modules.phase_module import PhaseModule, derive_spec
from redblade.orchestrator.modules.registry import build_phase_modules

__all__ = [
    "PhaseModule",
    "NativeModule",
    "build_phase_modules",
    "derive_spec",
    "PhaseLeadExtractor",
    "InfraScanLeadExtractor",
]
