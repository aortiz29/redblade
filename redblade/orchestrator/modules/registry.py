"""Auto-register all pipeline phases as orchestrator modules.

The classifier needs every phase available as a *module* to route targets to.
This builds one `PhaseModule` per entry in ``redblade.config.PHASES``, each with a
spec DERIVED from that phase's flags (see ``phase_module.derive_spec``) — no
per-phase hardcoding beyond two small maps:

  * ``_EXTRACTORS`` — which phases have a structured lead-extractor yet. Only
    ``infra-scan`` does today (``InfraScanLeadExtractor``); the rest get the inert
    default and therefore emit findings + cost but no leads/coverage. That is the
    intended v1 state — the other extractors are stubbed, to be added later.
  * ``_NAME_OVERRIDES`` — ``infra-scan`` keeps the established contract name
    ``native-kali`` so findings/leads carry ``source_module="native-kali"`` and the
    ledger/UI continuity is preserved. (``NativeModule`` remains the direct alias
    for the harness; ``build_phase_modules()["infra-scan"]`` is the same wrapper.)

Importing a phase can fail if an optional dependency is missing; such a phase is
skipped with a note rather than breaking routing for the others.
"""

from __future__ import annotations

import importlib
from pathlib import Path
from typing import Any

from redblade.orchestrator.modules.lead_extractors.base import PhaseLeadExtractor
from redblade.orchestrator.modules.lead_extractors.infra_scan import InfraScanLeadExtractor
from redblade.orchestrator.modules.phase_module import PhaseModule, derive_spec

# Phases that already have a structured lead-extractor. Everything else is inert.
# (Instances are stateless, so sharing one per phase class is fine.)
_EXTRACTORS: dict[str, PhaseLeadExtractor] = {
    "infra-scan": InfraScanLeadExtractor(),
}

# Contract-name overrides: infra-scan runs under its historical name "native-kali".
_NAME_OVERRIDES: dict[str, str] = {
    "infra-scan": "native-kali",
}


def _extractor_for(phase_name: str) -> PhaseLeadExtractor:
    return _EXTRACTORS.get(phase_name, PhaseLeadExtractor())


def build_phase_modules(
    output_root: Path | None = None,
    llm_mode: str | None = None,
    ledger: Any | None = None,
    authorize: bool = False,
    *,
    phases: list[str] | None = None,
    on_skip=None,
) -> dict[str, PhaseModule]:
    """Build ``{phase_name: PhaseModule}`` for every (or a subset of) pipeline
    phase, each with a derived spec.

    Args:
        output_root / llm_mode / ledger / authorize: forwarded to every module.
        phases: restrict to these phase names (default: all of PHASES).
        on_skip: optional callback ``(phase_name, exception)`` for a phase whose
            class could not be imported; by default such phases are silently
            skipped (they just don't appear in the result).

    Returns:
        A dict keyed by the canonical pipeline phase name. The ``infra-scan``
        module's ``spec.name`` is ``"native-kali"`` (see ``_NAME_OVERRIDES``).
    """
    from redblade.config import PHASES

    wanted = phases or list(PHASES.keys())
    modules: dict[str, PhaseModule] = {}

    for phase_name in wanted:
        cfg = PHASES.get(phase_name)
        if cfg is None:
            continue
        try:
            module = importlib.import_module(cfg["module"])
            phase_class = getattr(module, cfg["class"])
        except Exception as e:  # missing optional dep, import error in the phase…
            if on_skip is not None:
                on_skip(phase_name, e)
            continue

        extractor = _extractor_for(phase_name)
        spec = derive_spec(
            phase_class,
            extractor,
            name=_NAME_OVERRIDES.get(phase_name, phase_name),
            guardrail_level=cfg.get("guardrail_level"),
        )
        modules[phase_name] = PhaseModule(
            phase_class,
            spec=spec,
            lead_extractor=extractor,
            output_root=output_root,
            llm_mode=llm_mode,
            ledger=ledger,
            authorize=authorize,
            guardrail_level=cfg.get("guardrail_level"),
        )

    return modules
