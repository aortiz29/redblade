"""The default (inert) lead-extractor hook.

A `PhaseModule` wraps ANY BasePhase and delegates everything phase-specific
about structured output to a `PhaseLeadExtractor`. The base class here does
nothing on purpose — it is what a phase gets when no extractor is supplied, so a
plain phase produces findings + cost but no leads/coverage/raw-artifacts. That is
the correct v1 state for the ten non-infra phases.

The module calls the hook in this order during `collect`:

    loaded   = extractor.load(output_dir)                      # read once
    arts     = extractor.artifacts(output_dir, loaded, name)   # raw evidence
    findings = <module maps phase.findings>                    # (generic)
    leads    = extractor.leads(loaded, findings, host, ref, name)
    coverage = extractor.coverage(loaded)
    reason   = extractor.refine_completion(loaded, base_reason) # only if COMPLETED

and merges `extractor.submit_config()` into the phase config at `submit` time.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from redblade.orchestrator.contract import Artifact, CompletionReason, Finding, Lead


class PhaseLeadExtractor:
    """Inert default hook. Override the pieces a phase actually needs."""

    #: True when this extractor derives structured leads from the phase output.
    #: The module reflects it into ModuleSpec.leads_source (DIRECT vs NONE) and
    #: does_own_recon, so the spec stays honest without a per-phase table.
    produces_leads: bool = False

    def submit_config(self) -> dict[str, Any]:
        """Extra config keys merged into the phase's config at submit time
        (e.g. infra-scan's ``structured_leads=True``). Default: nothing."""
        return {}

    def load(self, output_dir: Path) -> Any:
        """Read this phase's structured output ONCE and return it; the module
        passes the result to every other hook method so the file is read a single
        time. Default: ``{}`` (no structured output)."""
        return {}

    def artifacts(
        self, output_dir: Path, loaded: Any, module_name: str
    ) -> list[Artifact]:
        """Verbatim raw-evidence pointers for the run. Default: none."""
        return []

    def leads(
        self,
        loaded: Any,
        findings: list[Finding],
        host: str,
        raw_ref: str,
        module_name: str,
    ) -> list[Lead]:
        """Expediente entries (threads to pull). Default: none."""
        return []

    def coverage(self, loaded: Any) -> dict[str, Any]:
        """Run telemetry (NOT findings, NOT leads). Default: empty."""
        return {}

    def refine_completion(
        self, loaded: Any, base: CompletionReason
    ) -> CompletionReason:
        """Narrow a COMPLETED verdict to FAILED when the phase's own output shows
        it produced nothing usable (infra-scan: no scan_results / a primary tool
        failed). Called by the module ONLY when ``base`` is COMPLETED — an
        exception or a withheld authorization is decided before this. Default:
        leave the verdict unchanged."""
        return base
