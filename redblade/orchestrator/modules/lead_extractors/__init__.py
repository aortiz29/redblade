"""Per-phase lead extractors — the pluggable hook a PhaseModule calls to turn a
finished phase's structured output into raw Artifacts, Leads and coverage.

The DEFAULT (`PhaseLeadExtractor`) is inert: no extra submit config, no
artifacts, no leads, no coverage, completion unchanged. A phase gets richer
behaviour by supplying a subclass. Only infra-scan has one today
(`InfraScanLeadExtractor`); the other ten phases start inert and grow their own
extractor later (see the module docstring / deliverable for what is stubbed).
"""

from redblade.orchestrator.modules.lead_extractors.base import PhaseLeadExtractor
from redblade.orchestrator.modules.lead_extractors.infra_scan import (
    InfraScanLeadExtractor,
    RAW_JSON_NAME,
)

__all__ = ["PhaseLeadExtractor", "InfraScanLeadExtractor", "RAW_JSON_NAME"]
