"""NativeModule — infra-scan wrapped under the module contract.

This is now a THIN ALIAS over the generic `PhaseModule`: ``native-kali`` is just
``PhaseModule(InfraScanPhase)`` wired with the `InfraScanLeadExtractor`. It is
kept as its own name + class so the harness, the ledger and the Web UI that refer
to "native-kali" keep working unchanged — the module name, the spec shape it ran
with, and the ModuleResult it produces are all preserved.

The scanning logic itself (form -> guardrail -> Kali MCP -> LLM analysis ->
findings) lives in `redblade.phases.infra_scan` and is untouched. The structured
lead/coverage/artifact logic that used to live inline here now lives in
`redblade.orchestrator.modules.lead_extractors.infra_scan`. The Symfonos
regression test (tests/test_phase_module_symfonos.py) pins that this refactor did
not change the result.

Back-compat re-exports (`RAW_JSON_NAME`, `_PreAuthorizedGuardrailBridge`) are kept
so any importer of the old names still resolves.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from redblade.orchestrator.contract import ModuleKind
from redblade.orchestrator.modules.lead_extractors.infra_scan import (
    InfraScanLeadExtractor,
    RAW_JSON_NAME,
)
from redblade.orchestrator.modules.phase_module import (
    PhaseModule,
    _PreAuthorizedGuardrailBridge,
    derive_spec,
)

__all__ = ["NativeModule", "RAW_JSON_NAME", "_PreAuthorizedGuardrailBridge"]

# The established contract name for the infra-scan module. Kept so findings/leads
# carry source_module="native-kali" and the ledger/UI continuity is preserved.
NATIVE_KALI_NAME = "native-kali"


class NativeModule(PhaseModule):
    """Redblade's own infra-scan, as the ``native-kali`` in-process module.

    Signature is unchanged from the original NativeModule so the harness and any
    other caller construct it exactly as before.
    """

    def __init__(
        self,
        output_root: Path | None = None,
        llm_mode: str | None = None,
        ledger: Any | None = None,
        authorize: bool = False,
    ):
        # Imported here (not at module top) to keep importing native.py light:
        # InfraScanPhase pulls in the Kali client; constructing NativeModule is
        # the point at which the operator actually intends to run infra-scan.
        from redblade.phases.infra_scan import InfraScanPhase

        extractor = InfraScanLeadExtractor()
        spec = derive_spec(
            InfraScanPhase,
            extractor,
            name=NATIVE_KALI_NAME,
            guardrail_level=2,
            kind=ModuleKind.NATIVE,
        )
        super().__init__(
            InfraScanPhase,
            spec=spec,
            lead_extractor=extractor,
            output_root=output_root,
            llm_mode=llm_mode,
            ledger=ledger,
            authorize=authorize,
            guardrail_level=2,
        )
