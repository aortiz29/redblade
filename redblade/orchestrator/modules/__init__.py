"""Orchestrator modules — concrete Module implementations.

Each module here implements `redblade.orchestrator.module.Module` (submit/poll/
collect) over the shared contract in `redblade.orchestrator.contract`.

Only the native module exists so far (the existing infra-scan, wrapped). Strix
and other wrappers are intentionally NOT implemented yet.
"""

from redblade.orchestrator.modules.native import NativeModule

__all__ = ["NativeModule"]
