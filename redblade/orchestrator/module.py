"""The abstract Module interface for the modular orchestrator.

Every module — the native Kali scan, a future Strix wrapper, a daemon-backed
service — implements this same three-method lifecycle. The whole point is that
`submit` / `poll` / `collect` HIDE how the module runs. The orchestrator drives
all modules identically and never inspects `spec.exec_model`.

    handle = module.submit(target, hints)      # start work, return an opaque handle
    while module.poll(handle)["status"] == "running":
        ...                                    # wait / do other things
    result = module.collect(handle)            # -> ModuleResult

`handle` is opaque to the orchestrator: a module may return a thread wrapper, a
PID, a remote job id — anything. Only the module that produced it interprets it.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from redblade.orchestrator.contract import ModuleResult, ModuleSpec, Target


class Module(ABC):
    """Base class every orchestrator module implements."""

    #: Static capability declaration. Subclasses set this (class or instance attr).
    spec: ModuleSpec

    @abstractmethod
    def submit(self, target: Target, hints: list[str]) -> Any:
        """Start the module's work against `target` and return an opaque handle.

        Must return promptly — long work runs in the background (thread, process,
        remote job). `hints` are free-form strings the orchestrator passes down
        (e.g. prior leads, scope notes); a module may ignore them.
        """
        raise NotImplementedError

    @abstractmethod
    def poll(self, handle: Any) -> dict[str, Any]:
        """Report progress for a handle without blocking.

        Returns a dict with at least:
            {"status": "running" | "done" | "failed"}
        and optionally:
            {"completion_reason": CompletionReason, "progress": {...}}
        `completion_reason` should be present once status is no longer "running".
        """
        raise NotImplementedError

    @abstractmethod
    def collect(self, handle: Any) -> ModuleResult:
        """Assemble and return the ModuleResult for a finished handle.

        Should be called once poll() reports "done" or "failed". Implementations
        may block briefly to read outputs from disk, but must not start new work.
        """
        raise NotImplementedError
