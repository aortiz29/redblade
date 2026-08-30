"""Bridges between the CLI-oriented core engine (GuardrailEngine, LLMClient)
and the Web UI, which has no terminal to prompt on.

Both bridges follow the same shape: the engine calls a blocking `request_*`
method from its background thread; the method registers a pending item the
web API exposes via /api/scan/{job_id}/status, then polls until the browser
posts a decision through /api/scan/{job_id}/approve or /llm-response (or a
timeout elapses, which fails safe — deny for guardrails, placeholder text for
LLM prompts).
"""

import threading
import time
import uuid

APPROVAL_TIMEOUT_SEC = 300   # 5 minutes — matches the blueprint's guardrail spec
LLM_RESPONSE_TIMEOUT_SEC = 1800  # 30 minutes — manual Claude Code paste-back takes longer


class WebGuardrailBridge:
    """Routes GuardrailEngine phase/action approvals through the Web UI."""

    def __init__(self):
        self._lock = threading.Lock()
        self.pending: dict[str, dict] = {}
        self._results: dict[str, object] = {}

    def request_phase_approval(self, phase_name: str, level: int) -> bool:
        approval_id = str(uuid.uuid4())
        with self._lock:
            self.pending[approval_id] = {
                "id": approval_id,
                "kind": "phase",
                "phase_name": phase_name,
                "level": level,
            }
        result = self._wait(approval_id, APPROVAL_TIMEOUT_SEC)
        return bool(result)

    def request_action_approval(
        self, action: str, target: str, description: str, impact: str, reversible: bool
    ):
        """Returns True (approved), False (denied), or None (deny-all-and-stop)."""
        approval_id = str(uuid.uuid4())
        with self._lock:
            self.pending[approval_id] = {
                "id": approval_id,
                "kind": "action",
                "action": action,
                "target": target,
                "description": description,
                "impact": impact,
                "reversible": reversible,
            }
        return self._wait(approval_id, APPROVAL_TIMEOUT_SEC, default=False)

    def approve(self, approval_id: str, decision) -> bool:
        """decision: True, False, or "deny_all" (only meaningful for actions)."""
        with self._lock:
            if approval_id not in self.pending:
                return False
            result = None if decision == "deny_all" else bool(decision)
            self._results[approval_id] = result
            self.pending.pop(approval_id, None)
        return True

    def snapshot(self) -> list[dict]:
        with self._lock:
            return list(self.pending.values())

    def _wait(self, approval_id: str, timeout_sec: float, default=False):
        deadline = time.time() + timeout_sec
        while time.time() < deadline:
            with self._lock:
                if approval_id in self._results:
                    return self._results.pop(approval_id)
            time.sleep(1)
        with self._lock:
            self.pending.pop(approval_id, None)
        return default


class WebLLMBridge:
    """Routes LLMClient manual-mode prompts through the Web UI's Claude Code
    interaction modal — the browser gets the prompt, the user pastes the
    response from Claude Code, and that text becomes the "LLM response"."""

    def __init__(self):
        self._lock = threading.Lock()
        self.pending: dict[str, dict] = {}
        self._results: dict[str, str] = {}

    def request_response(
        self, phase_name: str, chunk_id: int, system_prompt: str, user_prompt: str,
        filepath: str, placeholder: str,
    ) -> str:
        prompt_id = str(uuid.uuid4())
        with self._lock:
            self.pending[prompt_id] = {
                "id": prompt_id,
                "phase_name": phase_name,
                "chunk_id": chunk_id,
                "system_prompt": system_prompt,
                "user_prompt": user_prompt,
                "filepath": filepath,
                "placeholder": placeholder,
            }
        deadline = time.time() + LLM_RESPONSE_TIMEOUT_SEC
        while time.time() < deadline:
            with self._lock:
                if prompt_id in self._results:
                    return self._results.pop(prompt_id)
            time.sleep(1)
        with self._lock:
            self.pending.pop(prompt_id, None)
        return placeholder

    def submit(self, prompt_id: str, response_text: str) -> bool:
        with self._lock:
            if prompt_id not in self.pending:
                return False
            self._results[prompt_id] = response_text
            self.pending.pop(prompt_id, None)
        return True

    def skip(self, prompt_id: str) -> bool:
        with self._lock:
            item = self.pending.get(prompt_id)
            if item is None:
                return False
        return self.submit(prompt_id, item["placeholder"])

    def snapshot(self) -> list[dict]:
        with self._lock:
            return list(self.pending.values())
