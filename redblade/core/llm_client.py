"""LLM Client — supports 4 modes:

1. "manual" — Exports prompts as .md files for copy/paste to Claude Code.
   Free (uses plan tokens). Works for all phases.

2. "api" — Calls the Anthropic API directly. Costs $$$.
   Fully automated, no user intervention.

3. "local" — Calls a local model (Ollama/LM Studio) via an OpenAI-compatible
   API. Free, offline, lower quality. Works for all phases.

4. "hybrid" (default) — Smart auto-fallback based on the phase's dual_use flag:
   - Non-offensive phase (dual_use=False): uses "manual" (free)
   - Offensive phase (dual_use=True) with an API key available: uses "api"
   - Offensive phase without an API key: exports manually WITH a warning
   The user pays $$$ only for the offensive phases that actually need it.

"auto" is kept as a legacy alias (API if a key is available, else manual) for
callers that construct an LLMClient outside of any phase's dual_use context.
"""

import json
import os
from pathlib import Path
from datetime import datetime, timezone

from rich.console import Console

console = Console()


class LLMClient:
    """Unified LLM client with hybrid/api/manual/local modes."""

    def __init__(
        self,
        mode: str = "hybrid",
        output_dir: Path | None = None,
        phase_config: dict | None = None,
        model: str = "",
        model_strong: str = "",
        llm_bridge=None,
        ledger=None,
        scan_id: int = 0,
    ):
        """
        Args:
            mode: "hybrid" (default, smart per-phase fallback), "api" (force
                  API, fail if no key), "manual" (always export prompts),
                  "local" (call Ollama/LM Studio), or the legacy "auto"
                  (API if key available, else manual).
            output_dir: directory to save exported prompts in manual mode
            phase_config: {"dual_use": bool, "guardrail_level": int,
                  "phase_name": str} — used to resolve "hybrid" mode.
            model: override the Anthropic model (defaults to config.LLM_MODEL)
            model_strong: override the strong Anthropic model
            llm_bridge: when set (Web UI runs), manual-mode prompts are routed
                  through this WebLLMBridge's Claude Code interaction modal
                  instead of just writing a .md file and returning a placeholder.
        """
        from redblade.config import (
            LLM_MODEL, LLM_MODEL_STRONG,
            LOCAL_MODEL_URL, LOCAL_MODEL_NAME,
        )

        self.output_dir = output_dir
        self.prompt_export_dir = (output_dir / "prompts") if output_dir else None
        self.phase_config = phase_config or {}
        # Model can arrive 3 ways, in priority order: explicit arg, phase_config
        # (carried from the Web UI selection), then the .env default.
        _pc_model = self.phase_config.get("model", "")
        _pc_model_local = self.phase_config.get("model_local", "")
        self.model = model or _pc_model or LLM_MODEL
        self.model_strong = model_strong or LLM_MODEL_STRONG
        # Read the API key live (not the import-time frozen config constant) so a
        # key set, changed, or removed after import — tests, a late .env — is seen.
        self.api_key = os.getenv("ANTHROPIC_API_KEY", "")
        self.local_url = LOCAL_MODEL_URL
        self.local_model = _pc_model_local or LOCAL_MODEL_NAME
        self.llm_bridge = llm_bridge
        # Optional ledger for API cost/token accounting (see redblade.core.ledger).
        self.ledger = ledger
        self.scan_id = scan_id

        self.effective_mode = self._resolve_effective_mode(mode)
        # Kept for the many existing `llm.mode == "api"` checks throughout the
        # codebase — collapses "manual_with_warning" down to "manual" since,
        # functionally, both export a prompt rather than call an API.
        self.mode = "manual" if self.effective_mode == "manual_with_warning" else self.effective_mode

        # Initialize API client if in API mode
        self._client = None
        if self.effective_mode == "api":
            try:
                import anthropic
                self._client = anthropic.Anthropic(api_key=self.api_key)
            except ImportError:
                console.print(
                    "[yellow]anthropic package not installed. "
                    "Install with: pip install anthropic[/yellow]"
                )
                console.print("[yellow]Falling back to manual mode.[/yellow]")
                self.effective_mode = "manual"
                self.mode = "manual"

    def _resolve_effective_mode(self, mode: str) -> str:
        """Resolve the effective LLM mode from the requested mode + phase config."""
        if mode == "api":
            if not self.api_key:
                console.print("[bold red]✗ API mode requested but ANTHROPIC_API_KEY not set.[/bold red]")
                raise ValueError("ANTHROPIC_API_KEY is required for API mode")
            return "api"

        if mode in ("manual", "local"):
            return mode

        if mode == "auto":
            # Legacy alias: API if a key is available, else manual.
            if self.api_key:
                return "api"
            console.print(
                "[yellow]No ANTHROPIC_API_KEY found. Running in manual mode — "
                "prompts will be exported for you to run manually.[/yellow]"
            )
            return "manual"

        if mode == "hybrid":
            is_dual_use = self.phase_config.get("dual_use", False)
            if is_dual_use:
                return "api" if self.api_key else "manual_with_warning"
            return "manual"

        return "manual"  # Unknown mode — fail safe to free/manual.

    @property
    def returns_real_response(self) -> bool:
        """True when analyze() yields real model output worth parsing.

        - api / local: the model answered programmatically.
        - manual with a live bridge (Web UI modal): the human pastes a real
          answer, so it is parseable too.
        - pure CLI manual: analyze() only exports a prompt and returns a
          placeholder string, so there is nothing to parse.
        """
        if self.effective_mode in ("api", "local"):
            return True
        return self.llm_bridge is not None

    def analyze(
        self,
        system_prompt: str,
        user_prompt: str,
        phase_name: str = "analysis",
        chunk_id: int = 0,
        max_tokens: int = 8000,
        temperature: float = 0.3,
    ) -> str:
        """Send a prompt to the LLM and return the response.

        Behavior depends on effective_mode:
        - "api": calls the Anthropic API directly
        - "local": calls Ollama/LM Studio
        - "manual_with_warning": exports the prompt, with a dual-use warning
        - "manual" (default/fallback): exports the prompt to a .md file
        """
        if self.effective_mode == "api":
            return self._call_api(system_prompt, user_prompt, max_tokens, temperature, phase_name)

        if self.effective_mode == "local":
            return self._call_local(system_prompt, user_prompt, max_tokens, temperature)

        if self.effective_mode == "manual_with_warning":
            console.print(
                "[bold yellow]⚠ DUAL-USE PHASE: This phase generates offensive content "
                "that Claude Code may reject. For best results, configure ANTHROPIC_API_KEY "
                "for automated analysis with CVP authorization.[/bold yellow]"
            )
            return self._export_prompt(system_prompt, user_prompt, phase_name, chunk_id)

        return self._export_prompt(system_prompt, user_prompt, phase_name, chunk_id)

    def _call_api(
        self,
        system_prompt: str,
        user_prompt: str,
        max_tokens: int,
        temperature: float,
        phase_name: str = "analysis",
    ) -> str:
        """Call the Anthropic API."""
        if not self.api_key:
            console.print("[red]  No API key configured. Set ANTHROPIC_API_KEY in .env[/red]")
            return self._export_prompt(system_prompt, user_prompt, "fallback", 0)

        console.print(f"[dim]  Calling {self.model}...[/dim]")

        try:
            response = self._client.messages.create(
                model=self.model,
                max_tokens=max_tokens,
                system=system_prompt,
                messages=[{"role": "user", "content": user_prompt}],
            )
            result = response.content[0].text
            console.print(f"[dim]  Response received ({len(result)} chars)[/dim]")
            self._log_usage(phase_name, getattr(response, "usage", None))
            return result

        except Exception as e:
            console.print(f"[bold red]✗ API call failed: {e}[/bold red]")
            console.print("[yellow]Falling back to manual mode for this request.[/yellow]")
            return self._export_prompt(system_prompt, user_prompt, "fallback", 0)

    def _log_usage(self, phase_name: str, usage) -> None:
        """Record token usage/cost to the ledger (best-effort, never raises)."""
        if self.ledger is None or usage is None:
            return
        try:
            self.ledger.log_api_call(
                scan_id=getattr(self, "scan_id", 0) or 0,
                phase=phase_name,
                agent="",
                model=self.model,
                tokens_in=getattr(usage, "input_tokens", 0) or 0,
                tokens_out=getattr(usage, "output_tokens", 0) or 0,
            )
        except Exception:
            pass

    def _call_local(
        self,
        system_prompt: str,
        user_prompt: str,
        max_tokens: int = 4000,
        temperature: float = 0.3,
    ) -> str:
        """Call a local model (Ollama/LM Studio) via its OpenAI-compatible API."""
        import httpx

        try:
            with httpx.Client(timeout=120) as client:
                response = client.post(
                    f"{self.local_url}/chat/completions",
                    json={
                        "model": self.local_model,
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": user_prompt},
                        ],
                        "max_tokens": max_tokens,
                        "temperature": temperature,
                    },
                )

                if response.status_code == 200:
                    data = response.json()
                    content = data["choices"][0]["message"]["content"]
                    console.print(f"[dim]  Local model responded ({len(content)} chars)[/dim]")
                    return content
                else:
                    console.print(
                        f"[red]  Local model error: {response.status_code} — {response.text[:200]}[/red]"
                    )
                    return ""

        except httpx.ConnectError:
            console.print(
                f"[red]  Cannot connect to local model at {self.local_url}. "
                f"Is Ollama running? Start with: ollama serve[/red]"
            )
            return ""
        except Exception as e:
            console.print(f"[red]  Local model error: {e}[/red]")
            return ""

    def _export_prompt(
        self,
        system_prompt: str,
        user_prompt: str,
        phase_name: str,
        chunk_id: int,
    ) -> str:
        """Export prompt to a file for manual execution."""
        if self.prompt_export_dir:
            self.prompt_export_dir.mkdir(parents=True, exist_ok=True)

            timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            filename = f"{phase_name}_chunk{chunk_id:02d}_{timestamp}.md"
            filepath = self.prompt_export_dir / filename

            # Guard against exporting a truncated/empty prompt. A phase whose
            # prompt assembly went wrong (missing system.md, an exception before
            # the context was built, an empty user prompt) would otherwise write a
            # misleading near-empty stub that looks like a valid export. Refuse to
            # do that silently: flag it loudly and record WHY in the file itself.
            missing = []
            if not (system_prompt or "").strip():
                missing.append("system_prompt")
            if not (user_prompt or "").strip():
                missing.append("user_prompt")
            if missing:
                console.print(
                    f"[bold red]  ✗ Prompt export for '{phase_name}' chunk {chunk_id} "
                    f"is incomplete — empty: {', '.join(missing)}. "
                    f"Writing an error marker instead of a silent stub.[/bold red]"
                )
                warning_banner = (
                    f"# Redblade — INCOMPLETE Prompt Export\n\n"
                    f"> **This export is invalid.** The following prompt part(s) were "
                    f"empty when the phase tried to export: **{', '.join(missing)}**.\n"
                    f">\n"
                    f"> This usually means prompt assembly failed before the content "
                    f"was ready (e.g. a missing prompt template under "
                    f"`redblade/prompts/{phase_name}/`, or an exception while building "
                    f"the consolidated context). Do NOT run this prompt — re-run the "
                    f"phase after fixing the cause.\n\n"
                    f"**Phase:** {phase_name}\n"
                    f"**Chunk:** {chunk_id}\n"
                    f"**Timestamp:** {timestamp}\n"
                )
                filepath.write_text(warning_banner, encoding="utf-8")
                return (
                    f"[MANUAL MODE] Prompt export for phase '{phase_name}' chunk "
                    f"{chunk_id} was INCOMPLETE (empty: {', '.join(missing)}). "
                    f"See {filepath} — re-run the phase after fixing prompt assembly."
                )

            content = (
                f"# Redblade — Manual Prompt Export\n\n"
                f"**Phase:** {phase_name}\n"
                f"**Chunk:** {chunk_id}\n"
                f"**Timestamp:** {timestamp}\n"
                f"**Model recommended:** {getattr(self, 'model', '') or 'claude-sonnet-4-6'}\n\n"
                f"---\n\n"
                f"## System Prompt\n\n"
                f"Copy this as the system/instructions prompt:\n\n"
                f"```\n{system_prompt}\n```\n\n"
                f"---\n\n"
                f"## User Prompt\n\n"
                f"Copy this as the user message:\n\n"
                f"```\n{user_prompt}\n```\n\n"
                f"---\n\n"
                f"## Instructions\n\n"
                f"1. Open Claude Code, ChatGPT, or any LLM\n"
                f"2. Paste the System Prompt as instructions\n"
                f"3. Paste the User Prompt as your message\n"
                f"4. Copy the response\n"
                f"5. Save it as `{phase_name}_chunk{chunk_id:02d}_response.md` "
                f"in the same directory as this file\n"
            )

            filepath.write_text(content, encoding="utf-8")

            # Verify the whole prompt actually landed on disk. Catches a truncated
            # write (interrupted process, full disk) before it silently becomes a
            # stale, partial prompt file downstream phases would trust.
            written = filepath.stat().st_size
            expected = len(content.encode("utf-8"))
            if written != expected:
                console.print(
                    f"[bold red]  ✗ Prompt export truncated: wrote {written} of "
                    f"{expected} bytes to {filepath}[/bold red]"
                )
            else:
                console.print(f"[yellow]  Prompt exported → {filepath}[/yellow]")

        placeholder = (
            f"[MANUAL MODE] Prompt exported for phase '{phase_name}' chunk {chunk_id}. "
            f"Run the prompt manually and save the response."
        )

        if getattr(self, "llm_bridge", None) is not None:
            return self.llm_bridge.request_response(
                phase_name=phase_name,
                chunk_id=chunk_id,
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                filepath=str(filepath) if self.prompt_export_dir else "",
                placeholder=placeholder,
            )

        return placeholder

    def parse_findings_from_response(self, response: str) -> list[dict]:
        """Parse structured findings from LLM response.

        Expects the LLM to return findings in this format:
```json
        [
            {
                "title": "SQL Injection in user search",
                "severity": "CRITICAL",
                "description": "...",
                "location": "api/users.py:142",
                "evidence": "...",
                "remediation": "..."
            }
        ]
```

        Also handles markdown-formatted findings as fallback.
        """
        # Try JSON parsing first
        try:
            # Find JSON array in the response
            start = response.find("[")
            end = response.rfind("]") + 1
            if start != -1 and end > start:
                json_str = response[start:end]
                findings = json.loads(json_str)
                if isinstance(findings, list):
                    return [self._normalize_finding(f) for f in findings if isinstance(f, dict)]
        except (json.JSONDecodeError, ValueError):
            pass

        # Fallback: try to find JSON blocks in markdown code fences
        import re
        json_blocks = re.findall(r"```(?:json)?\s*(\[[\s\S]*?\])\s*```", response)
        for block in json_blocks:
            try:
                findings = json.loads(block)
                if isinstance(findings, list):
                    return [self._normalize_finding(f) for f in findings if isinstance(f, dict)]
            except (json.JSONDecodeError, ValueError):
                continue

        # If nothing parsed, return empty
        console.print("[yellow]  Could not parse structured findings from response[/yellow]")
        return []

    # Fields beyond the basic six that specific phases look for (endpoint
    # mapping, vulnerability categorization, adversarial validation, etc).
    _KNOWN_EXTRA_FIELDS = (
        "category", "cwe", "verdict", "validation_notes",
        "shadow_api", "shadow_reason", "method", "path",
        "parameters", "auth", "framework", "notes",
    )

    def _normalize_finding(self, finding: dict) -> dict:
        """Ensure a finding dict has all required fields.

        Preserves every known field the phases rely on, and copies through
        any additional fields the LLM returns so nothing is silently dropped.
        """
        normalized = {
            "title": finding.get("title", "Unnamed Finding"),
            "severity": finding.get("severity", "MEDIUM").upper(),
            "description": finding.get("description", ""),
            "location": finding.get("location", finding.get("file", "")),
            "evidence": finding.get("evidence", finding.get("code", "")),
            "remediation": finding.get("remediation", finding.get("fix", "")),
        }

        for field in self._KNOWN_EXTRA_FIELDS:
            if field in finding:
                normalized[field] = finding[field]

        # Aliases already folded into the basic fields above — don't duplicate them.
        handled_keys = set(normalized.keys()) | {"file", "code", "fix"}
        for key, value in finding.items():
            if key not in handled_keys:
                normalized[key] = value

        return normalized
