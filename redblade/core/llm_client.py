"""LLM client — Anthropic API with fallback to manual prompt export."""

import json
from pathlib import Path
from datetime import datetime, timezone

from rich.console import Console

from redblade.config import ANTHROPIC_API_KEY, LLM_MODEL

console = Console()


class LLMClient:
    """Unified LLM client with auto (API) and manual (prompt export) modes."""

    def __init__(self, mode: str = "auto", output_dir: Path | None = None):
        """
        Args:
            mode: "auto" (use API if key available, else manual),
                  "api" (force API, fail if no key),
                  "manual" (always export prompts, never call API)
            output_dir: directory to save exported prompts in manual mode
        """
        self.output_dir = output_dir
        self.prompt_export_dir = (output_dir / "prompts") if output_dir else None

        # Determine effective mode
        if mode == "auto":
            if ANTHROPIC_API_KEY:
                self.mode = "api"
            else:
                self.mode = "manual"
                console.print(
                    "[yellow]No ANTHROPIC_API_KEY found. Running in manual mode — "
                    "prompts will be exported for you to run manually.[/yellow]"
                )
        elif mode == "api" and not ANTHROPIC_API_KEY:
            console.print("[bold red]✗ API mode requested but ANTHROPIC_API_KEY not set.[/bold red]")
            raise ValueError("ANTHROPIC_API_KEY is required for API mode")
        else:
            self.mode = mode

        # Initialize API client if in API mode
        self._client = None
        if self.mode == "api":
            try:
                import anthropic
                self._client = anthropic.Anthropic(api_key=ANTHROPIC_API_KEY)
            except ImportError:
                console.print(
                    "[yellow]anthropic package not installed. "
                    "Install with: pip install anthropic[/yellow]"
                )
                console.print("[yellow]Falling back to manual mode.[/yellow]")
                self.mode = "manual"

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

        In API mode: calls the Anthropic API directly.
        In manual mode: saves the prompt to a file and returns a placeholder.
        """
        if self.mode == "api":
            return self._call_api(system_prompt, user_prompt, max_tokens, temperature)
        else:
            return self._export_prompt(system_prompt, user_prompt, phase_name, chunk_id)

    def _call_api(
        self,
        system_prompt: str,
        user_prompt: str,
        max_tokens: int,
        temperature: float,
    ) -> str:
        """Call the Anthropic API."""
        console.print(f"[dim]  Calling {LLM_MODEL}...[/dim]")

        try:
            response = self._client.messages.create(
                model=LLM_MODEL,
                max_tokens=max_tokens,
                temperature=temperature,
                system=system_prompt,
                messages=[{"role": "user", "content": user_prompt}],
            )
            result = response.content[0].text
            console.print(f"[dim]  Response received ({len(result)} chars)[/dim]")
            return result

        except Exception as e:
            console.print(f"[bold red]✗ API call failed: {e}[/bold red]")
            console.print("[yellow]Falling back to manual mode for this request.[/yellow]")
            return self._export_prompt(system_prompt, user_prompt, "fallback", 0)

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
                f"**Model recommended:** {LLM_MODEL}\n\n"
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

        return (
            f"[MANUAL MODE] Prompt exported for phase '{phase_name}' chunk {chunk_id}. "
            f"Run the prompt manually and save the response."
        )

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
