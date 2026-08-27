"""Guards against silent truncated/empty prompt exports (llm_client._export_prompt)."""

from pathlib import Path

from redblade.core.llm_client import LLMClient


def _manual_client(tmp_path: Path) -> LLMClient:
    c = LLMClient.__new__(LLMClient)          # bypass API init
    c.mode = "manual"
    c.output_dir = tmp_path
    c.prompt_export_dir = tmp_path / "prompts"
    c._client = None
    return c


def test_full_prompt_exports_completely(tmp_path):
    c = _manual_client(tmp_path)
    c._export_prompt("system text here", "user text here", "threat-modeling", 0)
    f = next((tmp_path / "prompts").glob("threat-modeling_chunk00_*.md"))
    body = f.read_text()
    assert body.startswith("# Redblade — Manual Prompt Export")
    assert "system text here" in body and "user text here" in body
    assert f.stat().st_size > 100


def test_empty_prompt_writes_error_marker_not_stub(tmp_path):
    c = _manual_client(tmp_path)
    # Empty system prompt (the failure the truncated 3-byte file resembled).
    c._export_prompt("", "user text", "threat-modeling", 0)
    f = next((tmp_path / "prompts").glob("threat-modeling_chunk00_*.md"))
    body = f.read_text()
    # Never a misleading near-empty stub: it is a clearly-labeled INCOMPLETE export.
    assert body.startswith("# Redblade — INCOMPLETE Prompt Export")
    assert "system_prompt" in body
    assert f.stat().st_size > 100
    assert body.strip() != "#"
