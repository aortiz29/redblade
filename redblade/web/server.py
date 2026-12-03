"""FastAPI server for the Redblade Web UI."""

import io
import json
import re
import shutil
import threading
import uuid
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

import markdown as markdown_lib
from fastapi import FastAPI, Request, UploadFile, File
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, JSONResponse

from redblade import __version__
from redblade.config import PHASES, OUTPUT_DIR
from redblade.orchestrator import PipelineOrchestrator
from redblade.web.bridge import WebGuardrailBridge, WebLLMBridge

app = FastAPI(title="Redblade", version=__version__)

# Static files
STATIC_DIR = Path(__file__).parent / "static"
TEMPLATES_DIR = Path(__file__).parent / "templates"
UPLOADS_DIR = OUTPUT_DIR / "_uploads"

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# In-memory job registry — single-process web server, good enough for the
# "one operator running assessments from a browser" use case this UI serves.
# job_id -> {status, target, current_phase, phases_done, total_phases,
#            findings, log, guardrail_bridge, llm_bridge, thread, error}
active_scans: dict[str, dict] = {}
_scans_lock = threading.Lock()


_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


class _LogCapture(io.TextIOBase):
    """Captures rich console output into a job's rolling log buffer instead
    of (or in addition to) stdout, so the Web UI can show a live log."""

    def __init__(self, job: dict, real_stdout):
        self.job = job
        self.real_stdout = real_stdout

    def write(self, text: str) -> int:
        self.real_stdout.write(text)
        for line in text.splitlines():
            line = _ANSI_RE.sub("", line).strip()
            if not line:
                continue
            self.job["log"].append(
                f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] {line}"
            )
            if len(self.job["log"]) > 500:
                del self.job["log"][: len(self.job["log"]) - 500]
        return len(text)

    def flush(self):
        self.real_stdout.flush()


def _new_job(target: str) -> str:
    job_id = str(uuid.uuid4())
    active_scans[job_id] = {
        "id": job_id,
        "target": target,
        "status": "running",
        "current_phase": "",
        "phases_done": [],
        "total_phases": 0,
        "findings": {},
        "log": [],
        "guardrail_bridge": WebGuardrailBridge(),
        "llm_bridge": WebLLMBridge(),
        "thread": None,
        "error": "",
        "started_at": datetime.now(timezone.utc).isoformat(),
    }
    return job_id


def _run_orchestrator(job_id: str, kwargs: dict):
    job = active_scans[job_id]
    job["total_phases"] = len(kwargs.get("phases") or list(PHASES.keys()))

    def on_phase_start(phase_name: str):
        job["current_phase"] = phase_name

    def on_phase_complete(phase_name: str, summary: dict):
        job["phases_done"].append(phase_name)
        job["current_phase"] = ""
        for sev, count in summary.get("severities", {}).items():
            job["findings"][sev] = job["findings"].get(sev, 0) + count

    import sys
    real_stdout = sys.stdout
    try:
        sys.stdout = _LogCapture(job, real_stdout)
        orchestrator = PipelineOrchestrator(
            **kwargs,
            approval_bridge=job["guardrail_bridge"],
            llm_bridge=job["llm_bridge"],
            on_phase_start=on_phase_start,
            on_phase_complete=on_phase_complete,
        )
        orchestrator.run()
        job["status"] = "done"
    except Exception as e:
        job["status"] = "error"
        job["error"] = str(e)
    finally:
        sys.stdout = real_stdout


@app.get("/", response_class=HTMLResponse)
async def index():
    """Serve the main dashboard."""
    index_path = TEMPLATES_DIR / "index.html"
    if index_path.exists():
        return index_path.read_text(encoding="utf-8")
    return "<h1>Redblade</h1><p>Web UI coming soon.</p>"


@app.get("/api/phases")
async def get_phases():
    """Return available phases."""
    return {"phases": PHASES}


@app.post("/api/scan")
async def start_scan(request: Request):
    """Start a new assessment (runs in a background thread)."""
    data = await request.json()

    target = (data.get("target") or "").strip()
    source = (data.get("source") or "").strip()
    if not target or not source:
        return JSONResponse({"error": "target and source are required"}, status_code=400)

    with _scans_lock:
        if any(j["status"] == "running" for j in active_scans.values()):
            return JSONResponse(
                {"error": "A scan is already running. Wait for it to finish."},
                status_code=409,
            )
        job_id = _new_job(target)

    phases = data.get("phases") or list(PHASES.keys())

    kwargs = {
        "target": target,
        "source": source,
        "phases": phases,
        "target_url": data.get("target_url", ""),
        "llm_mode": data.get("llm_mode", "hybrid"),
        "model": data.get("model", ""),
        "model_local": data.get("model_local", ""),
        "interactive": False,  # web UI always routes through the bridges
        "accepted_risks": data.get("accepted_risks", ""),
        "bounty_mode": bool(data.get("bounty", False)),
        "auth_token": data.get("auth_token", ""),
        "known_endpoints": data.get("endpoints", ""),
    }

    thread = threading.Thread(target=_run_orchestrator, args=(job_id, kwargs), daemon=True)
    active_scans[job_id]["thread"] = thread
    thread.start()

    return {"job_id": job_id}


@app.get("/api/scan/{job_id}/status")
async def scan_status(job_id: str):
    """Get current scan status for polling."""
    job = active_scans.get(job_id)
    if not job:
        return JSONResponse({"error": "Unknown job_id"}, status_code=404)

    return {
        "job_id": job_id,
        "status": job["status"],
        "target": job["target"],
        "current_phase": job["current_phase"],
        "phases_done": job["phases_done"],
        "total_phases": job["total_phases"],
        "findings": job["findings"],
        "log_lines": job["log"][-50:],
        "pending_approvals": job["guardrail_bridge"].snapshot(),
        "pending_llm_prompts": [
            {k: v for k, v in p.items() if k != "system_prompt" and k != "user_prompt"}
            | {"system_prompt_preview": p["system_prompt"], "user_prompt_preview": p["user_prompt"]}
            for p in job["llm_bridge"].snapshot()
        ],
        "error": job["error"],
    }


@app.post("/api/scan/{job_id}/approve")
async def approve_action(job_id: str, request: Request):
    """Approve or deny a pending guardrail phase/action approval."""
    job = active_scans.get(job_id)
    if not job:
        return JSONResponse({"error": "Unknown job_id"}, status_code=404)

    data = await request.json()
    approval_id = data.get("approval_id")
    decision = data.get("decision", False)  # True | False | "deny_all"

    ok = job["guardrail_bridge"].approve(approval_id, decision)
    return {"ok": ok}


@app.post("/api/scan/{job_id}/llm-response")
async def submit_llm_response(job_id: str, request: Request):
    """Submit a Claude Code response (or skip) for a pending manual-mode prompt."""
    job = active_scans.get(job_id)
    if not job:
        return JSONResponse({"error": "Unknown job_id"}, status_code=404)

    data = await request.json()
    prompt_id = data.get("prompt_id")

    if data.get("skip"):
        ok = job["llm_bridge"].skip(prompt_id)
    else:
        ok = job["llm_bridge"].submit(prompt_id, data.get("response", ""))
    return {"ok": ok}


@app.post("/api/scan/{job_id}/cancel")
async def cancel_scan(job_id: str):
    """Mark one scan cancelled. The worker thread is daemonic and cannot be
    force-killed, but flipping the status frees the 'already running' guard
    and lets the UI stop polling a job that hung."""
    job = active_scans.get(job_id)
    if not job:
        return JSONResponse({"error": "Unknown job_id"}, status_code=404)
    if job["status"] == "running":
        job["status"] = "cancelled"
        job["error"] = "Cancelled by user"
    return {"ok": True, "status": job["status"]}


@app.post("/api/scans/reset")
async def reset_running_scans():
    """Cancel every still-'running' job to clear a stuck scan that is blocking
    new ones (the 'A scan is already running' 409)."""
    cancelled = []
    for jid, job in active_scans.items():
        if job["status"] == "running":
            job["status"] = "cancelled"
            job["error"] = "Cancelled by user (reset)"
            cancelled.append(jid)
    return {"ok": True, "cancelled": cancelled}


@app.post("/api/upload")
async def upload_file(file: UploadFile = File(...)):
    """Accept a ZIP (source) or CSV (batch) upload; returns the saved path
    so the frontend can pass it back as `source` / `batch` on /api/scan."""
    UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
    safe_name = f"{uuid.uuid4().hex}_{Path(file.filename or 'upload').name}"
    dest = UPLOADS_DIR / safe_name
    with dest.open("wb") as f:
        shutil.copyfileobj(file.file, f)
    return {"path": str(dest)}


@app.get("/api/history")
async def get_history():
    """Return list of past assessments from redblade-outputs/."""
    history = []
    if OUTPUT_DIR.exists():
        for entry in sorted(OUTPUT_DIR.iterdir(), reverse=True):
            if entry.is_dir() and entry.name != "_uploads":
                metadata_path = entry / "metadata.json"
                if metadata_path.exists():
                    try:
                        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
                    except (json.JSONDecodeError, OSError):
                        continue
                    metadata["target"] = metadata.get("target", entry.name)
                    history.append(metadata)
    return {"history": history}


@app.delete("/api/history/{target}")
async def delete_history(target: str):
    """Delete a past assessment's output directory."""
    target_dir = OUTPUT_DIR / target
    if not target_dir.exists() or not target_dir.is_dir():
        return JSONResponse({"error": "Assessment not found"}, status_code=404)
    shutil.rmtree(target_dir)
    return {"ok": True}


@app.get("/api/report/{target}")
async def get_report(target: str):
    """Return the contents of a specific assessment's reports."""
    target_dir = OUTPUT_DIR / target
    if not target_dir.exists():
        return JSONResponse({"error": "Assessment not found"}, status_code=404)

    reports = {}
    for md_file in sorted(target_dir.glob("*.md")):
        reports[md_file.name] = md_file.read_text(encoding="utf-8")

    metadata = {}
    metadata_path = target_dir / "metadata.json"
    if metadata_path.exists():
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))

    return {"target": target, "metadata": metadata, "reports": reports}


@app.get("/api/report/{target}/{filename}")
async def get_report_file(target: str, filename: str):
    """Return a single .md report file, both as raw markdown and pre-rendered
    HTML, so the frontend can pick whichever it prefers."""
    target_dir = OUTPUT_DIR / target
    file_path = (target_dir / filename).resolve()

    # Guard against path traversal — the resolved file must stay inside target_dir.
    if target_dir.resolve() not in file_path.parents or not file_path.exists():
        return JSONResponse({"error": "Report file not found"}, status_code=404)

    raw = file_path.read_text(encoding="utf-8")
    html = markdown_lib.markdown(raw, extensions=["fenced_code", "tables"])
    return {"filename": filename, "markdown": raw, "html": html}


@app.post("/api/ask")
async def interrogation(request: Request):
    """Interrogation chat endpoint — answers questions about a completed assessment."""
    data = await request.json()
    target = (data.get("target") or "").strip()
    question = (data.get("question") or "").strip()

    if not target or not question:
        return JSONResponse({"error": "target and question are required"}, status_code=400)

    target_dir = OUTPUT_DIR / target
    if not target_dir.exists():
        return JSONResponse({"error": "Assessment not found"}, status_code=404)

    context_parts = []
    for md_file in sorted(target_dir.glob("*.md")):
        content = md_file.read_text(encoding="utf-8")
        context_parts.append(f"## {md_file.name}\n\n{content[:3000]}")

    if not context_parts:
        return JSONResponse({"error": "No assessment results found for this target"}, status_code=404)

    from redblade.core.llm_client import LLMClient

    llm = LLMClient(mode="hybrid", phase_config={"dual_use": False})
    system_prompt = (
        "You are Redblade's interrogation assistant. You have access to scan results "
        "for a security assessment. Answer the user's questions based on the data.\n\n"
        "If asked 'why didn't you find X?', explain:\n"
        "1. Whether the vulnerability type was in scope\n"
        "2. Whether the relevant code/endpoints were analyzed\n"
        "3. What would need to change to find it (more phases, deeper scan, etc.)"
    )
    full_context = "\n\n---\n\n".join(context_parts)
    answer = llm.analyze(
        system_prompt=system_prompt,
        user_prompt=f"## Assessment Data for '{target}'\n\n{full_context}\n\n## Question\n\n{question}",
        phase_name="interrogation",
        max_tokens=2000,
    )
    return {"answer": answer}
