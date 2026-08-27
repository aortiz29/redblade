"""FastAPI server for the Redblade Web UI."""

import json
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse

from redblade import __version__
from redblade.config import PHASES, OUTPUT_DIR

app = FastAPI(title="Redblade", version=__version__)

# Static files
STATIC_DIR = Path(__file__).parent / "static"
TEMPLATES_DIR = Path(__file__).parent / "templates"

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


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


@app.get("/api/history")
async def get_history():
    """Return list of past assessments from redblade-outputs/."""
    history = []
    if OUTPUT_DIR.exists():
        for entry in sorted(OUTPUT_DIR.iterdir(), reverse=True):
            if entry.is_dir():
                metadata_path = entry / "metadata.json"
                if metadata_path.exists():
                    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
                    history.append(metadata)
    return {"history": history}


@app.get("/api/report/{target}")
async def get_report(target: str):
    """Return the contents of a specific assessment's reports."""
    target_dir = OUTPUT_DIR / target
    if not target_dir.exists():
        return {"error": "Assessment not found"}

    reports = {}
    for md_file in sorted(target_dir.glob("*.md")):
        reports[md_file.stem] = md_file.read_text(encoding="utf-8")

    metadata = {}
    metadata_path = target_dir / "metadata.json"
    if metadata_path.exists():
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))

    return {"target": target, "metadata": metadata, "reports": reports}
