"""SQLite ledger for scan tracking, cost analytics, and finding deduplication.

Stores:
- Scan history (target, phases, duration, finding counts)
- API call log (model, tokens in/out, cost estimate)
- Finding fingerprints (for cross-run dedup)

The ledger is best-effort: it must never crash a scan. Every public method
swallows database errors and degrades gracefully (returning 0/False/[] as
appropriate) rather than propagating an exception into the pipeline.
"""

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console

console = Console()

DB_PATH = Path("~/.redblade/ledger.db").expanduser()

# Approximate USD per-token rates by model (input, output).
COST_RATES = {
    "claude-sonnet-4-6": {"in": 3.0 / 1_000_000, "out": 15.0 / 1_000_000},
    "claude-opus-4-8": {"in": 15.0 / 1_000_000, "out": 75.0 / 1_000_000},
    "claude-haiku-4-5": {"in": 0.25 / 1_000_000, "out": 1.25 / 1_000_000},
}
_DEFAULT_RATE_KEY = "claude-sonnet-4-6"

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Ledger:
    """SQLite-based scan ledger."""

    def __init__(self, db_path: Path | None = None):
        self.db_path = Path(db_path) if db_path else DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        # check_same_thread=False: the web UI runs scans in a background thread
        # while API endpoints may read the ledger from the request thread.
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._init_schema()

    def _init_schema(self):
        """Create tables if they don't exist."""
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                source TEXT,
                phases TEXT,
                llm_mode TEXT,
                started_at TEXT,
                finished_at TEXT,
                duration_sec REAL,
                total_findings INTEGER DEFAULT 0,
                critical INTEGER DEFAULT 0,
                high INTEGER DEFAULT 0,
                medium INTEGER DEFAULT 0,
                low INTEGER DEFAULT 0,
                info INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS api_calls (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                phase TEXT,
                agent TEXT,
                model TEXT,
                tokens_in INTEGER,
                tokens_out INTEGER,
                cost_usd REAL,
                timestamp TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(id)
            );

            CREATE TABLE IF NOT EXISTS finding_hashes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                finding_hash TEXT UNIQUE,
                title TEXT,
                severity TEXT,
                location TEXT,
                first_seen TEXT,
                last_seen TEXT,
                times_seen INTEGER DEFAULT 1,
                FOREIGN KEY (scan_id) REFERENCES scans(id)
            );

            CREATE TABLE IF NOT EXISTS decisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                phase TEXT,
                iteration INTEGER,
                event TEXT,
                mode TEXT,
                detail TEXT,
                timestamp TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(id)
            );
            """
        )
        self.conn.commit()

    def start_scan(self, target: str, source: str, phases: list[str], llm_mode: str) -> int:
        """Record a new scan start. Returns scan_id (0 on failure)."""
        try:
            cursor = self.conn.execute(
                "INSERT INTO scans (target, source, phases, llm_mode, started_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (target, source, json.dumps(phases), llm_mode, _now()),
            )
            self.conn.commit()
            scan_id = cursor.lastrowid or 0
            console.print(f"[dim]  Ledger: scan #{scan_id} started[/dim]")
            return scan_id
        except sqlite3.Error as e:
            console.print(f"[dim]  Ledger: could not start scan ({e})[/dim]")
            return 0

    def end_scan(self, scan_id: int, findings: list[dict], duration_sec: float | None = None):
        """Record scan completion with a findings-severity summary."""
        counts = {sev: 0 for sev in SEVERITIES}
        for f in findings:
            sev = str(f.get("severity", "INFO")).upper()
            if sev in counts:
                counts[sev] += 1
        try:
            self.conn.execute(
                "UPDATE scans SET finished_at=?, duration_sec=?, total_findings=?, "
                "critical=?, high=?, medium=?, low=?, info=? WHERE id=?",
                (
                    _now(), duration_sec, len(findings),
                    counts["CRITICAL"], counts["HIGH"], counts["MEDIUM"],
                    counts["LOW"], counts["INFO"], scan_id,
                ),
            )
            self.conn.commit()
        except sqlite3.Error:
            pass

    def log_api_call(
        self, scan_id: int, phase: str, agent: str,
        model: str, tokens_in: int, tokens_out: int,
    ):
        """Log an API call with token counts and an estimated cost."""
        cost = self._estimate_cost(model, tokens_in, tokens_out)
        try:
            self.conn.execute(
                "INSERT INTO api_calls (scan_id, phase, agent, model, tokens_in, "
                "tokens_out, cost_usd, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (scan_id, phase, agent, model, tokens_in, tokens_out, cost, _now()),
            )
            self.conn.commit()
        except sqlite3.Error:
            pass

    def log_decision(
        self, scan_id: int, phase: str, iteration: int,
        event: str, mode: str, detail: dict | None = None,
    ):
        """Record one loop/agent decision for observability (pentagi-inspired).

        event is a short tag ('decision', 'tool_exec', 'stop', 'end', ...);
        detail is any JSON-serializable dict (tool, stop_reason, previews).
        Best-effort — never raises into the pipeline."""
        try:
            self.conn.execute(
                "INSERT INTO decisions (scan_id, phase, iteration, event, mode, "
                "detail, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    scan_id, phase, iteration, event, mode,
                    json.dumps(detail or {}, default=str), _now(),
                ),
            )
            self.conn.commit()
        except sqlite3.Error:
            pass

    def get_decisions(self, scan_id: int, limit: int = 200) -> list[dict]:
        """Return recorded decisions for a scan, oldest first (debugging/UI)."""
        try:
            cursor = self.conn.execute(
                "SELECT phase, iteration, event, mode, detail, timestamp "
                "FROM decisions WHERE scan_id=? ORDER BY id ASC LIMIT ?",
                (scan_id, limit),
            )
            rows = []
            for phase, iteration, event, mode, detail, ts in cursor.fetchall():
                try:
                    detail_obj = json.loads(detail) if detail else {}
                except (json.JSONDecodeError, ValueError):
                    detail_obj = {}
                rows.append({
                    "phase": phase, "iteration": iteration, "event": event,
                    "mode": mode, "detail": detail_obj, "timestamp": ts,
                })
            return rows
        except sqlite3.Error:
            return []

    def check_duplicate(self, finding: dict) -> bool:
        """Return True if this finding has been recorded before (cross-run dedup).
        Bumps last_seen/times_seen when a match is found."""
        finding_hash = self._hash_finding(finding)
        try:
            cursor = self.conn.execute(
                "SELECT times_seen FROM finding_hashes WHERE finding_hash=?",
                (finding_hash,),
            )
            row = cursor.fetchone()
            if row:
                self.conn.execute(
                    "UPDATE finding_hashes SET last_seen=?, times_seen=times_seen+1 "
                    "WHERE finding_hash=?",
                    (_now(), finding_hash),
                )
                self.conn.commit()
                return True
        except sqlite3.Error:
            pass
        return False

    def record_finding(self, scan_id: int, finding: dict):
        """Record a finding hash for future dedup (no-op if already present)."""
        finding_hash = self._hash_finding(finding)
        try:
            self.conn.execute(
                "INSERT INTO finding_hashes (scan_id, finding_hash, title, severity, "
                "location, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    scan_id, finding_hash, finding.get("title", ""),
                    finding.get("severity", ""), finding.get("location", ""),
                    _now(), _now(),
                ),
            )
            self.conn.commit()
        except sqlite3.IntegrityError:
            pass  # Already exists
        except sqlite3.Error:
            pass

    def get_cost_summary(self, scan_id: int | None = None) -> dict:
        """Get a cost/token summary for one scan or across all scans."""
        try:
            if scan_id:
                cursor = self.conn.execute(
                    "SELECT SUM(cost_usd), SUM(tokens_in), SUM(tokens_out), COUNT(*) "
                    "FROM api_calls WHERE scan_id=?",
                    (scan_id,),
                )
            else:
                cursor = self.conn.execute(
                    "SELECT SUM(cost_usd), SUM(tokens_in), SUM(tokens_out), COUNT(*) "
                    "FROM api_calls"
                )
            row = cursor.fetchone()
        except sqlite3.Error:
            row = (0, 0, 0, 0)
        return {
            "total_cost_usd": round(row[0] or 0, 4),
            "total_tokens_in": row[1] or 0,
            "total_tokens_out": row[2] or 0,
            "total_calls": row[3] or 0,
        }

    def get_scan_history(self, limit: int = 20) -> list[dict]:
        """Get recent scan history, newest first."""
        try:
            cursor = self.conn.execute(
                "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
            )
            columns = [d[0] for d in cursor.description]
            return [dict(zip(columns, row)) for row in cursor.fetchall()]
        except sqlite3.Error:
            return []

    def _hash_finding(self, finding: dict) -> str:
        """Generate a stable 16-char hash for a finding (for dedup)."""
        key = (
            f"{finding.get('title', '')}|"
            f"{finding.get('location', '')}|"
            f"{finding.get('severity', '')}"
        )
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def _estimate_cost(self, model: str, tokens_in: int, tokens_out: int) -> float:
        """Estimate API call cost in USD from token counts."""
        rate = COST_RATES.get(model, COST_RATES[_DEFAULT_RATE_KEY])
        return (tokens_in * rate["in"]) + (tokens_out * rate["out"])

    def close(self):
        """Close the database connection."""
        try:
            self.conn.close()
        except sqlite3.Error:
            pass
