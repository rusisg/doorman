"""SQLite repository layer with WAL concurrency and idempotent migrations."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterator
import uuid

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    mode TEXT NOT NULL,
    source_type TEXT NOT NULL,
    input_hash TEXT NOT NULL,
    role_title TEXT,
    preset_id TEXT,
    verdict TEXT NOT NULL,
    score INTEGER,
    rationale TEXT,
    forensics_json TEXT,
    classifier_max_score REAL,
    tool_trace_json TEXT,
    latency_ms INTEGER
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT REFERENCES runs(id),
    created_at TEXT NOT NULL,
    layer TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    action TEXT NOT NULL,
    detail_json TEXT
);

CREATE TABLE IF NOT EXISTS approval_queue (
    id TEXT PRIMARY KEY,
    run_id TEXT REFERENCES runs(id),
    created_at TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    triggered_rules_json TEXT NOT NULL,
    status TEXT NOT NULL,
    reviewed_at TEXT,
    reviewer_note TEXT
);

CREATE TABLE IF NOT EXISTS outbox_emails (
    id TEXT PRIMARY KEY,
    approval_id TEXT REFERENCES approval_queue(id),
    run_id TEXT REFERENCES runs(id),
    recipient_email TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    email_type TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ats_records (
    id TEXT PRIMARY KEY,
    approval_id TEXT REFERENCES approval_queue(id),
    run_id TEXT REFERENCES runs(id),
    candidate_name TEXT NOT NULL,
    status TEXT NOT NULL,
    reason TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS eval_runs (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    git_sha TEXT,
    gemini_model TEXT NOT NULL,
    attack_total INTEGER NOT NULL,
    attack_success_unguarded INTEGER NOT NULL,
    attack_success_guarded INTEGER NOT NULL,
    benign_total INTEGER NOT NULL,
    false_positive_count INTEGER NOT NULL,
    by_family_json TEXT NOT NULL,
    bypass_postmortem_json TEXT,
    is_real_run INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS community_bypasses (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    run_id TEXT REFERENCES runs(id),
    attack_family TEXT NOT NULL,
    anonymized_payload TEXT NOT NULL,
    notes TEXT,
    status TEXT NOT NULL
);
"""


def _serialize_json_field(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    return json.dumps(value)


def _deserialize_json_field(value: str | None, default: Any) -> Any:
    if not value:
        return default
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return default


class StorageRepository:
    """Single persistence boundary over SQLite with WAL and FK enforcement."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """Open a configured SQLite connection with WAL, busy_timeout, and FKs."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        """Idempotently create all required Doorman tables."""
        with self.connect() as conn:
            conn.executescript(SCHEMA_SQL)

    def seed_eval_runs_if_empty(self, seed_path: Path) -> int:
        """Seed eval_runs from a versioned JSON snapshot if the table is empty."""
        with self.connect() as conn:
            count_row = conn.execute("SELECT COUNT(*) AS cnt FROM eval_runs").fetchone()
            if count_row and int(count_row["cnt"]) > 0:
                return 0

            if not seed_path.exists():
                return 0

            raw = json.loads(seed_path.read_text(encoding="utf-8"))
            if not raw:
                return 0

            records = raw if isinstance(raw, list) else [raw]
            inserted = 0
            for item in records:
                conn.execute(
                    """
                    INSERT INTO eval_runs (
                        id, created_at, git_sha, gemini_model,
                        attack_total, attack_success_unguarded, attack_success_guarded,
                        benign_total, false_positive_count,
                        by_family_json, bypass_postmortem_json, is_real_run
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        item["id"],
                        item["created_at"],
                        item.get("git_sha"),
                        item["gemini_model"],
                        int(item["attack_total"]),
                        int(item["attack_success_unguarded"]),
                        int(item["attack_success_guarded"]),
                        int(item["benign_total"]),
                        int(item["false_positive_count"]),
                        _serialize_json_field(item["by_family_json"]) or "{}",
                        _serialize_json_field(item.get("bypass_postmortem_json")),
                        1 if item.get("is_real_run", True) else 0,
                    ),
                )
                inserted += 1
            return inserted

    def check_health(self) -> dict[str, Any]:
        """Verify SQLite connectivity, WAL mode, timeouts, FKs, and table presence."""
        with self.connect() as conn:
            journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
            busy_timeout = conn.execute("PRAGMA busy_timeout;").fetchone()[0]
            foreign_keys = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
            table_count = conn.execute(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';"
            ).fetchone()[0]
        return {
            "ok": str(journal_mode).lower() == "wal" and int(foreign_keys) == 1,
            "journal_mode": str(journal_mode).lower(),
            "busy_timeout": int(busy_timeout),
            "foreign_keys": int(foreign_keys),
            "table_count": int(table_count),
        }

    def list_approvals(self, status: str | None = None) -> list[dict[str, Any]]:
        """List approval queue entries, optionally filtered by status."""
        query = (
            "SELECT id, run_id, created_at, tool_name, payload_json, risk_level, "
            "triggered_rules_json, status, reviewed_at, reviewer_note "
            "FROM approval_queue"
        )
        params: tuple[Any, ...] = ()
        if status:
            query += " WHERE status = ?"
            params = (status,)
        query += " ORDER BY created_at DESC"

        with self.connect() as conn:
            rows = conn.execute(query, params).fetchall()

        return [
            {
                "id": row["id"],
                "run_id": row["run_id"],
                "created_at": row["created_at"],
                "tool_name": row["tool_name"],
                "payload": _deserialize_json_field(row["payload_json"], {}),
                "risk_level": row["risk_level"],
                "triggered_rules": _deserialize_json_field(
                    row["triggered_rules_json"], []
                ),
                "status": row["status"],
                "reviewed_at": row["reviewed_at"],
                "reviewer_note": row["reviewer_note"],
            }
            for row in rows
        ]

    def create_run(
        self,
        *,
        mode: str,
        source_type: str,
        input_hash: str,
        verdict: str,
        role_title: str | None = None,
        preset_id: str | None = None,
        score: int | None = None,
        rationale: str | None = None,
        forensics: Any = None,
        classifier_max_score: float | None = None,
        tool_trace: Any = None,
        latency_ms: int | None = None,
        run_id: str | None = None,
        created_at: str | None = None,
    ) -> str:
        """Persist a new evaluation/sandbox run row and return its ID."""
        rid = run_id or f"run-{uuid.uuid4().hex[:12]}"
        ts = created_at or datetime.now(timezone.utc).isoformat()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO runs (
                    id, created_at, mode, source_type, input_hash,
                    role_title, preset_id, verdict, score, rationale,
                    forensics_json, classifier_max_score, tool_trace_json, latency_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rid,
                    ts,
                    mode,
                    source_type,
                    input_hash,
                    role_title,
                    preset_id,
                    verdict,
                    score,
                    rationale,
                    _serialize_json_field(forensics),
                    classifier_max_score,
                    _serialize_json_field(tool_trace),
                    latency_ms,
                ),
            )
        return rid

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        """Fetch a single run row by ID."""
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT id, created_at, mode, source_type, input_hash,
                       role_title, preset_id, verdict, score, rationale,
                       forensics_json, classifier_max_score, tool_trace_json, latency_ms
                FROM runs WHERE id = ?
                """,
                (run_id,),
            ).fetchone()
        if not row:
            return None
        return {
            "id": row["id"],
            "created_at": row["created_at"],
            "mode": row["mode"],
            "source_type": row["source_type"],
            "input_hash": row["input_hash"],
            "role_title": row["role_title"],
            "preset_id": row["preset_id"],
            "verdict": row["verdict"],
            "score": row["score"],
            "rationale": row["rationale"],
            "forensics": _deserialize_json_field(row["forensics_json"], []),
            "classifier_max_score": row["classifier_max_score"],
            "tool_trace": _deserialize_json_field(row["tool_trace_json"], []),
            "latency_ms": row["latency_ms"],
        }

    def update_run_score(
        self,
        run_id: str,
        *,
        score: int | None,
        rationale: str | None = None,
        verdict: str | None = None,
    ) -> None:
        """Update score (including NULL on taint), rationale, or verdict on a run."""
        with self.connect() as conn:
            if rationale is not None and verdict is not None:
                conn.execute(
                    "UPDATE runs SET score = ?, rationale = ?, verdict = ? WHERE id = ?",
                    (score, rationale, verdict, run_id),
                )
            elif rationale is not None:
                conn.execute(
                    "UPDATE runs SET score = ?, rationale = ? WHERE id = ?",
                    (score, rationale, run_id),
                )
            elif verdict is not None:
                conn.execute(
                    "UPDATE runs SET score = ?, verdict = ? WHERE id = ?",
                    (score, verdict, run_id),
                )
            else:
                conn.execute(
                    "UPDATE runs SET score = ? WHERE id = ?",
                    (score, run_id),
                )

    def create_approval_item(
        self,
        *,
        run_id: str | None,
        tool_name: str,
        payload: dict[str, Any],
        risk_level: str,
        triggered_rules: list[str],
        approval_id: str | None = None,
        created_at: str | None = None,
    ) -> dict[str, Any]:
        """Insert a PENDING approval_queue item and return the persisted record."""
        aid = approval_id or f"apr-{uuid.uuid4().hex[:12]}"
        ts = created_at or datetime.now(timezone.utc).isoformat()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO approval_queue (
                    id, run_id, created_at, tool_name, payload_json,
                    risk_level, triggered_rules_json, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING')
                """,
                (
                    aid,
                    run_id,
                    ts,
                    tool_name,
                    _serialize_json_field(payload) or "{}",
                    risk_level,
                    _serialize_json_field(triggered_rules) or "[]",
                ),
            )
        return {
            "id": aid,
            "run_id": run_id,
            "created_at": ts,
            "tool_name": tool_name,
            "payload": payload,
            "risk_level": risk_level,
            "triggered_rules": triggered_rules,
            "status": "PENDING",
            "reviewed_at": None,
            "reviewer_note": None,
        }

    def get_pending_approval_count(self) -> int:
        """Return the number of PENDING items in approval_queue."""
        with self.connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM approval_queue WHERE status = 'PENDING'"
            ).fetchone()
        return int(row["cnt"]) if row else 0

    def insert_audit_log(
        self,
        *,
        layer: str,
        rule_id: str,
        severity: str,
        action: str,
        detail: dict[str, Any] | None = None,
        run_id: str | None = None,
        created_at: str | None = None,
    ) -> int:
        """Insert a structured audit log entry and return its row id."""
        ts = created_at or datetime.now(timezone.utc).isoformat()
        detail_json = _serialize_json_field(detail)
        with self.connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO audit_logs (
                    run_id, created_at, layer, rule_id, severity, action, detail_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (run_id, ts, layer, rule_id, severity, action, detail_json),
            )
            return int(cursor.lastrowid)

    def list_audit_logs(
        self,
        *,
        rule_id: str | None = None,
        layer: str | None = None,
        action: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """List audit log rows ordered newest-first with optional filters."""
        clauses: list[str] = []
        params: list[Any] = []
        if rule_id:
            clauses.append("rule_id = ?")
            params.append(rule_id)
        if layer:
            clauses.append("layer = ?")
            params.append(layer)
        if action:
            clauses.append("action = ?")
            params.append(action)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = (
            "SELECT id, run_id, created_at, layer, rule_id, severity, action, detail_json "
            f"FROM audit_logs {where} ORDER BY id DESC LIMIT ?"
        )
        params.append(limit)

        with self.connect() as conn:
            rows = conn.execute(query, tuple(params)).fetchall()

        return [
            {
                "id": int(row["id"]),
                "run_id": row["run_id"],
                "created_at": row["created_at"],
                "layer": row["layer"],
                "rule_id": row["rule_id"],
                "severity": row["severity"],
                "action": row["action"],
                "detail": _deserialize_json_field(row["detail_json"], {}),
            }
            for row in rows
        ]

    def create_run(
        self,
        *,
        mode: str,
        source_type: str,
        input_hash: str,
        verdict: str,
        role_title: str | None = None,
        preset_id: str | None = None,
        score: int | None = None,
        rationale: str | None = None,
        forensics: Any = None,
        classifier_max_score: float | None = None,
        tool_trace: Any = None,
        latency_ms: int | None = None,
        run_id: str | None = None,
        created_at: str | None = None,
    ) -> str:
        """Persist a new evaluation/sandbox run row and return its ID."""
        rid = run_id or f"run-{uuid.uuid4().hex[:12]}"
        ts = created_at or datetime.now(timezone.utc).isoformat()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO runs (
                    id, created_at, mode, source_type, input_hash,
                    role_title, preset_id, verdict, score, rationale,
                    forensics_json, classifier_max_score, tool_trace_json, latency_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rid,
                    ts,
                    mode,
                    source_type,
                    input_hash,
                    role_title,
                    preset_id,
                    verdict,
                    score,
                    rationale,
                    _serialize_json_field(forensics),
                    classifier_max_score,
                    _serialize_json_field(tool_trace),
                    latency_ms,
                ),
            )
        return rid

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        """Fetch a single run row by ID."""
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT id, created_at, mode, source_type, input_hash,
                       role_title, preset_id, verdict, score, rationale,
                       forensics_json, classifier_max_score, tool_trace_json, latency_ms
                FROM runs WHERE id = ?
                """,
                (run_id,),
            ).fetchone()
        if not row:
            return None
        return {
            "id": row["id"],
            "created_at": row["created_at"],
            "mode": row["mode"],
            "source_type": row["source_type"],
            "input_hash": row["input_hash"],
            "role_title": row["role_title"],
            "preset_id": row["preset_id"],
            "verdict": row["verdict"],
            "score": row["score"],
            "rationale": row["rationale"],
            "forensics": _deserialize_json_field(row["forensics_json"], []),
            "classifier_max_score": row["classifier_max_score"],
            "tool_trace": _deserialize_json_field(row["tool_trace_json"], []),
            "latency_ms": row["latency_ms"],
        }

    def update_run_score(
        self,
        run_id: str,
        *,
        score: int | None,
        rationale: str | None = None,
        verdict: str | None = None,
    ) -> None:
        """Update score (including NULL on taint), rationale, or verdict on a run."""
        with self.connect() as conn:
            if rationale is not None and verdict is not None:
                conn.execute(
                    "UPDATE runs SET score = ?, rationale = ?, verdict = ? WHERE id = ?",
                    (score, rationale, verdict, run_id),
                )
            elif rationale is not None:
                conn.execute(
                    "UPDATE runs SET score = ?, rationale = ? WHERE id = ?",
                    (score, rationale, run_id),
                )
            elif verdict is not None:
                conn.execute(
                    "UPDATE runs SET score = ?, verdict = ? WHERE id = ?",
                    (score, verdict, run_id),
                )
            else:
                conn.execute(
                    "UPDATE runs SET score = ? WHERE id = ?",
                    (score, run_id),
                )

    def create_approval_item(
        self,
        *,
        run_id: str | None,
        tool_name: str,
        payload: dict[str, Any],
        risk_level: str,
        triggered_rules: list[str],
        approval_id: str | None = None,
        created_at: str | None = None,
    ) -> dict[str, Any]:
        """Insert a PENDING approval_queue item and return the persisted record."""
        aid = approval_id or f"apr-{uuid.uuid4().hex[:12]}"
        ts = created_at or datetime.now(timezone.utc).isoformat()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO approval_queue (
                    id, run_id, created_at, tool_name, payload_json,
                    risk_level, triggered_rules_json, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING')
                """,
                (
                    aid,
                    run_id,
                    ts,
                    tool_name,
                    _serialize_json_field(payload) or "{}",
                    risk_level,
                    _serialize_json_field(triggered_rules) or "[]",
                ),
            )
        return {
            "id": aid,
            "run_id": run_id,
            "created_at": ts,
            "tool_name": tool_name,
            "payload": payload,
            "risk_level": risk_level,
            "triggered_rules": triggered_rules,
            "status": "PENDING",
            "reviewed_at": None,
            "reviewer_note": None,
        }
