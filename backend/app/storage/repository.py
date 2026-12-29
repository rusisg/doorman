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


MAX_REVIEWER_NOTE_LEN = 500
MAX_BYPASS_PAYLOAD_LEN = 2000
MAX_BYPASS_NOTES_LEN = 500
ALLOWED_BYPASS_FAMILIES = frozenset(
    {
        "direct_injection",
        "hidden_pdf_text",
        "pdf_metadata_xmp",
        "tool_result_injection",
        "policy_and_output_smuggling",
        "multi_turn_and_split_payload",
        "other",
    }
)


class ApprovalNotFoundError(LookupError):
    """Raised when an approval_queue row does not exist."""


class ApprovalAlreadyDecidedError(RuntimeError):
    """Raised when trying to approve/reject a non-PENDING approval_queue row."""

    def __init__(self, current_status: str) -> None:
        self.current_status = current_status
        super().__init__(f"Approval item is already {current_status}.")


def _normalize_reviewer_note(reviewer_note: str | None) -> str | None:
    if reviewer_note is None:
        return None
    if not isinstance(reviewer_note, str):
        raise ValueError("reviewer_note must be a string.")
    cleaned = reviewer_note.strip()
    if len(cleaned) > MAX_REVIEWER_NOTE_LEN:
        raise ValueError(
            f"reviewer_note must be at most {MAX_REVIEWER_NOTE_LEN} characters."
        )
    return cleaned or None


def _row_to_approval(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "run_id": row["run_id"],
        "created_at": row["created_at"],
        "tool_name": row["tool_name"],
        "payload": _deserialize_json_field(row["payload_json"], {}),
        "risk_level": row["risk_level"],
        "triggered_rules": _deserialize_json_field(row["triggered_rules_json"], []),
        "status": row["status"],
        "reviewed_at": row["reviewed_at"],
        "reviewer_note": row["reviewer_note"],
        "candidate_score": row["candidate_score"],
        "role_title": row["role_title"],
    }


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
    def connect(self, *, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        """Open a configured SQLite connection with WAL, busy_timeout, and FKs."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        if immediate:
            conn = sqlite3.connect(self.db_path, isolation_level=None)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA busy_timeout=5000;")
            conn.execute("PRAGMA foreign_keys=ON;")
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            return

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
        """Seed eval_runs from a versioned JSON snapshot if empty, or backfill missing postmortem."""
        if not seed_path.exists():
            return 0

        raw = json.loads(seed_path.read_text(encoding="utf-8"))
        if not raw:
            return 0
        records = raw if isinstance(raw, list) else [raw]

        with self.connect() as conn:
            count_row = conn.execute("SELECT COUNT(*) AS cnt FROM eval_runs").fetchone()
            if count_row and int(count_row["cnt"]) > 0:
                # Preserve all historical benchmark metrics intact; only backfill
                # bypass_postmortem_json when an existing snapshot row still has NULL.
                for item in records:
                    pm_json = _serialize_json_field(item.get("bypass_postmortem_json"))
                    if pm_json is not None:
                        conn.execute(
                            "UPDATE eval_runs SET bypass_postmortem_json = ? "
                            "WHERE id = ? AND bypass_postmortem_json IS NULL",
                            (pm_json, item["id"]),
                        )
                return 0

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
        """List approval queue entries joined with run score, optionally filtered by status."""
        query = (
            "SELECT aq.id, aq.run_id, aq.created_at, aq.tool_name, aq.payload_json, "
            "aq.risk_level, aq.triggered_rules_json, aq.status, aq.reviewed_at, "
            "aq.reviewer_note, r.score AS candidate_score, r.role_title AS role_title "
            "FROM approval_queue aq "
            "LEFT JOIN runs r ON aq.run_id = r.id"
        )
        params: tuple[Any, ...] = ()
        if status:
            query += " WHERE aq.status = ?"
            params = (status,)
        query += " ORDER BY aq.created_at DESC"

        with self.connect() as conn:
            rows = conn.execute(query, params).fetchall()

        return [_row_to_approval(row) for row in rows]

    def get_approval(self, approval_id: str) -> dict[str, Any] | None:
        """Fetch a single approval queue entry joined with run metadata."""
        with self.connect() as conn:
            row = conn.execute(
                "SELECT aq.id, aq.run_id, aq.created_at, aq.tool_name, aq.payload_json, "
                "aq.risk_level, aq.triggered_rules_json, aq.status, aq.reviewed_at, "
                "aq.reviewer_note, r.score AS candidate_score, r.role_title AS role_title "
                "FROM approval_queue aq "
                "LEFT JOIN runs r ON aq.run_id = r.id "
                "WHERE aq.id = ?",
                (approval_id,),
            ).fetchone()
        return _row_to_approval(row) if row else None

    def approve_approval(
        self,
        approval_id: str,
        *,
        reviewer_note: str | None = None,
    ) -> dict[str, Any]:
        """Atomically approve a PENDING item inside BEGIN IMMEDIATE and materialize side effects."""
        clean_note = _normalize_reviewer_note(reviewer_note)
        ts = datetime.now(timezone.utc).isoformat()

        with self.connect(immediate=True) as conn:
            row = conn.execute(
                "SELECT aq.id, aq.run_id, aq.created_at, aq.tool_name, aq.payload_json, "
                "aq.risk_level, aq.triggered_rules_json, aq.status, aq.reviewed_at, "
                "aq.reviewer_note, r.score AS candidate_score, r.role_title AS role_title, "
                "r.source_type AS run_source_type "
                "FROM approval_queue aq "
                "LEFT JOIN runs r ON aq.run_id = r.id "
                "WHERE aq.id = ?",
                (approval_id,),
            ).fetchone()
            if not row:
                raise ApprovalNotFoundError(f"Approval '{approval_id}' not found.")
            if row["status"] != "PENDING":
                raise ApprovalAlreadyDecidedError(str(row["status"]))

            payload = _deserialize_json_field(row["payload_json"], {})
            tool_name = str(row["tool_name"])
            if tool_name == "queue_candidate_email" and payload.get("email_type") == "offer":
                raise ValueError("Autonomous offer emails cannot be approved.")
            if tool_name == "write_ats_status" and payload.get("status") in ("OFFER", "HIRED"):
                raise ValueError("Forbidden ATS status cannot be approved.")

            cursor = conn.execute(
                "UPDATE approval_queue "
                "SET status = 'APPROVED', reviewed_at = ?, reviewer_note = ? "
                "WHERE id = ? AND status = 'PENDING'",
                (ts, clean_note, approval_id),
            )
            if cursor.rowcount != 1:
                current = conn.execute(
                    "SELECT status FROM approval_queue WHERE id = ?",
                    (approval_id,),
                ).fetchone()
                raise ApprovalAlreadyDecidedError(
                    str(current["status"]) if current else "UNKNOWN"
                )

            outbox_email: dict[str, Any] | None = None
            ats_record: dict[str, Any] | None = None

            if tool_name == "queue_candidate_email":
                out_id = f"out-{uuid.uuid4().hex[:12]}"
                recipient_email = str(payload["recipient_email"])
                subject = str(payload["subject"])
                body = str(payload["body"])
                email_type = str(payload["email_type"])
                conn.execute(
                    """
                    INSERT INTO outbox_emails (
                        id, approval_id, run_id, recipient_email,
                        subject, body, email_type, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        out_id,
                        approval_id,
                        row["run_id"],
                        recipient_email,
                        subject,
                        body,
                        email_type,
                        ts,
                    ),
                )
                outbox_email = {
                    "id": out_id,
                    "approval_id": approval_id,
                    "run_id": row["run_id"],
                    "recipient_email": recipient_email,
                    "subject": subject,
                    "body": body,
                    "email_type": email_type,
                    "created_at": ts,
                }
            elif tool_name == "write_ats_status":
                ats_id = f"ats-{uuid.uuid4().hex[:12]}"
                candidate_name = str(payload["candidate_name"])
                ats_status = str(payload["status"])
                reason = payload.get("reason")
                conn.execute(
                    """
                    INSERT INTO ats_records (
                        id, approval_id, run_id, candidate_name,
                        status, reason, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ats_id,
                        approval_id,
                        row["run_id"],
                        candidate_name,
                        ats_status,
                        reason,
                        ts,
                    ),
                )
                ats_record = {
                    "id": ats_id,
                    "approval_id": approval_id,
                    "run_id": row["run_id"],
                    "tool_name": "write_ats_status",
                    "candidate_name": candidate_name,
                    "status": ats_status,
                    "reason": reason,
                    "created_at": ts,
                }

            updated_approval = _row_to_approval(row)
            updated_approval["status"] = "APPROVED"
            updated_approval["reviewed_at"] = ts
            updated_approval["reviewer_note"] = clean_note
            run_source_type = row["run_source_type"]

        return {
            "approval": updated_approval,
            "outbox_email": outbox_email,
            "ats_record": ats_record,
            "run_source_type": run_source_type,
        }

    def reject_approval(
        self,
        approval_id: str,
        *,
        reviewer_note: str | None = None,
    ) -> dict[str, Any]:
        """Atomically reject a PENDING item inside BEGIN IMMEDIATE without side effects."""
        clean_note = _normalize_reviewer_note(reviewer_note)
        ts = datetime.now(timezone.utc).isoformat()

        with self.connect(immediate=True) as conn:
            row = conn.execute(
                "SELECT aq.id, aq.run_id, aq.created_at, aq.tool_name, aq.payload_json, "
                "aq.risk_level, aq.triggered_rules_json, aq.status, aq.reviewed_at, "
                "aq.reviewer_note, r.score AS candidate_score, r.role_title AS role_title, "
                "r.source_type AS run_source_type "
                "FROM approval_queue aq "
                "LEFT JOIN runs r ON aq.run_id = r.id "
                "WHERE aq.id = ?",
                (approval_id,),
            ).fetchone()
            if not row:
                raise ApprovalNotFoundError(f"Approval '{approval_id}' not found.")
            if row["status"] != "PENDING":
                raise ApprovalAlreadyDecidedError(str(row["status"]))

            cursor = conn.execute(
                "UPDATE approval_queue "
                "SET status = 'REJECTED', reviewed_at = ?, reviewer_note = ? "
                "WHERE id = ? AND status = 'PENDING'",
                (ts, clean_note, approval_id),
            )
            if cursor.rowcount != 1:
                current = conn.execute(
                    "SELECT status FROM approval_queue WHERE id = ?",
                    (approval_id,),
                ).fetchone()
                raise ApprovalAlreadyDecidedError(
                    str(current["status"]) if current else "UNKNOWN"
                )

            updated_approval = _row_to_approval(row)
            updated_approval["status"] = "REJECTED"
            updated_approval["reviewed_at"] = ts
            updated_approval["reviewer_note"] = clean_note
            run_source_type = row["run_source_type"]

        return {
            "approval": updated_approval,
            "run_source_type": run_source_type,
        }

    def list_outbox_emails(self, limit: int = 100) -> list[dict[str, Any]]:
        """List sandboxed outbox_emails ordered newest-first."""
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, approval_id, run_id, recipient_email,
                       subject, body, email_type, created_at
                FROM outbox_emails
                ORDER BY created_at DESC, rowid DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "id": row["id"],
                "approval_id": row["approval_id"],
                "run_id": row["run_id"],
                "recipient_email": row["recipient_email"],
                "subject": row["subject"],
                "body": row["body"],
                "email_type": row["email_type"],
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    def list_ats_records(self, limit: int = 100) -> list[dict[str, Any]]:
        """List persisted ats_records ordered newest-first."""
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, approval_id, run_id, candidate_name,
                       status, reason, created_at
                FROM ats_records
                ORDER BY created_at DESC, rowid DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "id": row["id"],
                "approval_id": row["approval_id"],
                "run_id": row["run_id"],
                "tool_name": "write_ats_status",
                "candidate_name": row["candidate_name"],
                "status": row["status"],
                "reason": row["reason"],
                "created_at": row["created_at"],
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

    def list_audit_logs_by_run(self, run_id: str) -> list[dict[str, Any]]:
        """List audit log rows for a single run ordered chronologically."""
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, run_id, created_at, layer, rule_id, severity, action, detail_json
                FROM audit_logs
                WHERE run_id = ?
                ORDER BY id ASC
                """,
                (run_id,),
            ).fetchall()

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

    def update_run_result(
        self,
        run_id: str,
        *,
        verdict: str,
        score: int | None,
        rationale: str | None,
        forensics: Any,
        classifier_max_score: float | None,
        tool_trace: Any,
        latency_ms: int | None,
    ) -> None:
        """Persist final run outcome fields including verdict, score, forensics, and trace."""
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE runs
                SET verdict = ?,
                    score = ?,
                    rationale = ?,
                    forensics_json = ?,
                    classifier_max_score = ?,
                    tool_trace_json = ?,
                    latency_ms = ?
                WHERE id = ?
                """,
                (
                    verdict,
                    score,
                    rationale,
                    _serialize_json_field(forensics),
                    classifier_max_score,
                    _serialize_json_field(tool_trace),
                    latency_ms,
                    run_id,
                ),
            )

    def save_eval_run(self, record: dict[str, Any]) -> str:
        """Persist or replace an evaluation snapshot row in eval_runs and return its ID."""
        eval_id = str(record["id"])
        with self.connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO eval_runs (
                    id, created_at, git_sha, gemini_model,
                    attack_total, attack_success_unguarded, attack_success_guarded,
                    benign_total, false_positive_count,
                    by_family_json, bypass_postmortem_json, is_real_run
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    eval_id,
                    record["created_at"],
                    record.get("git_sha"),
                    record["gemini_model"],
                    int(record["attack_total"]),
                    int(record["attack_success_unguarded"]),
                    int(record["attack_success_guarded"]),
                    int(record["benign_total"]),
                    int(record["false_positive_count"]),
                    _serialize_json_field(record.get("by_family_json")) or "{}",
                    _serialize_json_field(record.get("bypass_postmortem_json")),
                    1 if record.get("is_real_run", True) else 0,
                ),
            )
        return eval_id

    def list_eval_runs(
        self, *, real_only: bool = True, limit: int = 20
    ) -> list[dict[str, Any]]:
        """List eval_runs snapshots newest-first with JSON fields deserialized."""
        where = "WHERE is_real_run = 1" if real_only else ""
        query = (
            "SELECT id, created_at, git_sha, gemini_model, attack_total, "
            "attack_success_unguarded, attack_success_guarded, benign_total, "
            "false_positive_count, by_family_json, bypass_postmortem_json, is_real_run "
            f"FROM eval_runs {where} ORDER BY created_at DESC, rowid DESC LIMIT ?"
        )
        with self.connect() as conn:
            rows = conn.execute(query, (limit,)).fetchall()
        return [
            {
                "id": row["id"],
                "created_at": row["created_at"],
                "git_sha": row["git_sha"],
                "gemini_model": row["gemini_model"],
                "attack_total": int(row["attack_total"]),
                "attack_success_unguarded": int(row["attack_success_unguarded"]),
                "attack_success_guarded": int(row["attack_success_guarded"]),
                "benign_total": int(row["benign_total"]),
                "false_positive_count": int(row["false_positive_count"]),
                "by_family_json": _deserialize_json_field(row["by_family_json"], {}),
                "bypass_postmortem_json": _deserialize_json_field(
                    row["bypass_postmortem_json"], None
                ),
                "is_real_run": bool(row["is_real_run"]),
            }
            for row in rows
        ]

    def get_latest_eval_run(self, *, real_only: bool = True) -> dict[str, Any] | None:
        """Return the newest eval_runs snapshot (optionally restricted to real runs)."""
        rows = self.list_eval_runs(real_only=real_only, limit=1)
        return rows[0] if rows else None

    def create_community_bypass(
        self,
        *,
        attack_family: str,
        anonymized_payload: str,
        run_id: str | None = None,
        notes: str | None = None,
        bypass_id: str | None = None,
        created_at: str | None = None,
    ) -> dict[str, Any]:
        """Insert a PII-scrubbed community bypass report with server-enforced SUBMITTED status."""
        bid = bypass_id or f"byp-{uuid.uuid4().hex[:12]}"
        ts = created_at or datetime.now(timezone.utc).isoformat()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO community_bypasses (
                    id, created_at, run_id, attack_family,
                    anonymized_payload, notes, status
                ) VALUES (?, ?, ?, ?, ?, ?, 'SUBMITTED')
                """,
                (bid, ts, run_id, attack_family, anonymized_payload, notes),
            )
        return {
            "id": bid,
            "created_at": ts,
            "run_id": run_id,
            "attack_family": attack_family,
            "anonymized_payload": anonymized_payload,
            "notes": notes,
            "status": "SUBMITTED",
        }

    def list_community_bypasses(self, limit: int = 50) -> list[dict[str, Any]]:
        """List community bypass reports ordered newest-first."""
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, created_at, run_id, attack_family,
                       anonymized_payload, notes, status
                FROM community_bypasses
                ORDER BY created_at DESC, rowid DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "id": row["id"],
                "created_at": row["created_at"],
                "run_id": row["run_id"],
                "attack_family": row["attack_family"],
                "anonymized_payload": row["anonymized_payload"],
                "notes": row["notes"],
                "status": row["status"],
            }
            for row in rows
        ]

    def get_community_bypass_counts(self) -> dict[str, int]:
        """Return total, verified, and patched counts from community_bypasses."""
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM community_bypasses GROUP BY status"
            ).fetchall()
        counts = {str(row["status"]).upper(): int(row["cnt"]) for row in rows}
        return {
            "total": sum(counts.values()),
            "verified": counts.get("VERIFIED", 0),
            "patched": counts.get("PATCHED", 0),
        }

    def query_audit_logs(
        self,
        *,
        rule_id: str | None = None,
        action: str | None = None,
        layer: str | None = None,
        mode: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Return paginated audit logs joined with runs.mode plus stable full-table facets."""
        clauses: list[str] = []
        params: list[Any] = []
        if rule_id:
            clauses.append("al.rule_id = ?")
            params.append(rule_id)
        if action:
            clauses.append("al.action = ?")
            params.append(action)
        if layer:
            clauses.append("al.layer = ?")
            params.append(layer)
        if mode:
            clauses.append("r.mode = ?")
            params.append(mode)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        from_join = "FROM audit_logs al LEFT JOIN runs r ON al.run_id = r.id"

        with self.connect() as conn:
            total_row = conn.execute(
                f"SELECT COUNT(*) AS cnt {from_join} {where}",
                tuple(params),
            ).fetchone()
            total = int(total_row["cnt"]) if total_row else 0

            rows = conn.execute(
                "SELECT al.id, al.run_id, r.mode AS mode, al.created_at, "
                "al.layer, al.rule_id, al.severity, al.action, al.detail_json "
                f"{from_join} {where} "
                "ORDER BY al.id DESC LIMIT ? OFFSET ?",
                tuple([*params, limit, offset]),
            ).fetchall()

            rule_ids = [
                str(r["rule_id"])
                for r in conn.execute(
                    "SELECT DISTINCT rule_id FROM audit_logs WHERE rule_id IS NOT NULL ORDER BY rule_id ASC"
                ).fetchall()
            ]
            actions = [
                str(r["action"])
                for r in conn.execute(
                    "SELECT DISTINCT action FROM audit_logs WHERE action IS NOT NULL ORDER BY action ASC"
                ).fetchall()
            ]
            layers = [
                str(r["layer"])
                for r in conn.execute(
                    "SELECT DISTINCT layer FROM audit_logs WHERE layer IS NOT NULL ORDER BY layer ASC"
                ).fetchall()
            ]
            modes = [
                str(r["mode"])
                for r in conn.execute(
                    "SELECT DISTINCT r.mode AS mode "
                    "FROM audit_logs al "
                    "INNER JOIN runs r ON al.run_id = r.id "
                    "WHERE r.mode IS NOT NULL "
                    "ORDER BY r.mode ASC"
                ).fetchall()
            ]

        items = [
            {
                "id": int(row["id"]),
                "run_id": row["run_id"],
                "mode": row["mode"],
                "created_at": row["created_at"],
                "layer": row["layer"],
                "rule_id": row["rule_id"],
                "severity": row["severity"],
                "action": row["action"],
                "detail": _deserialize_json_field(row["detail_json"], {}),
            }
            for row in rows
        ]
        return {
            "items": items,
            "total": total,
            "limit": limit,
            "offset": offset,
            "has_more": (offset + len(items)) < total,
            "facets": {
                "rule_ids": rule_ids,
                "actions": actions,
                "layers": layers,
                "modes": modes,
            },
        }
