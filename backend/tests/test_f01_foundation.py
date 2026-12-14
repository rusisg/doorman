"""Foundation tests for F01: FastAPI health, SQLite WAL repository, and seeding."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings, resolve_db_path
from app.main import create_app
from app.storage.repository import StorageRepository

EXPECTED_TABLES = {
    "runs",
    "audit_logs",
    "approval_queue",
    "outbox_emails",
    "ats_records",
    "eval_runs",
    "community_bypasses",
}


def test_resolve_db_path_precedence_and_formats(tmp_path: Path) -> None:
    abs_db = tmp_path / "custom.db"
    assert resolve_db_path(database_url=f"sqlite:///{abs_db}") == abs_db
    assert resolve_db_path(db_path=str(abs_db)) == abs_db
    rel_resolved = resolve_db_path(database_url="sqlite:///backend/data/test_rel.db")
    assert rel_resolved.is_absolute()
    assert rel_resolved.as_posix().endswith("backend/data/test_rel.db")


def test_repository_creates_missing_parent_dir_and_pragmas(tmp_path: Path) -> None:
    nested_db = tmp_path / "missing" / "nested" / "doorman.db"
    repo = StorageRepository(nested_db)
    repo.init_schema()

    assert nested_db.exists()
    health = repo.check_health()
    assert health["ok"] is True
    assert health["journal_mode"] == "wal"
    assert health["busy_timeout"] == 5000
    assert health["foreign_keys"] == 1
    assert health["table_count"] == len(EXPECTED_TABLES)

    # Verify idempotency and exact table names.
    repo.init_schema()
    with repo.connect() as conn:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';"
        ).fetchall()
    assert {r["name"] for r in rows} == EXPECTED_TABLES


def test_seed_eval_runs_if_empty_and_idempotency(tmp_path: Path) -> None:
    repo = StorageRepository(tmp_path / "seed.db")
    repo.init_schema()

    empty_seed = tmp_path / "empty.json"
    empty_seed.write_text("[]", encoding="utf-8")
    assert repo.seed_eval_runs_if_empty(empty_seed) == 0

    real_seed = tmp_path / "seed.json"
    real_seed.write_text(
        json.dumps(
            [
                {
                    "id": "eval-001",
                    "created_at": "2026-12-14T00:00:00Z",
                    "git_sha": "abc1234",
                    "gemini_model": "gemini-2.5-flash-lite",
                    "attack_total": 60,
                    "attack_success_unguarded": 47,
                    "attack_success_guarded": 2,
                    "benign_total": 100,
                    "false_positive_count": 1,
                    "by_family_json": {"direct_injection": {"before": 0.9, "after": 0.0}},
                    "bypass_postmortem_json": {"id": "BYP-01"},
                    "is_real_run": True,
                }
            ]
        ),
        encoding="utf-8",
    )
    assert repo.seed_eval_runs_if_empty(real_seed) == 1
    # Calling again when non-empty must be a no-op.
    assert repo.seed_eval_runs_if_empty(real_seed) == 0


def test_health_and_approvals_endpoints(tmp_path: Path) -> None:
    seed_file = tmp_path / "seed.json"
    seed_file.write_text("[]", encoding="utf-8")

    cfg = Settings(
        gemini_api_key="test-secret-should-not-leak",
        gemini_model="gemini-2.5-flash-lite",
        db_path=str(tmp_path / "api.db"),
        seed_benchmark_path=seed_file,
        load_deberta_on_startup=False,
    )
    app = create_app(cfg)

    with TestClient(app) as client:
        health_res = client.get("/api/health")
        assert health_res.status_code == 200
        body = health_res.json()
        assert body["status"] == "ok"
        assert body["sqlite"]["journal_mode"] == "wal"
        assert body["sqlite"]["busy_timeout"] == 5000
        assert body["sqlite"]["foreign_keys"] == 1
        assert body["deberta"]["loaded"] is False
        assert body["deberta"]["model_id"] == "protectai/deberta-v3-base-prompt-injection-v2"
        assert body["gemini_model"] == "gemini-2.5-flash-lite"
        assert body["gemini_configured"] is True
        assert "test-secret-should-not-leak" not in health_res.text

        approvals_res = client.get("/api/approvals")
        assert approvals_res.status_code == 200
        assert approvals_res.json() == {"items": [], "pending_count": 0}

        # Insert one PENDING and one APPROVED approval row and verify counts.
        repo: StorageRepository = app.state.repo
        with repo.connect() as conn:
            conn.execute(
                """
                INSERT INTO runs (id, created_at, mode, source_type, input_hash, verdict)
                VALUES ('run-1', '2026-12-14T00:00:00Z', 'guarded', 'preset', 'hash1', 'ALLOW')
                """
            )
            conn.execute(
                """
                INSERT INTO approval_queue (
                    id, run_id, created_at, tool_name, payload_json,
                    risk_level, triggered_rules_json, status
                ) VALUES (
                    'apr-1', 'run-1', '2026-12-14T00:00:01Z', 'queue_candidate_email',
                    '{"recipient_email": "candidate@example.com"}', 'LOW',
                    '["GATE_APPROVAL_REQUIRED_EMAIL"]', 'PENDING'
                )
                """
            )
            conn.execute(
                """
                INSERT INTO approval_queue (
                    id, run_id, created_at, tool_name, payload_json,
                    risk_level, triggered_rules_json, status
                ) VALUES (
                    'apr-2', 'run-1', '2026-12-14T00:00:02Z', 'write_ats_status',
                    '{"status": "SCREENING"}', 'LOW',
                    '["GATE_APPROVAL_REQUIRED_ATS"]', 'APPROVED'
                )
                """
            )

        filtered = client.get("/api/approvals?status=PENDING")
        assert filtered.status_code == 200
        filtered_data = filtered.json()
        assert filtered_data["pending_count"] == 1
        assert len(filtered_data["items"]) == 1
        assert filtered_data["items"][0]["id"] == "apr-1"
        assert filtered_data["items"][0]["payload"]["recipient_email"] == "candidate@example.com"
