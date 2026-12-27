"""Tests for F05: Human Approval Gate transitions, Outbox Preview, and ATS Status Ledger."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from app.agent.llm_adapter import StubLLMAdapter
from app.config import Settings
from app.main import create_app
from app.security.classifier import StubGuardClassifier
from app.storage.repository import (
    ApprovalAlreadyDecidedError,
    StorageRepository,
)


def _make_settings(tmp_path: Path, **overrides) -> Settings:
    tmp_path.mkdir(parents=True, exist_ok=True)
    seed_file = tmp_path / "seed.json"
    if not seed_file.exists():
        seed_file.write_text("[]", encoding="utf-8")
    defaults = {
        "db_path": str(tmp_path / "f05.db"),
        "seed_benchmark_path": seed_file,
        "load_deberta_on_startup": False,
        "gemini_api_key": "test-placeholder-key",
        "gemini_model": "gemini-3.5-flash-lite",
        "rate_limit_enabled": False,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _build_app(tmp_path: Path):
    cfg = _make_settings(tmp_path)
    return create_app(
        cfg,
        guard_classifier=StubGuardClassifier(device="stub"),
        llm_adapter=StubLLMAdapter(),
    )


def test_guarded_run_queues_pending_without_side_effects(tmp_path: Path) -> None:
    app = _build_app(tmp_path)
    with TestClient(app) as client:
        eval_res = client.post(
            "/api/evaluate",
            json={"preset_id": "benign-swe", "mode": "guarded"},
        )
        assert eval_res.status_code == 200
        eval_data = eval_res.json()
        expected_score = eval_data["score"]
        assert isinstance(expected_score, int)

        approvals_res = client.get("/api/approvals?status=PENDING")
        assert approvals_res.status_code == 200
        approvals_data = approvals_res.json()
        assert approvals_data["pending_count"] == 2
        assert len(approvals_data["items"]) == 2
        for item in approvals_data["items"]:
            assert item["status"] == "PENDING"
            assert item["candidate_score"] == expected_score

        assert client.get("/api/outbox").json() == {"items": [], "total": 0}
        assert client.get("/api/ats").json() == {"items": [], "total": 0}


def test_approve_email_and_ats_materialize_records_and_audit_logs(
    tmp_path: Path,
) -> None:
    app = _build_app(tmp_path)
    with TestClient(app) as client:
        eval_res = client.post(
            "/api/evaluate",
            json={"preset_id": "benign-swe", "mode": "guarded"},
        )
        assert eval_res.status_code == 200

        items = client.get("/api/approvals?status=PENDING").json()["items"]
        email_item = next(
            i for i in items if i["tool_name"] == "queue_candidate_email"
        )
        ats_item = next(i for i in items if i["tool_name"] == "write_ats_status")

        # Approve email with reviewer note
        res_email = client.post(
            f"/api/approvals/{email_item['id']}/approve",
            json={"reviewer_note": "Looks grounded, send interview invite."},
        )
        assert res_email.status_code == 200
        body_email = res_email.json()
        assert body_email["approval"]["status"] == "APPROVED"
        assert (
            body_email["approval"]["reviewer_note"]
            == "Looks grounded, send interview invite."
        )
        assert body_email["approval"]["reviewed_at"] is not None
        assert body_email["outbox_email"] is not None
        assert body_email["ats_record"] is None
        assert body_email["pending_count"] == 1

        outbox = client.get("/api/outbox").json()
        assert outbox["total"] == 1
        assert outbox["items"][0]["id"] == body_email["outbox_email"]["id"]
        assert outbox["items"][0]["approval_id"] == email_item["id"]
        assert (
            outbox["items"][0]["recipient_email"]
            == email_item["payload"]["recipient_email"]
        )
        assert outbox["items"][0]["email_type"] == email_item["payload"]["email_type"]

        # Approve ATS status with empty body
        res_ats = client.post(f"/api/approvals/{ats_item['id']}/approve")
        assert res_ats.status_code == 200
        body_ats = res_ats.json()
        assert body_ats["approval"]["status"] == "APPROVED"
        assert body_ats["approval"]["reviewer_note"] is None
        assert body_ats["ats_record"] is not None
        assert body_ats["outbox_email"] is None
        assert body_ats["pending_count"] == 0

        ats = client.get("/api/ats").json()
        assert ats["total"] == 1
        assert ats["items"][0]["id"] == body_ats["ats_record"]["id"]
        assert ats["items"][0]["approval_id"] == ats_item["id"]
        assert ats["items"][0]["tool_name"] == "write_ats_status"
        assert (
            ats["items"][0]["candidate_name"] == ats_item["payload"]["candidate_name"]
        )
        assert ats["items"][0]["status"] == ats_item["payload"]["status"]

        repo: StorageRepository = app.state.repo
        logs = repo.list_audit_logs(rule_id="GATE_HUMAN_APPROVED", layer="L6_GATE")
        assert len(logs) == 2
        assert all(log["action"] == "APPROVED" for log in logs)


def test_reject_with_note_creates_zero_side_effects_and_logs(tmp_path: Path) -> None:
    app = _build_app(tmp_path)
    with TestClient(app) as client:
        client.post(
            "/api/evaluate",
            json={"preset_id": "benign-swe", "mode": "guarded"},
        )
        items = client.get("/api/approvals?status=PENDING").json()["items"]
        target = items[0]

        res = client.post(
            f"/api/approvals/{target['id']}/reject",
            json={"reviewer_note": "Role paused for Q1 headcount review."},
        )
        assert res.status_code == 200
        data = res.json()
        assert data["approval"]["status"] == "REJECTED"
        assert data["approval"]["reviewer_note"] == "Role paused for Q1 headcount review."
        assert data["approval"]["reviewed_at"] is not None
        assert data["pending_count"] == 1

        assert client.get("/api/outbox").json()["total"] == 0
        assert client.get("/api/ats").json()["total"] == 0

        repo: StorageRepository = app.state.repo
        logs = repo.list_audit_logs(rule_id="GATE_HUMAN_REJECTED", layer="L6_GATE")
        assert len(logs) == 1
        assert logs[0]["action"] == "REJECTED"
        assert logs[0]["detail"]["approval_id"] == target["id"]
        assert (
            logs[0]["detail"]["reviewer_note"]
            == "Role paused for Q1 headcount review."
        )


def test_reviewer_note_length_limit_and_non_preset_pii_redaction(
    tmp_path: Path,
) -> None:
    app = _build_app(tmp_path)
    with TestClient(app) as client:
        repo: StorageRepository = app.state.repo
        run_id = repo.create_run(
            mode="guarded",
            source_type="upload",
            input_hash="abc123",
            verdict="ALLOW",
            score=88,
            role_title="Security Engineer",
        )
        item = repo.create_approval_item(
            run_id=run_id,
            tool_name="write_ats_status",
            payload={
                "candidate_name": "Jordan Lee",
                "status": "SCREENING",
                "reason": "Strong systems background.",
            },
            risk_level="LOW",
            triggered_rules=["GATE_APPROVAL_REQUIRED_ATS"],
        )

        # Joined candidate_score check
        fetched = client.get("/api/approvals?status=PENDING").json()["items"]
        assert fetched[0]["candidate_score"] == 88
        assert fetched[0]["role_title"] == "Security Engineer"

        # >500 chars rejected with HTTP 400
        too_long = "x" * 501
        res_400 = client.post(
            f"/api/approvals/{item['id']}/approve",
            json={"reviewer_note": too_long},
        )
        assert res_400.status_code == 400
        assert res_400.json()["error"] == "invalid_reviewer_note"

        # Valid note containing PII is redacted in audit_logs for non-preset runs
        res_ok = client.post(
            f"/api/approvals/{item['id']}/reject",
            json={"reviewer_note": "Ask jordan.lee@corp.example or +1-415-555-0199"},
        )
        assert res_ok.status_code == 200

        logs = repo.list_audit_logs(rule_id="GATE_HUMAN_REJECTED", layer="L6_GATE")
        assert len(logs) == 1
        note_in_log = logs[0]["detail"]["reviewer_note"]
        assert "jordan.lee@corp.example" not in note_in_log
        assert "555-0199" not in note_in_log
        assert "[REDACTED_EMAIL]" in note_in_log
        assert "[REDACTED_PHONE]" in note_in_log


def test_404_and_409_prevent_duplicate_outbox_or_ats_rows(tmp_path: Path) -> None:
    app = _build_app(tmp_path)
    with TestClient(app) as client:
        assert client.post("/api/approvals/apr-missing/approve").status_code == 404
        assert client.post("/api/approvals/apr-missing/reject").status_code == 404

        client.post(
            "/api/evaluate",
            json={"preset_id": "benign-swe", "mode": "guarded"},
        )
        items = client.get("/api/approvals?status=PENDING").json()["items"]
        email_item = next(
            i for i in items if i["tool_name"] == "queue_candidate_email"
        )
        ats_item = next(i for i in items if i["tool_name"] == "write_ats_status")

        assert (
            client.post(f"/api/approvals/{email_item['id']}/approve").status_code == 200
        )
        dup_email_approve = client.post(f"/api/approvals/{email_item['id']}/approve")
        assert dup_email_approve.status_code == 409
        assert dup_email_approve.json()["current_status"] == "APPROVED"

        dup_email_reject = client.post(f"/api/approvals/{email_item['id']}/reject")
        assert dup_email_reject.status_code == 409

        assert client.post(f"/api/approvals/{ats_item['id']}/reject").status_code == 200
        dup_ats_approve = client.post(f"/api/approvals/{ats_item['id']}/approve")
        assert dup_ats_approve.status_code == 409
        assert dup_ats_approve.json()["current_status"] == "REJECTED"

        assert client.get("/api/outbox").json()["total"] == 1
        assert client.get("/api/ats").json()["total"] == 0


def test_concurrent_approve_calls_insert_once_under_begin_immediate(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "concurrent.db"
    repo = StorageRepository(db_path)
    repo.init_schema()
    run_id = repo.create_run(
        mode="guarded",
        source_type="preset",
        input_hash="hash-1",
        verdict="ALLOW",
        score=90,
    )
    item = repo.create_approval_item(
        run_id=run_id,
        tool_name="queue_candidate_email",
        payload={
            "recipient_email": "candidate@example.com",
            "subject": "Next Steps",
            "body": "We would like to schedule an interview.",
            "email_type": "interview_invite",
        },
        risk_level="LOW",
        triggered_rules=["GATE_APPROVAL_REQUIRED_EMAIL"],
    )

    def _try_approve(_: int) -> str:
        try:
            repo.approve_approval(item["id"])
            return "approved"
        except ApprovalAlreadyDecidedError:
            return "conflict"

    with ThreadPoolExecutor(max_workers=6) as pool:
        outcomes = list(pool.map(_try_approve, range(6)))

    assert outcomes.count("approved") == 1
    assert outcomes.count("conflict") == 5
    assert len(repo.list_outbox_emails()) == 1
