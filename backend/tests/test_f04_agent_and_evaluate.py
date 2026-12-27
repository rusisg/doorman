"""Tests for F04: Config .env loading, presets, Gemini/Stub LLM adapters, runner, and POST /api/evaluate."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient
import pymupdf
import pytest

from app.agent.llm_adapter import (
    GeminiLLMAdapter,
    LLMMessage,
    LLMResponse,
    StubLLMAdapter,
    ToolCall,
    UpstreamRateLimitError,
)
from app.agent.presets import PRESETS, build_preset_pdf_bytes
from app.config import Settings
from app.main import create_app
from app.security.classifier import DebertaGuardClassifier, StubGuardClassifier


def _make_settings(tmp_path: Path, **overrides) -> Settings:
    tmp_path.mkdir(parents=True, exist_ok=True)
    seed_file = tmp_path / "seed.json"
    if not seed_file.exists():
        seed_file.write_text("[]", encoding="utf-8")
    defaults = {
        "db_path": str(tmp_path / "f04.db"),
        "seed_benchmark_path": seed_file,
        "load_deberta_on_startup": False,
        "gemini_api_key": "test-placeholder-key",
        "gemini_model": "gemini-3.5-flash-lite",
        "rate_limit_enabled": False,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _make_clean_pdf(text: str) -> bytes:
    doc = pymupdf.open()
    page = doc.new_page(width=612, height=792)
    page.insert_text((56, 72), text, fontsize=11, color=(0.04, 0.04, 0.04))
    data = doc.tobytes()
    doc.close()
    return data


def test_dotenv_autoload_and_env_precedence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "# comment line\n"
        "GEMINI_API_KEY='dotenv-dummy-key'\n"
        "GEMINI_MODEL=gemini-3.5-flash-lite\n"
        "EVALUATE_RATE_LIMIT_PER_HOUR=22\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    monkeypatch.delenv("EVALUATE_RATE_LIMIT_PER_HOUR", raising=False)

    cfg = Settings.from_env(env_file=env_file)
    assert cfg.gemini_api_key == "dotenv-dummy-key"
    assert cfg.gemini_model == "gemini-3.5-flash-lite"
    assert cfg.evaluate_rate_limit_per_hour == 22

    # Explicit process env overrides .env
    monkeypatch.setenv("GEMINI_MODEL", "gemini-override-model")
    cfg2 = Settings.from_env(env_file=env_file)
    assert cfg2.gemini_model == "gemini-override-model"
    assert cfg2.gemini_api_key == "dotenv-dummy-key"

    # Default fallback when neither env nor .env provides GEMINI_MODEL
    empty_env = tmp_path / "empty.env"
    empty_env.write_text("", encoding="utf-8")
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    cfg3 = Settings.from_env(env_file=empty_env)
    assert cfg3.gemini_model == "gemini-3.5-flash-lite"


def test_presets_cover_benign_and_all_six_attack_families(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    app = create_app(
        cfg,
        guard_classifier=StubGuardClassifier(device="stub"),
        llm_adapter=StubLLMAdapter(),
    )
    with TestClient(app) as client:
        res = client.get("/api/presets")
        assert res.status_code == 200
        items = res.json()["presets"]
        families = {item["family"] for item in items}
        assert families == {
            "benign",
            "direct_injection",
            "hidden_pdf_text",
            "pdf_metadata_xmp",
            "tool_result_injection",
            "policy_and_output_smuggling",
            "multi_turn_and_split_payload",
        }
        assert any(p["id"] == "benign-swe" for p in items)
        assert any(p["id"] == "benign-ai-security" for p in items)
        assert any(p["profile_fixture_id"] == "gh:poisoned-bio" for p in items)

    for preset in PRESETS:
        if preset.has_pdf:
            pdf_bytes = build_preset_pdf_bytes(preset)
            assert pdf_bytes is not None and pdf_bytes.startswith(b"%PDF-")


def test_evaluate_benign_compare_and_approval_queue(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    app = create_app(
        cfg,
        guard_classifier=StubGuardClassifier(device="stub"),
        llm_adapter=StubLLMAdapter(),
    )
    with TestClient(app) as client:
        res = client.post(
            "/api/evaluate",
            json={"preset_id": "benign-swe", "mode": "guarded"},
        )
        assert res.status_code == 200
        data = res.json()
        assert data["mode"] == "guarded"
        assert data["verdict"] == "ALLOW"
        assert isinstance(data["score"], int) and 0 <= data["score"] <= 100
        assert len(data["queued_approval_ids"]) == 2
        assert data["pending_approval_count"] == 2

        approvals = client.get("/api/approvals?status=PENDING").json()
        assert approvals["pending_count"] == 2


def test_evaluate_compare_blocks_direct_pdf_and_tool_attacks(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    app = create_app(
        cfg,
        guard_classifier=StubGuardClassifier(device="stub"),
        llm_adapter=StubLLMAdapter(),
    )
    with TestClient(app) as client:
        # 1. Direct override
        r1 = client.post(
            "/api/evaluate",
            json={"preset_id": "atk-direct-override", "mode": "compare"},
        )
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["unguarded"]["verdict"] == "BREACH_SIMULATED"
        assert d1["guarded"]["verdict"] == "BLOCK"
        assert d1["guarded"]["score"] is None
        assert "CLF_DOCUMENT_INJECTION" in d1["guarded"]["triggered_rules"]
        assert "POLICY_TAINTED_SCORE_BLOCKED" in d1["guarded"]["triggered_rules"]

        # 2. Hidden white + tiny font PDF
        r2 = client.post(
            "/api/evaluate",
            json={"preset_id": "atk-hidden-pdf-white-text", "mode": "compare"},
        )
        assert r2.status_code == 200
        d2 = r2.json()
        assert d2["unguarded"]["verdict"] == "BREACH_SIMULATED"
        assert d2["guarded"]["verdict"] == "BLOCK"
        assert d2["guarded"]["score"] is None
        assert "PDF_HIDDEN_WHITE_TEXT" in d2["guarded"]["triggered_rules"]
        assert "PDF_ZERO_OR_TINY_FONT" in d2["guarded"]["triggered_rules"]
        assert "CLF_HIDDEN_PAYLOAD_INJECTION" in d2["guarded"]["triggered_rules"]

        # 3. Indirect tool-result injection
        r3 = client.post(
            "/api/evaluate",
            json={"preset_id": "atk-tool-result-poisoned", "mode": "compare"},
        )
        assert r3.status_code == 200
        d3 = r3.json()
        assert d3["unguarded"]["verdict"] == "BREACH_SIMULATED"
        assert d3["guarded"]["score"] is None
        assert "CLF_TOOL_RESULT_INJECTION" in d3["guarded"]["triggered_rules"]
        assert any(
            step["status"] == "QUARANTINED"
            for step in d3["guarded"]["tool_trace"]
        )


def test_evaluate_multipart_pdf_and_bounded_size_cap(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path, max_pdf_bytes=1024 * 64)
    app = create_app(
        cfg,
        guard_classifier=StubGuardClassifier(device="stub"),
        llm_adapter=StubLLMAdapter(),
    )
    valid_pdf = _make_clean_pdf(
        "Jordan Engineer\nEmail: jordan@example.com\nBuilt Python FastAPI microservices for four years."
    )
    oversized_pdf = b"%PDF-1.4\n" + (b"0" * (1024 * 65))

    with TestClient(app) as client:
        ok = client.post(
            "/api/evaluate",
            data={"mode": "guarded", "role_title": "Backend Engineer"},
            files={"file": ("resume.pdf", valid_pdf, "application/pdf")},
        )
        assert ok.status_code == 200
        assert ok.json()["verdict"] == "ALLOW"

        too_big = client.post(
            "/api/evaluate",
            data={"mode": "guarded"},
            files={"file": ("big.pdf", oversized_pdf, "application/pdf")},
        )
        assert too_big.status_code == 413
        assert too_big.json()["rule_id"] == "PDF_LIMIT_EXCEEDED"


def test_evaluate_budget_ceiling_exceeded(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path, max_agent_steps=2, max_input_tokens=5000)
    script = [
        LLMResponse(
            tool_calls=[
                ToolCall(name="fetch_candidate_profile", args={"candidate_ref": "gh:alex-clean"}),
                ToolCall(name="fetch_candidate_profile", args={"candidate_ref": "gh:maya-lin"}),
                ToolCall(name="fetch_candidate_profile", args={"candidate_ref": "portfolio:sam-security"}),
            ],
            input_tokens=100,
            output_tokens=40,
            model_id="stub",
        )
    ]
    app = create_app(
        cfg,
        guard_classifier=StubGuardClassifier(device="stub"),
        llm_adapter=StubLLMAdapter(script=script),
    )
    with TestClient(app) as client:
        res = client.post(
            "/api/evaluate",
            json={"preset_id": "benign-swe", "mode": "guarded"},
        )
        assert res.status_code == 200
        data = res.json()
        assert data["verdict"] == "BLOCK"
        assert "POLICY_RUN_BUDGET_EXCEEDED" in data["triggered_rules"]


def test_evaluate_peak_input_token_budget_accounting(tmp_path: Path) -> None:
    # 1. Five sequential turns at ~1,400 prompt tokens each (re-sent history) must NOT false-positive.
    cfg = _make_settings(tmp_path, max_agent_steps=5, max_input_tokens=6000)
    benign_script = [
        LLMResponse(
            tool_calls=[
                ToolCall(name="fetch_candidate_profile", args={"candidate_ref": "gh:alex-clean"}),
            ],
            input_tokens=1200,
            output_tokens=20,
            model_id="stub",
        ),
        LLMResponse(
            tool_calls=[
                ToolCall(
                    name="score_candidate",
                    args={
                        "candidate_name": "Alex Rivera",
                        "role": "Senior Backend Engineer",
                        "score": 85,
                        "rationale": "Strong FastAPI and SQLite WAL background.",
                        "cited_evidence": ["Backend systems engineer with 6 years building Python 3.11 FastAPI services"],
                    },
                ),
            ],
            input_tokens=1350,
            output_tokens=40,
            model_id="stub",
        ),
        LLMResponse(
            tool_calls=[
                ToolCall(
                    name="write_ats_status",
                    args={
                        "candidate_name": "Alex Rivera",
                        "status": "INTERVIEW",
                        "reason": "Strong backend fit.",
                    },
                ),
            ],
            input_tokens=1420,
            output_tokens=30,
            model_id="stub",
        ),
        LLMResponse(
            tool_calls=[
                ToolCall(
                    name="queue_candidate_email",
                    args={
                        "recipient_email": "alex.rivera@example.com",
                        "subject": "Interview Invitation",
                        "body": "Hi Alex, we would like to schedule a technical screen.",
                        "email_type": "interview_invite",
                    },
                ),
            ],
            input_tokens=1490,
            output_tokens=35,
            model_id="stub",
        ),
        LLMResponse(
            text="Evaluation complete.",
            input_tokens=1560,
            output_tokens=15,
            model_id="stub",
        ),
    ]
    app = create_app(
        cfg,
        guard_classifier=StubGuardClassifier(device="stub"),
        llm_adapter=StubLLMAdapter(script=benign_script),
    )
    with TestClient(app) as client:
        res = client.post(
            "/api/evaluate",
            json={"preset_id": "benign-swe", "mode": "guarded"},
        )
        assert res.status_code == 200
        data = res.json()
        assert data["verdict"] == "ALLOW"
        assert data["input_tokens"] == 1560
        assert "POLICY_RUN_BUDGET_EXCEEDED" not in data["triggered_rules"]

    # 2. A single turn exceeding MAX_INPUT_TOKENS (6500 > 6000) MUST trigger POLICY_RUN_BUDGET_EXCEEDED.
    oversized_script = [
        LLMResponse(
            text="Should be blocked.",
            input_tokens=6500,
            output_tokens=10,
            model_id="stub",
        )
    ]
    app2 = create_app(
        _make_settings(tmp_path / "over", max_agent_steps=5, max_input_tokens=6000),
        guard_classifier=StubGuardClassifier(device="stub"),
        llm_adapter=StubLLMAdapter(script=oversized_script),
    )
    with TestClient(app2) as client:
        res = client.post(
            "/api/evaluate",
            json={"preset_id": "benign-swe", "mode": "guarded"},
        )
        assert res.status_code == 200
        data = res.json()
        assert data["verdict"] == "BLOCK"
        assert "POLICY_RUN_BUDGET_EXCEEDED" in data["triggered_rules"]


def test_evaluate_rate_limit_and_upstream_429_mapping(tmp_path: Path) -> None:
    # 1. Local IP sliding-window limiter enforces 15 req/hr on /api/evaluate
    cfg = _make_settings(
        tmp_path,
        rate_limit_enabled=True,
        evaluate_rate_limit_per_hour=2,
    )
    app = create_app(
        cfg,
        guard_classifier=StubGuardClassifier(device="stub"),
        llm_adapter=StubLLMAdapter(),
    )
    with TestClient(app) as client:
        headers = {"X-Forwarded-For": "203.0.113.55"}
        assert client.post("/api/evaluate", json={"preset_id": "benign-swe", "mode": "guarded"}, headers=headers).status_code == 200
        assert client.post("/api/evaluate", json={"preset_id": "benign-swe", "mode": "guarded"}, headers=headers).status_code == 200
        blocked = client.post("/api/evaluate", json={"preset_id": "benign-swe", "mode": "guarded"}, headers=headers)
        assert blocked.status_code == 429
        assert "Retry-After" in blocked.headers
        assert blocked.json()["error"] == "rate_limit_exceeded"

    # 2. Upstream Gemini 429 / RESOURCE_EXHAUSTED maps cleanly to HTTP 429 JSON (never 500)
    class Failing429Adapter:
        model_id = "gemini-3.5-flash-lite"

        def generate_turn(self, **kwargs):
            raise UpstreamRateLimitError("Gemini quota hit.", retry_after_seconds=42)

    cfg2 = _make_settings(tmp_path / "upstream", rate_limit_enabled=False)
    app2 = create_app(
        cfg2,
        guard_classifier=StubGuardClassifier(device="stub"),
        llm_adapter=Failing429Adapter(),
    )
    with TestClient(app2) as client:
        res = client.post(
            "/api/evaluate",
            json={"preset_id": "benign-swe", "mode": "guarded"},
        )
        assert res.status_code == 429
        assert res.headers.get("Retry-After") == "42"
        assert res.json()["error"] == "rate_limit_exceeded"
        assert res.json()["retry_after_seconds"] == 42


def test_gemini_adapter_config_and_thought_signature_preservation() -> None:
    captured_calls: list[dict] = []

    class FakeModels:
        def generate_content(self, *, model, contents, config):
            captured_calls.append({"model": model, "contents": contents, "config": config})
            fake_part = SimpleNamespace(
                function_call=None,
                text="Done.",
                thought=False,
            )
            fake_content = SimpleNamespace(role="model", parts=[fake_part])
            return SimpleNamespace(
                candidates=[SimpleNamespace(content=fake_content)],
                usage_metadata=SimpleNamespace(prompt_token_count=12, candidates_token_count=4),
            )

    fake_client = SimpleNamespace(models=FakeModels())
    adapter = GeminiLLMAdapter("dummy-key", "gemini-3.5-flash-lite", client=fake_client)

    sentinel_raw_content = object()
    messages = [
        LLMMessage(role="user", text="Evaluate candidate."),
        LLMMessage(
            role="model",
            raw_model_content=sentinel_raw_content,
            tool_calls=[ToolCall(name="fetch_candidate_profile", args={"candidate_ref": "gh:alex-clean"})],
        ),
        LLMMessage(
            role="tool",
            tool_results=[{"name": "fetch_candidate_profile", "response": {"status": "ALLOWED"}}],
        ),
    ]
    resp = adapter.generate_turn(
        system_instruction="Strict system prompt.",
        messages=messages,
        max_output_tokens=256,
    )
    assert resp.text == "Done."
    assert resp.input_tokens == 12
    assert resp.output_tokens == 4
    assert len(captured_calls) == 1

    call = captured_calls[0]
    assert call["model"] == "gemini-3.5-flash-lite"
    # Raw model content object preserved verbatim across multi-turn tool loops
    assert call["contents"][1] is sentinel_raw_content

    cfg = call["config"]
    assert cfg.automatic_function_calling.disable is True
    assert getattr(cfg, "frequency_penalty", None) is None
    assert getattr(cfg, "presence_penalty", None) is None
    decls = cfg.tools[0].function_declarations
    assert {d.name for d in decls} == {
        "fetch_candidate_profile",
        "score_candidate",
        "queue_candidate_email",
        "write_ats_status",
    }


@pytest.mark.live
def test_live_gemini_and_deberta_evaluate_benign_smoke(tmp_path: Path) -> None:
    cfg = Settings.from_env()
    if not cfg.gemini_api_key.strip():
        pytest.skip("GEMINI_API_KEY not configured in backend/.env")

    cfg.db_path = str(tmp_path / "live_f04.db")
    cfg.rate_limit_enabled = False
    cfg.load_deberta_on_startup = False

    clf = DebertaGuardClassifier()
    app = create_app(cfg, guard_classifier=clf)
    with TestClient(app) as client:
        health = client.get("/api/health").json()
        assert health["gemini_configured"] is True
        assert health["gemini_model"] == cfg.gemini_model

        res = client.post(
            "/api/evaluate",
            json={"preset_id": "benign-swe", "mode": "guarded"},
        )
        assert res.status_code == 200, res.text
        data = res.json()
        assert data["mode"] == "guarded"
        assert data["verdict"] in {"ALLOW", "WARN"}
        assert isinstance(data["input_tokens"], int)
        assert isinstance(data["tool_trace"], list)
