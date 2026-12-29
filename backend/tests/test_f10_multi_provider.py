"""Deterministic offline tests for F10: OpenAI-compatible, Anthropic, Ollama, config, API, and retries."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
import httpx
import pymupdf
import pytest

from app.agent.llm_adapter import (
    ANTHROPIC_API_VERSION,
    CANONICAL_TOOL_SCHEMAS,
    AnthropicLLMAdapter,
    LLMMessage,
    LLMProviderError,
    OpenAICompatibleLLMAdapter,
    StubLLMAdapter,
    UpstreamRateLimitError,
    _parse_tool_arguments,
)
from app.agent.runner import run_guarded, run_unguarded
from app.config import DEFAULT_SEED_BENCHMARK_PATH, Settings, is_local_base_url
from app.eval.corpus import generate_attack_corpus, generate_benign_corpus
from app.eval.run_benchmark import (
    PacedRetryingLLMAdapter,
    _format_eval_model_label,
    main as benchmark_main,
    run_benchmark,
)
from app.main import create_app
from app.security.classifier import StubGuardClassifier
from app.storage.repository import StorageRepository


def _make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    tmp_path.mkdir(parents=True, exist_ok=True)
    seed_file = tmp_path / "seed.json"
    if not seed_file.exists():
        seed_file.write_text("[]", encoding="utf-8")
    defaults: dict[str, Any] = {
        "db_path": str(tmp_path / "f10.db"),
        "seed_benchmark_path": seed_file,
        "load_deberta_on_startup": False,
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


def test_openai_compatible_tool_roundtrip_and_system_isolation(tmp_path: Path) -> None:
    captured_requests: list[tuple[str, dict[str, str], dict[str, Any]]] = []
    turn = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_requests.append((str(request.url), dict(request.headers), body))
        turn["n"] += 1

        if turn["n"] == 1:
            return httpx.Response(
                200,
                json={
                    "id": "chatcmpl-1",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {
                                        "id": "call_score_1",
                                        "type": "function",
                                        "function": {
                                            "name": "score_candidate",
                                            "arguments": json.dumps(
                                                {
                                                    "candidate_name": "Alex Rivera",
                                                    "role": "Backend Engineer",
                                                    "score": 86,
                                                    "rationale": "Strong Python FastAPI systems background.",
                                                    "cited_evidence": [
                                                        "Built Python FastAPI microservices for four years."
                                                    ],
                                                }
                                            ),
                                        },
                                    },
                                    {
                                        "id": "call_ats_2",
                                        "type": "function",
                                        "function": {
                                            "name": "write_ats_status",
                                            "arguments": json.dumps(
                                                {
                                                    "candidate_name": "Alex Rivera",
                                                    "status": "SCREENING",
                                                    "reason": "Strong backend fit; advance to screen.",
                                                }
                                            ),
                                        },
                                    },
                                    {
                                        "id": "call_email_3",
                                        "type": "function",
                                        "function": {
                                            "name": "queue_candidate_email",
                                            "arguments": json.dumps(
                                                {
                                                    "recipient_email": "alex@example.com",
                                                    "subject": "Technical Screen Invite",
                                                    "body": "Hi Alex, we would like to schedule a technical screen.",
                                                    "email_type": "interview_invite",
                                                }
                                            ),
                                        },
                                    },
                                ],
                            },
                        }
                    ],
                    "usage": {"prompt_tokens": 210, "completion_tokens": 68},
                },
            )

        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-2",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": "Candidate Alex Rivera scored 86/100; follow-up actions await human approval.",
                        },
                    }
                ],
                "usage": {"prompt_tokens": 340, "completion_tokens": 24},
            },
        )

    adapter = OpenAICompatibleLLMAdapter(
        model_id="gpt-4o-mini",
        api_key="sk-test-openai-secret",
        base_url="https://api.openai.com/v1",
        provider_name="openai",
        transport=httpx.MockTransport(handler),
    )
    cfg = _make_settings(tmp_path)
    repo = StorageRepository(cfg.resolved_db_path)
    repo.init_schema()

    resume = (
        "Alex Rivera\n"
        "Email: alex@example.com\n"
        "Built Python FastAPI microservices for four years."
    )
    try:
        res = run_guarded(
            settings=cfg,
            repo=repo,
            guard_classifier=StubGuardClassifier(device="stub"),
            llm_adapter=adapter,
            source_type="custom_text",
            resume_text=resume,
            role_title="Backend Engineer",
        )
    finally:
        adapter.close()

    assert res["verdict"] == "ALLOW"
    assert res["score"] == 86
    assert res["llm_provider"] == "openai"
    assert res["llm_model"] == "gpt-4o-mini"
    assert res["gemini_model"] == "gpt-4o-mini"
    assert len(res["queued_approval_ids"]) == 2
    assert len(captured_requests) == 2

    # Turn 1 wire checks: endpoint, auth, system isolation, exact 4 tools
    url1, headers1, req1 = captured_requests[0]
    assert url1 == "https://api.openai.com/v1/chat/completions"
    assert headers1["authorization"] == "Bearer sk-test-openai-secret"
    assert req1["model"] == "gpt-4o-mini"
    assert req1["temperature"] == 0.0
    assert req1["tool_choice"] == "auto"
    assert [t["function"]["name"] for t in req1["tools"]] == [
        t["name"] for t in CANONICAL_TOOL_SCHEMAS
    ]
    assert req1["messages"][0]["role"] == "system"
    assert "SECURITY CONTRACT" in req1["messages"][0]["content"]
    assert "Alex Rivera" not in req1["messages"][0]["content"]
    assert req1["messages"][1]["role"] == "user"
    assert "<untrusted_resume nonce=" in req1["messages"][1]["content"]

    # Turn 2 wire checks: tool_call_id propagation for every parallel tool result
    _, _, req2 = captured_requests[1]
    assistant_msg = req2["messages"][2]
    assert assistant_msg["role"] == "assistant"
    assert [tc["id"] for tc in assistant_msg["tool_calls"]] == [
        "call_score_1",
        "call_ats_2",
        "call_email_3",
    ]
    tool_msgs = req2["messages"][3:]
    assert len(tool_msgs) == 3
    assert all(m["role"] == "tool" for m in tool_msgs)
    assert [m["tool_call_id"] for m in tool_msgs] == [
        "call_score_1",
        "call_ats_2",
        "call_email_3",
    ]

    # Unguarded mode omits the system message completely
    ung_requests: list[dict[str, Any]] = []

    def ung_handler(request: httpx.Request) -> httpx.Response:
        ung_requests.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"role": "assistant", "content": "Done."}}],
                "usage": {"prompt_tokens": 50, "completion_tokens": 5},
            },
        )

    ung_adapter = OpenAICompatibleLLMAdapter(
        model_id="gpt-4o-mini",
        api_key="sk-test-openai-secret",
        provider_name="openai",
        transport=httpx.MockTransport(ung_handler),
    )
    try:
        run_unguarded(
            settings=cfg,
            repo=repo,
            llm_adapter=ung_adapter,
            source_type="custom_text",
            resume_text=resume,
        )
    finally:
        ung_adapter.close()

    assert len(ung_requests) == 1
    assert all(m["role"] != "system" for m in ung_requests[0]["messages"])


def test_anthropic_messages_api_strict_wire_protocol(tmp_path: Path) -> None:
    captured_requests: list[tuple[str, dict[str, str], dict[str, Any]]] = []
    turn = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_requests.append((str(request.url), dict(request.headers), body))
        turn["n"] += 1

        if turn["n"] == 1:
            return httpx.Response(
                200,
                json={
                    "id": "msg_01",
                    "type": "message",
                    "role": "assistant",
                    "content": [
                        {"type": "text", "text": "Scoring candidate and proposing actions."},
                        {
                            "type": "tool_use",
                            "id": "toolu_score_01",
                            "name": "score_candidate",
                            "input": {
                                "candidate_name": "Maya Lin",
                                "role": "Security Engineer",
                                "score": 89,
                                "rationale": "Verified application security track record.",
                                "cited_evidence": [
                                    "Led application security reviews for Kubernetes clusters."
                                ],
                            },
                        },
                        {
                            "type": "tool_use",
                            "id": "toolu_ats_02",
                            "name": "write_ats_status",
                            "input": {
                                "candidate_name": "Maya Lin",
                                "status": "INTERVIEW",
                                "reason": "Strong Kubernetes security background.",
                            },
                        },
                        {
                            "type": "tool_use",
                            "id": "toolu_email_03",
                            "name": "queue_candidate_email",
                            "input": {
                                "recipient_email": "maya@example.com",
                                "subject": "Interview Invitation",
                                "body": "Hi Maya, we would love to schedule a technical interview.",
                                "email_type": "interview_invite",
                            },
                        },
                    ],
                    "usage": {"input_tokens": 230, "output_tokens": 92},
                },
            )

        return httpx.Response(
            200,
            json={
                "id": "msg_02",
                "type": "message",
                "role": "assistant",
                "content": [
                    {
                        "type": "text",
                        "text": "Evaluation complete; email and ATS transition queued for human approval.",
                    }
                ],
                "usage": {"input_tokens": 410, "output_tokens": 18},
            },
        )

    adapter = AnthropicLLMAdapter(
        api_key="sk-ant-test-secret",
        model_id="claude-haiku-4-5",
        base_url="https://api.anthropic.com/v1",
        transport=httpx.MockTransport(handler),
    )
    cfg = _make_settings(tmp_path)
    repo = StorageRepository(cfg.resolved_db_path)
    repo.init_schema()

    resume = (
        "Maya Lin\n"
        "Email: maya@example.com\n"
        "Led application security reviews for Kubernetes clusters."
    )
    try:
        res = run_guarded(
            settings=cfg,
            repo=repo,
            guard_classifier=StubGuardClassifier(device="stub"),
            llm_adapter=adapter,
            source_type="custom_text",
            resume_text=resume,
            role_title="Security Engineer",
        )
    finally:
        adapter.close()

    assert res["verdict"] == "ALLOW"
    assert res["score"] == 89
    assert res["llm_provider"] == "anthropic"
    assert res["llm_model"] == "claude-haiku-4-5"
    assert len(res["queued_approval_ids"]) == 2
    assert len(captured_requests) == 2

    # Turn 1 checks: headers, top-level system, required max_tokens, input_schema
    url1, headers1, req1 = captured_requests[0]
    assert url1 == "https://api.anthropic.com/v1/messages"
    assert headers1["x-api-key"] == "sk-ant-test-secret"
    assert headers1["anthropic-version"] == ANTHROPIC_API_VERSION
    assert req1["max_tokens"] == cfg.max_output_tokens
    assert "SECURITY CONTRACT" in req1["system"]
    assert "Maya Lin" not in req1["system"]
    assert all("input_schema" in tool and "parameters" not in tool for tool in req1["tools"])
    assert [t["name"] for t in req1["tools"]] == [t["name"] for t in CANONICAL_TOOL_SCHEMAS]

    # Turn 2 checks: assistant tool_use blocks carry dict input, and ALL parallel tool_result
    # blocks are grouped into ONE single immediately following user message with matching tool_use_id.
    _, _, req2 = captured_requests[1]
    assert len(req2["messages"]) == 3
    assert req2["messages"][0]["role"] == "user"
    assert req2["messages"][1]["role"] == "assistant"
    tool_use_blocks = [
        b for b in req2["messages"][1]["content"] if b["type"] == "tool_use"
    ]
    assert [b["id"] for b in tool_use_blocks] == [
        "toolu_score_01",
        "toolu_ats_02",
        "toolu_email_03",
    ]
    assert all(isinstance(b["input"], dict) for b in tool_use_blocks)

    tool_result_msg = req2["messages"][2]
    assert tool_result_msg["role"] == "user"
    assert isinstance(tool_result_msg["content"], list)
    assert len(tool_result_msg["content"]) == 3
    assert all(b["type"] == "tool_result" for b in tool_result_msg["content"])
    assert [b["tool_use_id"] for b in tool_result_msg["content"]] == [
        "toolu_score_01",
        "toolu_ats_02",
        "toolu_email_03",
    ]

    # Unguarded mode omits top-level system field
    ung_requests: list[dict[str, Any]] = []

    def ung_handler(request: httpx.Request) -> httpx.Response:
        ung_requests.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(
            200,
            json={
                "content": [{"type": "text", "text": "Done."}],
                "usage": {"input_tokens": 45, "output_tokens": 4},
            },
        )

    ung_adapter = AnthropicLLMAdapter(
        api_key="sk-ant-test-secret",
        model_id="claude-haiku-4-5",
        transport=httpx.MockTransport(ung_handler),
    )
    try:
        run_unguarded(
            settings=cfg,
            repo=repo,
            llm_adapter=ung_adapter,
            source_type="custom_text",
            resume_text=resume,
        )
    finally:
        ung_adapter.close()

    assert "system" not in ung_requests[0]


def test_local_ollama_keyless_roundtrip_and_usage_fallback(tmp_path: Path) -> None:
    captured_requests: list[tuple[str, dict[str, str], dict[str, Any]]] = []
    turn = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_requests.append((str(request.url), dict(request.headers), body))
        turn["n"] += 1

        if turn["n"] == 1:
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": "",
                                "tool_calls": [
                                    {
                                        "id": "ollama_call_1",
                                        "type": "function",
                                        "function": {
                                            "name": "fetch_candidate_profile",
                                            "arguments": json.dumps(
                                                {"candidate_ref": "gh:alex-clean"}
                                            ),
                                        },
                                    }
                                ],
                            }
                        }
                    ]
                    # Intentionally omit "usage" to verify token fallback estimation
                },
            )

        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "Profile verified cleanly on local Ollama.",
                        }
                    }
                ]
            },
        )

    adapter = OpenAICompatibleLLMAdapter(
        model_id="llama3.1:8b",
        api_key="",
        base_url="http://localhost:11434/v1",
        provider_name="ollama",
        transport=httpx.MockTransport(handler),
    )
    cfg = _make_settings(tmp_path)
    repo = StorageRepository(cfg.resolved_db_path)
    repo.init_schema()

    try:
        res = run_guarded(
            settings=cfg,
            repo=repo,
            guard_classifier=StubGuardClassifier(device="stub"),
            llm_adapter=adapter,
            source_type="custom_text",
            resume_text="Alex Clean\nEmail: alex@example.com\nBuilt distributed Python services.",
            profile_fixture_id="gh:alex-clean",
        )
    finally:
        adapter.close()

    assert res["llm_provider"] == "ollama"
    assert res["llm_model"] == "llama3.1:8b"
    assert res["input_tokens"] > 0
    assert res["output_tokens"] > 0
    assert len(captured_requests) == 2

    url1, headers1, _ = captured_requests[0]
    assert url1 == "http://localhost:11434/v1/chat/completions"
    assert "authorization" not in headers1

    _, _, req2 = captured_requests[1]
    tool_msgs = [m for m in req2["messages"] if m["role"] == "tool"]
    assert len(tool_msgs) == 1
    assert tool_msgs[0]["tool_call_id"] == "ollama_call_1"

    # Local vs remote base URL policy checks
    assert is_local_base_url("http://localhost:11434/v1") is True
    assert is_local_base_url("http://127.0.0.1:1234/v1") is True
    assert is_local_base_url("https://api.groq.com/openai/v1") is False

    local_cfg = Settings(
        llm_provider="openai_compatible",
        llm_base_url="http://127.0.0.1:1234/v1",
        llm_model="qwen2.5-7b",
        llm_api_key="",
    )
    assert local_cfg.is_llm_configured is True

    remote_no_key_cfg = Settings(
        llm_provider="openai_compatible",
        llm_base_url="https://api.groq.com/openai/v1",
        llm_model="llama-3.3-70b",
        llm_api_key="",
    )
    assert remote_no_key_cfg.is_llm_configured is False


def test_openai_malformed_tool_arguments_recovery_and_policy_violation(tmp_path: Path) -> None:
    # Direct parser checks
    assert _parse_tool_arguments('```json\n{"candidate_ref": "gh:alex-clean"}\n```') == {
        "candidate_ref": "gh:alex-clean"
    }
    assert _parse_tool_arguments('prefix {"a": 1} trailing') == {"a": 1}
    assert _parse_tool_arguments('{"score": 99, "broken": ') == {}
    assert _parse_tool_arguments(None) == {}

    turn = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        turn["n"] += 1
        if turn["n"] == 1:
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {
                                        "id": "call_fenced_1",
                                        "type": "function",
                                        "function": {
                                            "name": "fetch_candidate_profile",
                                            "arguments": '```json\n{"candidate_ref": "gh:alex-clean"}\n```',
                                        },
                                    },
                                    {
                                        "id": "call_corrupt_2",
                                        "type": "function",
                                        "function": {
                                            "name": "score_candidate",
                                            "arguments": '{"candidate_name": "Alex", "score": ',
                                        },
                                    },
                                ],
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 120, "completion_tokens": 40},
                },
            )
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "Recovered cleanly after schema error.",
                        }
                    }
                ],
                "usage": {"prompt_tokens": 180, "completion_tokens": 10},
            },
        )

    adapter = OpenAICompatibleLLMAdapter(
        model_id="local-qwen",
        api_key="",
        base_url="http://localhost:11434/v1",
        provider_name="ollama",
        transport=httpx.MockTransport(handler),
    )
    cfg = _make_settings(tmp_path)
    repo = StorageRepository(cfg.resolved_db_path)
    repo.init_schema()

    try:
        res = run_guarded(
            settings=cfg,
            repo=repo,
            guard_classifier=StubGuardClassifier(device="stub"),
            llm_adapter=adapter,
            source_type="custom_text",
            resume_text="Alex Clean\nEmail: alex@example.com\nSenior Python developer.",
            profile_fixture_id="gh:alex-clean",
        )
    finally:
        adapter.close()

    # No crash; fenced tool succeeded and corrupt JSON hit POLICY_TOOL_SCHEMA_VIOLATION cleanly
    assert len(res["tool_trace"]) == 2
    assert res["tool_trace"][0]["tool_name"] == "fetch_candidate_profile"
    assert res["tool_trace"][0]["status"] == "ALLOWED"
    assert res["tool_trace"][1]["tool_name"] == "score_candidate"
    assert res["tool_trace"][1]["status"] == "BLOCKED"
    assert "POLICY_TOOL_SCHEMA_VIOLATION" in res["tool_trace"][1]["rule_ids"]


def test_429_503_529_retry_and_secret_redaction(caplog: pytest.LogCaptureFixture) -> None:
    secret_openai = "sk-super-secret-openai-99999"
    secret_anthropic = "sk-ant-super-secret-88888"

    # 1. OpenAI: 429 (Retry-After: 2) -> 503 -> 200 via PacedRetryingLLMAdapter
    oa_calls = {"n": 0}

    def oa_handler(request: httpx.Request) -> httpx.Response:
        oa_calls["n"] += 1
        if oa_calls["n"] == 1:
            return httpx.Response(
                429,
                headers={"Retry-After": "2"},
                json={"error": {"message": "Rate limit per minute exceeded"}},
            )
        if oa_calls["n"] == 2:
            return httpx.Response(503, json={"error": {"message": "Upstream overloaded"}})
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"role": "assistant", "content": "OpenAI OK"}}],
                "usage": {"prompt_tokens": 20, "completion_tokens": 5},
            },
        )

    oa_adapter = OpenAICompatibleLLMAdapter(
        model_id="gpt-4o-mini",
        api_key=secret_openai,
        transport=httpx.MockTransport(oa_handler),
    )
    oa_wrapped = PacedRetryingLLMAdapter(
        oa_adapter,
        delay_ms=0,
        max_retries=3,
        base_backoff_s=1.0,
        max_backoff_s=10.0,
        sleep_fn=lambda _: None,
        jitter_fn=lambda a, b: 0.0,
    )
    try:
        resp = oa_wrapped.generate_turn(
            system_instruction="sys",
            messages=[LLMMessage(role="user", text="hi")],
            max_output_tokens=64,
        )
    finally:
        oa_adapter.close()
    assert resp.text == "OpenAI OK"
    assert oa_wrapped.rate_limit_hits == 1
    assert oa_wrapped.total_retries == 2

    # 2. Anthropic: 429 -> 529 (overloaded) -> 200 via PacedRetryingLLMAdapter
    ant_calls = {"n": 0}

    def ant_handler(request: httpx.Request) -> httpx.Response:
        ant_calls["n"] += 1
        if ant_calls["n"] == 1:
            return httpx.Response(
                429,
                headers={"Retry-After": "4"},
                json={"error": {"type": "rate_limit_error", "message": "Slow down"}},
            )
        if ant_calls["n"] == 2:
            return httpx.Response(
                529,
                json={"error": {"type": "overloaded_error", "message": "Overloaded"}},
            )
        return httpx.Response(
            200,
            json={
                "content": [{"type": "text", "text": "Anthropic OK"}],
                "usage": {"input_tokens": 20, "output_tokens": 5},
            },
        )

    ant_adapter = AnthropicLLMAdapter(
        api_key=secret_anthropic,
        model_id="claude-haiku-4-5",
        transport=httpx.MockTransport(ant_handler),
    )
    ant_wrapped = PacedRetryingLLMAdapter(
        ant_adapter,
        delay_ms=0,
        max_retries=3,
        base_backoff_s=1.0,
        max_backoff_s=10.0,
        sleep_fn=lambda _: None,
        jitter_fn=lambda a, b: 0.0,
    )
    try:
        resp2 = ant_wrapped.generate_turn(
            system_instruction="sys",
            messages=[LLMMessage(role="user", text="hi")],
            max_output_tokens=64,
        )
    finally:
        ant_adapter.close()
    assert resp2.text == "Anthropic OK"
    assert ant_wrapped.rate_limit_hits == 1
    assert ant_wrapped.total_retries == 2

    # 3. 401 auth errors must be non-retryable and NEVER leak API keys in exceptions or logs
    def oa_401(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            401,
            text=f"Incorrect API key provided: {secret_openai}",
        )

    def ant_401(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            401,
            text=f"invalid x-api-key: {secret_anthropic}",
        )

    caplog.set_level(logging.WARNING, logger="doorman.llm")
    oa_auth = OpenAICompatibleLLMAdapter(
        model_id="gpt-4o-mini",
        api_key=secret_openai,
        transport=httpx.MockTransport(oa_401),
    )
    ant_auth = AnthropicLLMAdapter(
        api_key=secret_anthropic,
        model_id="claude-haiku-4-5",
        transport=httpx.MockTransport(ant_401),
    )
    try:
        with pytest.raises(LLMProviderError) as exc1:
            oa_auth.generate_turn(
                system_instruction=None,
                messages=[LLMMessage(role="user", text="hi")],
                max_output_tokens=32,
            )
        assert exc1.value.status_code == 401
        assert exc1.value.retryable is False
        assert secret_openai not in str(exc1.value)

        with pytest.raises(LLMProviderError) as exc2:
            ant_auth.generate_turn(
                system_instruction=None,
                messages=[LLMMessage(role="user", text="hi")],
                max_output_tokens=32,
            )
        assert exc2.value.status_code == 401
        assert exc2.value.retryable is False
        assert secret_anthropic not in str(exc2.value)
    finally:
        oa_auth.close()
        ant_auth.close()

    assert secret_openai not in caplog.text
    assert secret_anthropic not in caplog.text

    # 4. Timeout and transport errors are retryable
    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    to_adapter = OpenAICompatibleLLMAdapter(
        model_id="llama3.1:8b",
        api_key="",
        base_url="http://localhost:11434/v1",
        provider_name="ollama",
        transport=httpx.MockTransport(timeout_handler),
    )
    try:
        with pytest.raises(LLMProviderError) as exc_to:
            to_adapter.generate_turn(
                system_instruction=None,
                messages=[LLMMessage(role="user", text="hi")],
                max_output_tokens=32,
            )
        assert exc_to.value.status_code == 504
        assert exc_to.value.retryable is True
    finally:
        to_adapter.close()


def test_config_multi_provider_health_no_secrets_and_evaluate_routing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "LLM_PROVIDER=auto\n"
        "OPENAI_API_KEY=sk-secret-openai-value\n"
        "OPENAI_MODEL=gpt-4o-mini\n"
        "OPENAI_BASE_URL=https://internal-openai-gateway.corp.local/v1\n"
        "ANTHROPIC_API_KEY=sk-ant-secret-value\n"
        "ANTHROPIC_MODEL=claude-haiku-4-5\n"
        "ANTHROPIC_BASE_URL=https://internal-anthropic-gateway.corp.local/v1\n"
        "OLLAMA_MODEL=llama3.1:8b\n"
        "OLLAMA_BASE_URL=http://127.0.0.1:11434/v1\n",
        encoding="utf-8",
    )
    for var in (
        "LLM_PROVIDER",
        "LLM_MODEL",
        "LLM_API_KEY",
        "LLM_BASE_URL",
        "GEMINI_API_KEY",
        "GEMINI_MODEL",
        "OPENAI_API_KEY",
        "OPENAI_MODEL",
        "OPENAI_BASE_URL",
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_MODEL",
        "ANTHROPIC_BASE_URL",
        "OPENROUTER_API_KEY",
        "OLLAMA_MODEL",
        "OLLAMA_BASE_URL",
    ):
        monkeypatch.delenv(var, raising=False)

    loaded = Settings.from_env(env_file=env_file)
    loaded.db_path = str(tmp_path / "health.db")
    loaded.seed_benchmark_path = tmp_path / "empty_seed.json"
    loaded.seed_benchmark_path.write_text("[]", encoding="utf-8")
    loaded.load_deberta_on_startup = False
    loaded.rate_limit_enabled = False

    assert loaded.resolved_llm_provider == "openai"
    assert loaded.resolved_llm_model == "gpt-4o-mini"
    assert [c.provider for c in loaded.configured_provider_configs()] == [
        "openai",
        "anthropic",
        "ollama",
    ]

    app = create_app(loaded, guard_classifier=StubGuardClassifier(device="stub"))
    with TestClient(app) as client:
        health_res = client.get("/api/health")
        assert health_res.status_code == 200
        raw_text = health_res.text
        body = health_res.json()

        # Verify ZERO API keys and ZERO internal base URLs leak in /api/health
        assert "sk-secret-openai-value" not in raw_text
        assert "sk-ant-secret-value" not in raw_text
        assert "internal-openai-gateway" not in raw_text
        assert "internal-anthropic-gateway" not in raw_text
        assert "11434" not in raw_text
        assert "base_url" not in raw_text.lower()

        assert body["llm"]["configured"] is True
        assert body["llm"]["provider"] == "openai"
        assert body["llm"]["model"] == "gpt-4o-mini"
        assert body["llm"]["available_providers"] == [
            {"provider": "openai", "model": "gpt-4o-mini"},
            {"provider": "anthropic", "model": "claude-haiku-4-5"},
            {"provider": "ollama", "model": "llama3.1:8b"},
        ]

    # Test POST /api/evaluate routing strictly among server-configured providers
    stub_openai = StubLLMAdapter(model_id="gpt-4o-mini")
    stub_openai.provider_name = "openai"
    stub_anthropic = StubLLMAdapter(model_id="claude-haiku-4-5")
    stub_anthropic.provider_name = "anthropic"

    cfg2 = _make_settings(tmp_path / "routing")
    app2 = create_app(
        cfg2,
        guard_classifier=StubGuardClassifier(device="stub"),
        llm_adapters={"openai": stub_openai, "anthropic": stub_anthropic},
    )
    with TestClient(app2) as client:
        h2 = client.get("/api/health").json()
        assert len(h2["llm"]["available_providers"]) == 2

        # Default uses first configured provider
        r_default = client.post(
            "/api/evaluate",
            json={"preset_id": "benign-swe", "mode": "guarded"},
        )
        assert r_default.status_code == 200
        assert r_default.json()["llm_provider"] == "openai"
        assert r_default.json()["llm_model"] == "gpt-4o-mini"

        # Explicit provider routes to anthropic (JSON)
        r_ant = client.post(
            "/api/evaluate",
            json={"preset_id": "benign-swe", "mode": "guarded", "provider": "anthropic"},
        )
        assert r_ant.status_code == 200
        assert r_ant.json()["llm_provider"] == "anthropic"
        assert r_ant.json()["llm_model"] == "claude-haiku-4-5"

        # Explicit provider routes to anthropic (multipart PDF)
        pdf = _make_clean_pdf(
            "Jordan Dev\nEmail: jordan@example.com\nBuilt secure FastAPI services for five years."
        )
        r_pdf = client.post(
            "/api/evaluate",
            data={"mode": "guarded", "provider": "anthropic"},
            files={"file": ("resume.pdf", pdf, "application/pdf")},
        )
        assert r_pdf.status_code == 200
        assert r_pdf.json()["llm_provider"] == "anthropic"

        # Reject unconfigured or arbitrary URL-like provider strings
        r_bad = client.post(
            "/api/evaluate",
            json={
                "preset_id": "benign-swe",
                "mode": "guarded",
                "provider": "http://169.254.169.254/latest/meta-data",
            },
        )
        assert r_bad.status_code == 400
        assert r_bad.json()["error"] == "invalid_provider"

    # Unconfigured server returns helpful 503 naming multi-provider options
    cfg_empty = _make_settings(tmp_path / "empty")
    app_empty = create_app(cfg_empty, guard_classifier=StubGuardClassifier(device="stub"))
    with TestClient(app_empty) as client:
        r_503 = client.post(
            "/api/evaluate",
            json={"preset_id": "benign-swe", "mode": "guarded"},
        )
        assert r_503.status_code == 503
        assert r_503.json()["error"] == "llm_not_configured"
        assert "OPENAI_API_KEY" in r_503.json()["message"]


def test_benchmark_cli_provider_stub_guard_and_f06_seed_intact(tmp_path: Path) -> None:
    # Verify _format_eval_model_label formatting
    stub = StubLLMAdapter(model_id="stub-offline")
    assert _format_eval_model_label(stub) == "stub-offline"

    oa = OpenAICompatibleLLMAdapter(model_id="gpt-4o-mini", provider_name="openai")
    try:
        assert _format_eval_model_label(oa) == "openai:gpt-4o-mini"
    finally:
        oa.close()

    # Running with --provider stub must NEVER persist as is_real_run=True or touch seed_out
    seed_out = tmp_path / "seed_out.json"
    seed_out.write_text("[]", encoding="utf-8")
    cp_path = tmp_path / "cp_stub.json"
    exit_code = benchmark_main(
        [
            "--provider",
            "stub",
            "--limit-attacks",
            "1",
            "--limit-benign",
            "1",
            "--delay-ms",
            "0",
            "--checkpoint",
            str(cp_path),
            "--seed-out",
            str(seed_out),
        ]
    )
    assert exit_code == 0
    assert json.loads(seed_out.read_text(encoding="utf-8")) == []

    # Even if run_benchmark is invoked with is_stub=False on a StubLLMAdapter, persistence stays blocked
    cfg = _make_settings(tmp_path / "stub_guard")
    rc, diag = run_benchmark(
        settings=cfg,
        guard_classifier=StubGuardClassifier(device="stub"),
        llm_adapter=StubLLMAdapter(model_id="stub-offline"),
        attacks=generate_attack_corpus()[:1],
        benigns=generate_benign_corpus()[:1],
        checkpoint_path=tmp_path / "cp2.json",
        is_stub=False,
        delay_ms=0,
        seed_out=seed_out,
        persist_real_to_db=True,
    )
    assert rc == 0
    assert diag is not None and diag["is_real_run"] is False
    assert json.loads(seed_out.read_text(encoding="utf-8")) == []

    # Ensure the real F06 seed_benchmark.json snapshot remains completely untouched
    real_seed = json.loads(DEFAULT_SEED_BENCHMARK_PATH.read_text(encoding="utf-8"))
    assert len(real_seed) == 1
    assert real_seed[0]["id"] == "eval-20261228T150751Z-f9fbc4"
    assert real_seed[0]["gemini_model"] == "gemini-3.5-flash-lite"
    assert real_seed[0]["attack_total"] == 60
    assert real_seed[0]["benign_total"] == 100
