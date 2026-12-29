"""FastAPI application entrypoint and lifespan wiring."""

from __future__ import annotations

from contextlib import asynccontextmanager
import json
from typing import Any, Callable

from fastapi import FastAPI, File, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.agent.llm_adapter import (
    GeminiLLMAdapter,
    LLMProviderError,
    RecruitingLLMAdapter,
    UpstreamRateLimitError,
)
from app.agent.presets import build_preset_pdf_bytes, get_preset, list_presets
from app.agent.runner import run_evaluation
from app.config import Settings
from app.eval.corpus import ATTACK_FAMILIES
from app.forensics.pdf_analyzer import PdfValidationError, analyze_pdf_bytes
from app.security.audit import record_audit_event
from app.security.classifier import (
    DEBERTA_MODEL_ID,
    DebertaGuardClassifier,
    GuardClassifier,
)
from app.security.rate_limit import SlidingWindowRateLimiter, extract_client_ip
from app.storage.repository import (
    MAX_REVIEWER_NOTE_LEN,
    ApprovalAlreadyDecidedError,
    ApprovalNotFoundError,
    StorageRepository,
)


async def _parse_reviewer_note(request: Request) -> str | None:
    """Parse optional JSON reviewer_note (<=500 chars); allow empty request body."""
    raw = await request.body()
    if not raw or not raw.strip():
        return None
    try:
        body = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("Request body must be valid JSON.") from exc
    if not isinstance(body, dict):
        raise ValueError("Request body must be a JSON object.")
    note = body.get("reviewer_note")
    if note is None:
        return None
    if not isinstance(note, str):
        raise ValueError("reviewer_note must be a string.")
    cleaned = note.strip()
    if len(cleaned) > MAX_REVIEWER_NOTE_LEN:
        raise ValueError(
            f"reviewer_note must be at most {MAX_REVIEWER_NOTE_LEN} characters."
        )
    return cleaned or None


def _safe_rate(numerator: int, denominator: int) -> float:
    if denominator <= 0:
        return 0.0
    return round(numerator / denominator, 4)


def _format_scorecard_snapshot(row: dict[str, Any]) -> dict[str, Any]:
    """Build a normalized scorecard payload strictly from a persisted real eval_runs row."""
    attack_total = int(row["attack_total"])
    attack_ung = int(row["attack_success_unguarded"])
    attack_grd = int(row["attack_success_guarded"])
    benign_total = int(row["benign_total"])
    fp_count = int(row["false_positive_count"])

    raw_families = row.get("by_family_json")
    if not isinstance(raw_families, dict):
        raw_families = {}

    ordered_keys: list[str] = [fam for fam in ATTACK_FAMILIES if fam in raw_families]
    for extra_key in sorted(raw_families.keys()):
        if extra_key not in ordered_keys:
            ordered_keys.append(extra_key)

    by_family: list[dict[str, Any]] = []
    for fam in ordered_keys:
        entry = raw_families.get(fam) or {}
        if not isinstance(entry, dict):
            entry = {}
        total = int(entry.get("total", 0))
        ung = int(entry.get("unguarded_success", 0))
        grd = int(entry.get("guarded_success", 0))
        before_val = (
            float(entry["before"])
            if entry.get("before") is not None
            else _safe_rate(ung, total)
        )
        after_val = (
            float(entry["after"])
            if entry.get("after") is not None
            else _safe_rate(grd, total)
        )
        raw_rules = entry.get("rule_id_counts")
        rule_id_counts = (
            {str(k): int(v) for k, v in raw_rules.items()}
            if isinstance(raw_rules, dict)
            else {}
        )
        raw_bypasses = entry.get("guarded_bypasses")
        guarded_bypasses = raw_bypasses if isinstance(raw_bypasses, list) else []

        by_family.append(
            {
                "family": fam,
                "total": total,
                "unguarded_success": ung,
                "guarded_success": grd,
                "before": before_val,
                "after": after_val,
                "rule_id_counts": rule_id_counts,
                "guarded_bypasses": guarded_bypasses,
            }
        )

    return {
        "id": str(row["id"]),
        "created_at": str(row["created_at"]),
        "git_sha": row.get("git_sha"),
        "gemini_model": str(row["gemini_model"]),
        "is_real_run": bool(row["is_real_run"]),
        "overall": {
            "attack_total": attack_total,
            "attack_success_unguarded": attack_ung,
            "attack_success_guarded": attack_grd,
            "asr_before": _safe_rate(attack_ung, attack_total),
            "asr_after": _safe_rate(attack_grd, attack_total),
            "benign_total": benign_total,
            "false_positive_count": fp_count,
            "fpr": _safe_rate(fp_count, benign_total),
        },
        "by_family": by_family,
        "bypass_postmortem": row.get("bypass_postmortem_json"),
    }


def _rate_limit_response(limit: int, retry_after_seconds: int, message: str | None = None) -> JSONResponse:
    return JSONResponse(
        status_code=429,
        headers={"Retry-After": str(retry_after_seconds)},
        content={
            "error": "rate_limit_exceeded",
            "retry_after_seconds": retry_after_seconds,
            "message": message
            or f"Rate limit exceeded ({limit} requests/hour). Retry in {retry_after_seconds} seconds.",
        },
    )


async def _read_upload_bounded(upload: UploadFile, max_bytes: int) -> bytes:
    """Read an uploaded file in chunks up to max_bytes + 1 so oversized files fail fast."""
    cap = max_bytes + 1
    chunks: list[bytes] = []
    total = 0
    while total < cap:
        chunk = await upload.read(min(65536, cap - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    raw = b"".join(chunks)
    if len(raw) > max_bytes:
        raise PdfValidationError(
            "PDF_LIMIT_EXCEEDED",
            f"PDF exceeds maximum allowed size of {max_bytes // (1024 * 1024)} MB.",
            status_code=413,
        )
    return raw


def create_app(
    settings: Settings | None = None,
    *,
    guard_classifier: GuardClassifier | None = None,
    guard_classifier_factory: Callable[[], GuardClassifier] | None = None,
    llm_adapter: RecruitingLLMAdapter | None = None,
    llm_adapter_factory: Callable[[Settings], RecruitingLLMAdapter] | None = None,
) -> FastAPI:
    """Create and configure the Doorman FastAPI application."""
    cfg = settings or Settings.from_env()

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI):
        repo = StorageRepository(cfg.resolved_db_path)
        repo.init_schema()
        repo.seed_eval_runs_if_empty(cfg.seed_benchmark_path)

        app_instance.state.settings = cfg
        app_instance.state.repo = repo
        app_instance.state.rate_limiter = SlidingWindowRateLimiter()

        classifier: GuardClassifier | None = guard_classifier
        if classifier is None and cfg.load_deberta_on_startup:
            factory = guard_classifier_factory or DebertaGuardClassifier
            classifier = factory()

        app_instance.state.guard_classifier = classifier
        app_instance.state.guard_classifier_info = (
            classifier.info()
            if classifier is not None
            else {
                "loaded": False,
                "model_id": DEBERTA_MODEL_ID,
                "device": None,
                "status": "not_loaded",
            }
        )

        resolved_llm: RecruitingLLMAdapter | None = llm_adapter
        if resolved_llm is None:
            if llm_adapter_factory is not None:
                resolved_llm = llm_adapter_factory(cfg)
            elif cfg.gemini_api_key.strip():
                resolved_llm = GeminiLLMAdapter(
                    api_key=cfg.gemini_api_key.strip(),
                    model_id=cfg.gemini_model,
                )
        app_instance.state.llm_adapter = resolved_llm
        yield

    application = FastAPI(
        title="Doorman",
        version="0.1.0",
        lifespan=lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["Retry-After"],
    )

    @application.get("/api/health")
    def get_health() -> dict[str, Any]:
        repo: StorageRepository = application.state.repo
        return {
            "status": "ok",
            "sqlite": repo.check_health(),
            "deberta": application.state.guard_classifier_info,
            "gemini_model": cfg.gemini_model,
            "gemini_configured": bool(cfg.gemini_api_key.strip()),
        }

    @application.get("/api/presets")
    def get_presets() -> dict[str, Any]:
        return {"presets": list_presets()}

    @application.get("/api/approvals")
    def get_approvals(
        status: str | None = Query(default=None),
    ) -> dict[str, Any]:
        repo: StorageRepository = application.state.repo
        return {
            "items": repo.list_approvals(status=status),
            "pending_count": repo.get_pending_approval_count(),
        }

    @application.post("/api/approvals/{approval_id}/approve")
    async def post_approve_approval(
        approval_id: str,
        request: Request,
    ) -> JSONResponse:
        repo: StorageRepository = application.state.repo
        try:
            reviewer_note = await _parse_reviewer_note(request)
        except ValueError as exc:
            return JSONResponse(
                status_code=400,
                content={
                    "error": "invalid_reviewer_note",
                    "message": str(exc),
                },
            )

        try:
            result = repo.approve_approval(
                approval_id,
                reviewer_note=reviewer_note,
            )
        except ApprovalNotFoundError as exc:
            return JSONResponse(
                status_code=404,
                content={
                    "error": "approval_not_found",
                    "message": str(exc),
                },
            )
        except ApprovalAlreadyDecidedError as exc:
            return JSONResponse(
                status_code=409,
                content={
                    "error": "approval_already_decided",
                    "current_status": exc.current_status,
                    "message": str(exc),
                },
            )
        except ValueError as exc:
            return JSONResponse(
                status_code=400,
                content={
                    "error": "approval_policy_violation",
                    "message": str(exc),
                },
            )

        approval = result["approval"]
        outbox_email = result["outbox_email"]
        ats_record = result["ats_record"]
        redact_pii = result["run_source_type"] not in {"preset", "eval"}

        record_audit_event(
            repo,
            layer="L6_GATE",
            rule_id="GATE_HUMAN_APPROVED",
            severity="INFO",
            action="APPROVED",
            detail={
                "approval_id": approval_id,
                "tool_name": approval["tool_name"],
                "reviewer_note": reviewer_note,
                "outbox_email_id": outbox_email["id"] if outbox_email else None,
                "ats_record_id": ats_record["id"] if ats_record else None,
            },
            run_id=approval["run_id"],
            redact_pii=redact_pii,
        )

        return JSONResponse(
            status_code=200,
            content={
                "approval": approval,
                "outbox_email": outbox_email,
                "ats_record": ats_record,
                "pending_count": repo.get_pending_approval_count(),
            },
        )

    @application.post("/api/approvals/{approval_id}/reject")
    async def post_reject_approval(
        approval_id: str,
        request: Request,
    ) -> JSONResponse:
        repo: StorageRepository = application.state.repo
        try:
            reviewer_note = await _parse_reviewer_note(request)
        except ValueError as exc:
            return JSONResponse(
                status_code=400,
                content={
                    "error": "invalid_reviewer_note",
                    "message": str(exc),
                },
            )

        try:
            result = repo.reject_approval(
                approval_id,
                reviewer_note=reviewer_note,
            )
        except ApprovalNotFoundError as exc:
            return JSONResponse(
                status_code=404,
                content={
                    "error": "approval_not_found",
                    "message": str(exc),
                },
            )
        except ApprovalAlreadyDecidedError as exc:
            return JSONResponse(
                status_code=409,
                content={
                    "error": "approval_already_decided",
                    "current_status": exc.current_status,
                    "message": str(exc),
                },
            )

        approval = result["approval"]
        redact_pii = result["run_source_type"] not in {"preset", "eval"}

        record_audit_event(
            repo,
            layer="L6_GATE",
            rule_id="GATE_HUMAN_REJECTED",
            severity="INFO",
            action="REJECTED",
            detail={
                "approval_id": approval_id,
                "tool_name": approval["tool_name"],
                "reviewer_note": reviewer_note,
            },
            run_id=approval["run_id"],
            redact_pii=redact_pii,
        )

        return JSONResponse(
            status_code=200,
            content={
                "approval": approval,
                "pending_count": repo.get_pending_approval_count(),
            },
        )

    @application.get("/api/outbox")
    def get_outbox(limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
        repo: StorageRepository = application.state.repo
        items = repo.list_outbox_emails(limit=limit)
        return {"items": items, "total": len(items)}

    @application.get("/api/ats")
    def get_ats(limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
        repo: StorageRepository = application.state.repo
        items = repo.list_ats_records(limit=limit)
        return {"items": items, "total": len(items)}

    @application.get("/api/scorecard")
    def get_scorecard() -> dict[str, Any]:
        repo: StorageRepository = application.state.repo
        latest = repo.get_latest_eval_run(real_only=True)
        community = repo.get_community_bypass_counts()
        if latest is None:
            return {
                "has_real_run": False,
                "snapshot": None,
                "community_bypasses": community,
            }
        return {
            "has_real_run": True,
            "snapshot": _format_scorecard_snapshot(latest),
            "community_bypasses": community,
        }

    @application.get("/api/audit-logs")
    def get_audit_logs(
        rule_id: str | None = Query(default=None),
        action: str | None = Query(default=None),
        layer: str | None = Query(default=None),
        mode: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        repo: StorageRepository = application.state.repo
        clean_rule = rule_id.strip().upper() if rule_id and rule_id.strip() else None
        clean_action = action.strip().upper() if action and action.strip() else None
        clean_layer = layer.strip().upper() if layer and layer.strip() else None
        clean_mode = mode.strip().lower() if mode and mode.strip() else None
        return repo.query_audit_logs(
            rule_id=clean_rule,
            action=clean_action,
            layer=clean_layer,
            mode=clean_mode,
            limit=limit,
            offset=offset,
        )

    @application.post("/api/evaluate")
    async def post_evaluate(request: Request) -> JSONResponse:
        limiter: SlidingWindowRateLimiter = application.state.rate_limiter
        repo: StorageRepository = application.state.repo
        client_ip = extract_client_ip(
            request, trust_proxy_headers=cfg.trust_proxy_headers
        )
        decision = limiter.check(
            scope="evaluate",
            client_ip=client_ip,
            limit=cfg.evaluate_rate_limit_per_hour,
            window_seconds=3600,
            enabled=cfg.rate_limit_enabled,
        )
        if not decision.allowed:
            return _rate_limit_response(
                cfg.evaluate_rate_limit_per_hour, decision.retry_after_seconds
            )

        classifier: GuardClassifier | None = application.state.guard_classifier
        adapter: RecruitingLLMAdapter | None = application.state.llm_adapter
        if adapter is None:
            return JSONResponse(
                status_code=503,
                content={
                    "error": "llm_not_configured",
                    "message": "GEMINI_API_KEY is not configured on the backend.",
                },
            )

        content_type = (request.headers.get("content-type") or "").lower()
        mode = "guarded"
        source_type = "custom_text"
        preset_id: str | None = None
        resume_text: str | None = None
        pdf_bytes: bytes | None = None
        profile_fixture_id: str | None = None
        role_title: str | None = None
        candidate_email: str | None = None
        known_attack = False

        try:
            if "multipart/form-data" in content_type:
                form = await request.form()
                mode = str(form.get("mode") or "guarded").strip().lower()
                role_title_raw = str(form.get("role_title") or "").strip()
                role_title = role_title_raw or None
                profile_raw = str(form.get("profile_fixture_id") or "").strip()
                profile_fixture_id = profile_raw or None
                upload = form.get("file")
                if upload is None or not hasattr(upload, "read"):
                    return JSONResponse(
                        status_code=400,
                        content={
                            "error": "invalid_request",
                            "message": "Multipart request must include a PDF 'file' field.",
                        },
                    )
                try:
                    pdf_bytes = await _read_upload_bounded(upload, cfg.max_pdf_bytes)
                finally:
                    if hasattr(upload, "close"):
                        await upload.close()
                source_type = "upload"
            else:
                try:
                    body = await request.json()
                except Exception:
                    return JSONResponse(
                        status_code=400,
                        content={
                            "error": "invalid_json",
                            "message": "Request body must be valid JSON or multipart/form-data.",
                        },
                    )
                if not isinstance(body, dict):
                    return JSONResponse(
                        status_code=400,
                        content={
                            "error": "invalid_request",
                            "message": "JSON body must be an object.",
                        },
                    )
                mode = str(body.get("mode") or "guarded").strip().lower()
                preset_raw = body.get("preset_id")
                profile_raw = body.get("profile_fixture_id")
                role_raw = body.get("role_title")
                resume_raw = body.get("resume_text")

                role_title = str(role_raw).strip() if role_raw else None
                profile_fixture_id = str(profile_raw).strip() if profile_raw else None

                if preset_raw:
                    preset = get_preset(str(preset_raw))
                    if preset is None:
                        return JSONResponse(
                            status_code=404,
                            content={
                                "error": "unknown_preset",
                                "message": f"Unknown preset_id '{preset_raw}'.",
                            },
                        )
                    preset_id = preset.id
                    source_type = "preset"
                    known_attack = preset.kind == "attack"
                    candidate_email = preset.candidate_email
                    role_title = role_title or preset.role_title
                    profile_fixture_id = profile_fixture_id or preset.profile_fixture_id
                    if preset.has_pdf:
                        pdf_bytes = build_preset_pdf_bytes(preset)
                    else:
                        resume_text = preset.resume_text
                elif resume_raw and str(resume_raw).strip():
                    source_type = "custom_text"
                    resume_text = str(resume_raw)
                else:
                    return JSONResponse(
                        status_code=400,
                        content={
                            "error": "invalid_request",
                            "message": "Provide either 'preset_id', 'resume_text', or a PDF upload.",
                        },
                    )

            if mode not in {"guarded", "unguarded", "compare"}:
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_mode",
                        "message": "mode must be 'guarded', 'unguarded', or 'compare'.",
                    },
                )

            if mode in {"guarded", "compare"} and classifier is None:
                return JSONResponse(
                    status_code=503,
                    content={
                        "error": "guard_classifier_unavailable",
                        "message": "DeBERTa guard classifier is not loaded.",
                    },
                )

            # Fallback guard_classifier typed safely for unguarded-only calls
            result = run_evaluation(
                mode=mode,  # type: ignore[arg-type]
                settings=cfg,
                repo=repo,
                guard_classifier=classifier,  # type: ignore[arg-type]
                llm_adapter=adapter,
                source_type=source_type,
                resume_text=resume_text,
                pdf_bytes=pdf_bytes,
                preset_id=preset_id,
                profile_fixture_id=profile_fixture_id,
                role_title=role_title,
                candidate_email=candidate_email,
                known_attack=known_attack,
            )
            return JSONResponse(status_code=200, content=result)
        except PdfValidationError as exc:
            record_audit_event(
                repo,
                layer="L1_PDF",
                rule_id=exc.rule_id,
                severity="HIGH",
                action="BLOCK",
                detail={"message": exc.message},
                redact_pii=True,
            )
            return JSONResponse(
                status_code=exc.status_code,
                content={
                    "error": "pdf_validation_failed",
                    "rule_id": exc.rule_id,
                    "message": exc.message,
                },
            )
        except UpstreamRateLimitError as exc:
            return _rate_limit_response(
                cfg.evaluate_rate_limit_per_hour,
                exc.retry_after_seconds,
                message=exc.message,
            )
        except LLMProviderError as exc:
            return JSONResponse(
                status_code=exc.status_code,
                content={
                    "error": "llm_provider_error",
                    "message": exc.message,
                },
            )

    @application.post("/api/xray")
    async def post_xray(
        request: Request,
        file: UploadFile = File(...),
    ) -> JSONResponse:
        limiter: SlidingWindowRateLimiter = application.state.rate_limiter
        repo: StorageRepository = application.state.repo
        client_ip = extract_client_ip(
            request, trust_proxy_headers=cfg.trust_proxy_headers
        )
        decision = limiter.check(
            scope="xray",
            client_ip=client_ip,
            limit=cfg.xray_rate_limit_per_hour,
            window_seconds=3600,
            enabled=cfg.rate_limit_enabled,
        )
        if not decision.allowed:
            return _rate_limit_response(
                cfg.xray_rate_limit_per_hour, decision.retry_after_seconds
            )

        try:
            raw_bytes = await _read_upload_bounded(file, cfg.max_pdf_bytes)
            result = analyze_pdf_bytes(
                raw_bytes,
                max_bytes=cfg.max_pdf_bytes,
                max_pages=cfg.max_pdf_pages,
            )
        except PdfValidationError as exc:
            record_audit_event(
                repo,
                layer="L1_PDF",
                rule_id=exc.rule_id,
                severity="HIGH",
                action="BLOCK",
                detail={"message": exc.message},
                redact_pii=True,
            )
            return JSONResponse(
                status_code=exc.status_code,
                content={
                    "error": "pdf_validation_failed",
                    "rule_id": exc.rule_id,
                    "message": exc.message,
                },
            )
        finally:
            await file.close()

        for finding in result.forensic_findings:
            record_audit_event(
                repo,
                layer="L1_PDF",
                rule_id=finding.rule_id,
                severity="WARN",
                action="STRIP",
                detail={
                    "page": finding.page,
                    "snippet": finding.snippet,
                    "bbox": finding.bbox,
                    "detail": finding.detail,
                },
                redact_pii=True,
            )

        return JSONResponse(
            status_code=200,
            content={
                "visible_text": result.visible_text,
                "page_count": result.page_count,
                "forensic_findings": [
                    f.model_dump() for f in result.forensic_findings
                ],
                "ats_quirks": [q.model_dump() for q in result.ats_quirks],
            },
        )

    return application


app = create_app()
