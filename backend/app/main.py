"""FastAPI application entrypoint and lifespan wiring."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any, Callable

from fastapi import FastAPI, File, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.config import Settings
from app.forensics.pdf_analyzer import PdfValidationError, analyze_pdf_bytes
from app.security.audit import record_audit_event
from app.security.classifier import (
    DEBERTA_MODEL_ID,
    DebertaGuardClassifier,
    GuardClassifier,
)
from app.security.rate_limit import SlidingWindowRateLimiter, extract_client_ip
from app.storage.repository import StorageRepository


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

    @application.get("/api/approvals")
    def get_approvals(
        status: str | None = Query(default=None),
    ) -> dict[str, Any]:
        repo: StorageRepository = application.state.repo
        return {
            "items": repo.list_approvals(status=status),
            "pending_count": repo.get_pending_approval_count(),
        }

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
            return JSONResponse(
                status_code=429,
                headers={"Retry-After": str(decision.retry_after_seconds)},
                content={
                    "error": "rate_limit_exceeded",
                    "retry_after_seconds": decision.retry_after_seconds,
                    "message": (
                        f"Rate limit exceeded ({cfg.xray_rate_limit_per_hour} requests/hour). "
                        f"Retry in {decision.retry_after_seconds} seconds."
                    ),
                },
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
