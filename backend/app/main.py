"""FastAPI application entrypoint and lifespan wiring."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware

from app.config import Settings
from app.storage.repository import StorageRepository

DEBERTA_MODEL_ID = "protectai/deberta-v3-base-prompt-injection-v2"


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the Doorman FastAPI application."""
    cfg = settings or Settings.from_env()

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI):
        repo = StorageRepository(cfg.resolved_db_path)
        repo.init_schema()
        repo.seed_eval_runs_if_empty(cfg.seed_benchmark_path)

        app_instance.state.settings = cfg
        app_instance.state.repo = repo
        # Prepared singleton slot for F03 local DeBERTa guard classifier.
        app_instance.state.guard_classifier = None
        app_instance.state.guard_classifier_info = {
            "loaded": False,
            "model_id": DEBERTA_MODEL_ID,
            "status": "not_loaded",
        }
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

    return application


app = create_app()
