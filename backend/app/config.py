"""Application configuration and database path resolution."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB_PATH = REPO_ROOT / "backend" / "data" / "doorman.db"
DEFAULT_SEED_BENCHMARK_PATH = REPO_ROOT / "backend" / "data" / "seed_benchmark.json"


def resolve_db_path(
    database_url: str | None = None,
    db_path: str | None = None,
) -> Path:
    """Resolve the SQLite file path from DATABASE_URL, DB_PATH, or default."""
    raw = (database_url or "").strip() or (db_path or "").strip()
    if not raw:
        return DEFAULT_DB_PATH

    if raw.startswith("sqlite:///"):
        raw = raw[len("sqlite:///") :]
    elif raw.startswith("sqlite://"):
        raw = raw[len("sqlite://") :]

    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = REPO_ROOT / candidate
    return candidate


@dataclass(slots=True)
class Settings:
    """Runtime configuration loaded from environment variables."""

    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash-lite"
    database_url: str | None = None
    db_path: str | None = None
    seed_benchmark_path: Path = DEFAULT_SEED_BENCHMARK_PATH
    cors_origins: list[str] = field(
        default_factory=lambda: ["http://localhost:3000", "http://127.0.0.1:3000"]
    )

    @property
    def resolved_db_path(self) -> Path:
        """Return the resolved SQLite database Path."""
        return resolve_db_path(self.database_url, self.db_path)

    @classmethod
    def from_env(cls) -> Settings:
        """Load settings from current environment variables."""
        seed_override = os.environ.get("SEED_BENCHMARK_PATH")
        cors_raw = os.environ.get("CORS_ORIGINS")
        cors_origins = (
            [origin.strip() for origin in cors_raw.split(",") if origin.strip()]
            if cors_raw
            else ["http://localhost:3000", "http://127.0.0.1:3000"]
        )
        return cls(
            gemini_api_key=os.environ.get("GEMINI_API_KEY", ""),
            gemini_model=os.environ.get("GEMINI_MODEL", "gemini-2.5-flash-lite"),
            database_url=os.environ.get("DATABASE_URL"),
            db_path=os.environ.get("DB_PATH"),
            seed_benchmark_path=(
                Path(seed_override) if seed_override else DEFAULT_SEED_BENCHMARK_PATH
            ),
            cors_origins=cors_origins,
        )
