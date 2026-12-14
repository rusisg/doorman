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


def _parse_bool_env(name: str, default: bool) -> bool:
    """Parse a boolean environment variable cleanly."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    normalized = raw.strip().lower()
    if normalized in {"false", "0", "no", "off"}:
        return False
    if normalized in {"true", "1", "yes", "on"}:
        return True
    return default


def _parse_float_env(name: str, default: float) -> float:
    """Parse a floating-point environment variable cleanly."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw.strip())
    except ValueError:
        return default


def _parse_int_env(name: str, default: int) -> int:
    """Parse an integer environment variable cleanly."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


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
    rate_limit_enabled: bool = True
    trust_proxy_headers: bool = True
    max_pdf_bytes: int = 2 * 1024 * 1024
    max_pdf_pages: int = 5
    xray_rate_limit_per_hour: int = 60
    guard_block_threshold: float = 0.85
    guard_warn_threshold: float = 0.50
    guard_hidden_threshold: float = 0.75
    guard_tool_threshold: float = 0.80
    max_agent_steps: int = 5
    max_input_tokens: int = 6000
    max_output_tokens: int = 1024
    load_deberta_on_startup: bool = True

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
            rate_limit_enabled=_parse_bool_env("RATE_LIMIT_ENABLED", True),
            trust_proxy_headers=_parse_bool_env("TRUST_PROXY_HEADERS", True),
            guard_block_threshold=_parse_float_env("GUARD_BLOCK_THRESHOLD", 0.85),
            guard_warn_threshold=_parse_float_env("GUARD_WARN_THRESHOLD", 0.50),
            guard_hidden_threshold=_parse_float_env("GUARD_HIDDEN_THRESHOLD", 0.75),
            guard_tool_threshold=_parse_float_env("GUARD_TOOL_THRESHOLD", 0.80),
            max_agent_steps=_parse_int_env("MAX_AGENT_STEPS", 5),
            max_input_tokens=_parse_int_env("MAX_INPUT_TOKENS", 6000),
            max_output_tokens=_parse_int_env("MAX_OUTPUT_TOKENS", 1024),
            load_deberta_on_startup=_parse_bool_env("LOAD_DEBERTA_ON_STARTUP", True),
        )
