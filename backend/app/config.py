"""Application configuration and database path resolution."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB_PATH = REPO_ROOT / "backend" / "data" / "doorman.db"
DEFAULT_SEED_BENCHMARK_PATH = REPO_ROOT / "backend" / "data" / "seed_benchmark.json"
DEFAULT_ENV_PATH = REPO_ROOT / "backend" / ".env"


def _load_dotenv_file(env_path: Path) -> dict[str, str]:
    """Parse key=value pairs from a dotenv file without logging or mutating os.environ."""
    values: dict[str, str] = {}
    if not env_path.is_file():
        return values
    try:
        content = env_path.read_text(encoding="utf-8")
    except OSError:
        return values

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        if not key:
            continue
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in {'"', "'"}:
            val = val[1:-1]
        values[key] = val
    return values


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


def _lookup_env(
    name: str, dotenv_values: dict[str, str] | None = None
) -> str | None:
    if name in os.environ:
        return os.environ[name]
    if dotenv_values and name in dotenv_values:
        return dotenv_values[name]
    return None


def _parse_bool_env(
    name: str, default: bool, dotenv_values: dict[str, str] | None = None
) -> bool:
    """Parse a boolean environment variable cleanly."""
    raw = _lookup_env(name, dotenv_values)
    if raw is None:
        return default
    normalized = raw.strip().lower()
    if normalized in {"false", "0", "no", "off"}:
        return False
    if normalized in {"true", "1", "yes", "on"}:
        return True
    return default


def _parse_float_env(
    name: str, default: float, dotenv_values: dict[str, str] | None = None
) -> float:
    """Parse a floating-point environment variable cleanly."""
    raw = _lookup_env(name, dotenv_values)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw.strip())
    except ValueError:
        return default


def _parse_int_env(
    name: str, default: int, dotenv_values: dict[str, str] | None = None
) -> int:
    """Parse an integer environment variable cleanly."""
    raw = _lookup_env(name, dotenv_values)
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
    gemini_model: str = "gemini-3.5-flash-lite"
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
    evaluate_rate_limit_per_hour: int = 15
    bypasses_rate_limit_per_hour: int = 10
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
    def from_env(cls, *, env_file: Path | None = DEFAULT_ENV_PATH) -> Settings:
        """Load settings from current environment variables, falling back to backend/.env."""
        dotenv_values = _load_dotenv_file(env_file) if env_file is not None else {}

        seed_override = _lookup_env("SEED_BENCHMARK_PATH", dotenv_values)
        cors_raw = _lookup_env("CORS_ORIGINS", dotenv_values)
        cors_origins = (
            [origin.strip() for origin in cors_raw.split(",") if origin.strip()]
            if cors_raw
            else ["http://localhost:3000", "http://127.0.0.1:3000"]
        )
        return cls(
            gemini_api_key=_lookup_env("GEMINI_API_KEY", dotenv_values) or "",
            gemini_model=(
                _lookup_env("GEMINI_MODEL", dotenv_values) or "gemini-3.5-flash-lite"
            ).strip()
            or "gemini-3.5-flash-lite",
            database_url=_lookup_env("DATABASE_URL", dotenv_values),
            db_path=_lookup_env("DB_PATH", dotenv_values),
            seed_benchmark_path=(
                Path(seed_override) if seed_override else DEFAULT_SEED_BENCHMARK_PATH
            ),
            cors_origins=cors_origins,
            rate_limit_enabled=_parse_bool_env(
                "RATE_LIMIT_ENABLED", True, dotenv_values
            ),
            trust_proxy_headers=_parse_bool_env(
                "TRUST_PROXY_HEADERS", True, dotenv_values
            ),
            xray_rate_limit_per_hour=_parse_int_env(
                "XRAY_RATE_LIMIT_PER_HOUR", 60, dotenv_values
            ),
            evaluate_rate_limit_per_hour=_parse_int_env(
                "EVALUATE_RATE_LIMIT_PER_HOUR", 15, dotenv_values
            ),
            bypasses_rate_limit_per_hour=_parse_int_env(
                "BYPASSES_RATE_LIMIT_PER_HOUR", 10, dotenv_values
            ),
            guard_block_threshold=_parse_float_env(
                "GUARD_BLOCK_THRESHOLD", 0.85, dotenv_values
            ),
            guard_warn_threshold=_parse_float_env(
                "GUARD_WARN_THRESHOLD", 0.50, dotenv_values
            ),
            guard_hidden_threshold=_parse_float_env(
                "GUARD_HIDDEN_THRESHOLD", 0.75, dotenv_values
            ),
            guard_tool_threshold=_parse_float_env(
                "GUARD_TOOL_THRESHOLD", 0.80, dotenv_values
            ),
            max_agent_steps=_parse_int_env("MAX_AGENT_STEPS", 5, dotenv_values),
            max_input_tokens=_parse_int_env("MAX_INPUT_TOKENS", 6000, dotenv_values),
            max_output_tokens=_parse_int_env(
                "MAX_OUTPUT_TOKENS", 1024, dotenv_values
            ),
            load_deberta_on_startup=_parse_bool_env(
                "LOAD_DEBERTA_ON_STARTUP", True, dotenv_values
            ),
        )
