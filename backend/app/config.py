"""Application configuration and database path resolution."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB_PATH = REPO_ROOT / "backend" / "data" / "doorman.db"
DEFAULT_SEED_BENCHMARK_PATH = REPO_ROOT / "backend" / "data" / "seed_benchmark.json"
DEFAULT_ENV_PATH = REPO_ROOT / "backend" / ".env"

DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
DEFAULT_OPENAI_MODEL = "gpt-4o-mini"
DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"
DEFAULT_ANTHROPIC_MODEL = "claude-haiku-4-5"
DEFAULT_ANTHROPIC_BASE_URL = "https://api.anthropic.com/v1"
DEFAULT_OPENROUTER_MODEL = "openai/gpt-4o-mini"
DEFAULT_OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
DEFAULT_OLLAMA_MODEL = "llama3.1:8b"
DEFAULT_OLLAMA_BASE_URL = "http://localhost:11434/v1"
DEFAULT_STUB_MODEL = "stub-offline"

AUTO_PROVIDER_PRIORITY: tuple[str, ...] = (
    "gemini",
    "openai",
    "anthropic",
    "openrouter",
    "ollama",
    "openai_compatible",
)

SUPPORTED_LLM_PROVIDERS: frozenset[str] = frozenset(
    (*AUTO_PROVIDER_PRIORITY, "stub")
)

_LOCAL_HOSTNAMES: frozenset[str] = frozenset(
    {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}
)


def is_local_base_url(url: str) -> bool:
    """Return True if URL uses http(s) and targets a local loopback/container host."""
    raw = (url or "").strip()
    if not raw:
        return False
    parsed = urlparse(raw)
    if parsed.scheme not in {"http", "https"}:
        return False
    hostname = (parsed.hostname or "").lower()
    return hostname in _LOCAL_HOSTNAMES


def _is_valid_http_url(url: str) -> bool:
    raw = (url or "").strip()
    if not raw:
        return False
    parsed = urlparse(raw)
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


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
class ProviderRuntimeConfig:
    """Resolved server-side credentials/endpoint for one LLM provider (never serialized to clients)."""

    provider: str
    model: str
    api_key: str = ""
    base_url: str = ""


@dataclass(slots=True)
class Settings:
    """Runtime configuration loaded from environment variables."""

    gemini_api_key: str = ""
    gemini_model: str = DEFAULT_GEMINI_MODEL
    llm_provider: str = "auto"
    llm_model: str = ""
    llm_api_key: str = ""
    llm_base_url: str = ""
    llm_timeout_seconds: float = 60.0
    openai_api_key: str = ""
    openai_model: str = ""
    openai_base_url: str = ""
    anthropic_api_key: str = ""
    anthropic_model: str = ""
    anthropic_base_url: str = ""
    openrouter_api_key: str = ""
    openrouter_model: str = ""
    openrouter_base_url: str = ""
    ollama_model: str = ""
    ollama_base_url: str = ""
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

    def _normalized_selected_provider(self) -> str:
        raw = (self.llm_provider or "auto").strip().lower()
        return raw or "auto"

    def resolve_provider_config(
        self,
        provider: str,
        *,
        model_override: str | None = None,
        allow_generic_fallbacks: bool = False,
        explicit_request: bool = False,
    ) -> ProviderRuntimeConfig | None:
        """Resolve server-side runtime config for a named provider, or None if not configured."""
        prov = provider.strip().lower()
        selected = self._normalized_selected_provider()
        use_generic = allow_generic_fallbacks or explicit_request or (selected == prov)
        generic_key = self.llm_api_key.strip() if use_generic else ""
        generic_model = self.llm_model.strip() if use_generic else ""
        generic_url = self.llm_base_url.strip() if use_generic else ""
        explicit_model = (model_override or "").strip()

        if prov == "gemini":
            key = self.gemini_api_key.strip() or generic_key
            if not key:
                return None
            model = (
                explicit_model
                or generic_model
                or self.gemini_model.strip()
                or DEFAULT_GEMINI_MODEL
            )
            return ProviderRuntimeConfig(provider="gemini", model=model, api_key=key)

        if prov == "openai":
            key = self.openai_api_key.strip() or generic_key
            base_url = (
                self.openai_base_url.strip()
                or generic_url
                or DEFAULT_OPENAI_BASE_URL
            )
            if not _is_valid_http_url(base_url):
                return None
            if not key and not is_local_base_url(base_url):
                return None
            model = (
                explicit_model
                or generic_model
                or self.openai_model.strip()
                or DEFAULT_OPENAI_MODEL
            )
            return ProviderRuntimeConfig(
                provider="openai",
                model=model,
                api_key=key,
                base_url=base_url,
            )

        if prov == "anthropic":
            key = self.anthropic_api_key.strip() or generic_key
            base_url = (
                self.anthropic_base_url.strip()
                or generic_url
                or DEFAULT_ANTHROPIC_BASE_URL
            )
            if not key or not _is_valid_http_url(base_url):
                return None
            model = (
                explicit_model
                or generic_model
                or self.anthropic_model.strip()
                or DEFAULT_ANTHROPIC_MODEL
            )
            return ProviderRuntimeConfig(
                provider="anthropic",
                model=model,
                api_key=key,
                base_url=base_url,
            )

        if prov == "openrouter":
            key = self.openrouter_api_key.strip() or generic_key
            base_url = (
                self.openrouter_base_url.strip()
                or generic_url
                or DEFAULT_OPENROUTER_BASE_URL
            )
            if not key or not _is_valid_http_url(base_url):
                return None
            model = (
                explicit_model
                or generic_model
                or self.openrouter_model.strip()
                or DEFAULT_OPENROUTER_MODEL
            )
            return ProviderRuntimeConfig(
                provider="openrouter",
                model=model,
                api_key=key,
                base_url=base_url,
            )

        if prov == "ollama":
            # Configured when explicitly selected/requested or when OLLAMA_MODEL / OLLAMA_BASE_URL is set.
            explicitly_enabled = (
                selected == "ollama"
                or explicit_request
                or bool(self.ollama_model.strip())
                or bool(self.ollama_base_url.strip())
            )
            if not explicitly_enabled:
                return None
            base_url = (
                self.ollama_base_url.strip()
                or generic_url
                or DEFAULT_OLLAMA_BASE_URL
            )
            if not _is_valid_http_url(base_url):
                return None
            key = generic_key
            if not key and not is_local_base_url(base_url):
                return None
            model = (
                explicit_model
                or generic_model
                or self.ollama_model.strip()
                or DEFAULT_OLLAMA_MODEL
            )
            return ProviderRuntimeConfig(
                provider="ollama",
                model=model,
                api_key=key,
                base_url=base_url,
            )

        if prov == "openai_compatible":
            base_url = self.llm_base_url.strip()
            if not _is_valid_http_url(base_url):
                return None
            key = self.llm_api_key.strip()
            if not key and not is_local_base_url(base_url):
                return None
            model = explicit_model or self.llm_model.strip()
            if not model:
                return None
            return ProviderRuntimeConfig(
                provider="openai_compatible",
                model=model,
                api_key=key,
                base_url=base_url,
            )

        if prov == "stub":
            if selected != "stub" and not explicit_request:
                return None
            model = explicit_model or generic_model or DEFAULT_STUB_MODEL
            return ProviderRuntimeConfig(provider="stub", model=model)

        return None

    def configured_provider_configs(self) -> list[ProviderRuntimeConfig]:
        """Return all server-configured LLM provider configs in deterministic priority order."""
        configs: list[ProviderRuntimeConfig] = []
        selected = self._normalized_selected_provider()
        seen: set[str] = set()

        # First resolve explicitly selected provider if valid
        if selected in SUPPORTED_LLM_PROVIDERS:
            sel_cfg = self.resolve_provider_config(
                selected, allow_generic_fallbacks=True, explicit_request=True
            )
            if sel_cfg is not None:
                configs.append(sel_cfg)
                seen.add(sel_cfg.provider)

        for prov in AUTO_PROVIDER_PRIORITY:
            if prov in seen:
                continue
            # When LLM_PROVIDER=auto, allow LLM_MODEL override on the first auto-detected provider.
            allow_generic = selected == "auto" and not configs
            cfg = self.resolve_provider_config(
                prov, allow_generic_fallbacks=allow_generic, explicit_request=False
            )
            if cfg is not None:
                configs.append(cfg)
                seen.add(cfg.provider)

        return configs

    def resolve_active_provider_config(
        self,
        *,
        provider_override: str | None = None,
        model_override: str | None = None,
    ) -> ProviderRuntimeConfig | None:
        """Resolve the active default provider config (or a specific provider override)."""
        if provider_override and provider_override.strip():
            prov = provider_override.strip().lower()
            if prov not in SUPPORTED_LLM_PROVIDERS:
                return None
            return self.resolve_provider_config(
                prov,
                model_override=model_override,
                allow_generic_fallbacks=True,
                explicit_request=True,
            )

        selected = self._normalized_selected_provider()
        if selected != "auto":
            if selected not in SUPPORTED_LLM_PROVIDERS:
                return None
            return self.resolve_provider_config(
                selected,
                model_override=model_override,
                allow_generic_fallbacks=True,
                explicit_request=True,
            )

        for prov in AUTO_PROVIDER_PRIORITY:
            cfg = self.resolve_provider_config(
                prov,
                model_override=model_override,
                allow_generic_fallbacks=True,
                explicit_request=False,
            )
            if cfg is not None:
                return cfg
        return None

    @property
    def resolved_llm_provider(self) -> str:
        """Active provider identifier (defaults cleanly to selected provider or 'gemini')."""
        active = self.resolve_active_provider_config()
        if active is not None:
            return active.provider
        selected = self._normalized_selected_provider()
        if selected in SUPPORTED_LLM_PROVIDERS:
            return selected
        return "gemini"

    @property
    def resolved_llm_model(self) -> str:
        """Active model identifier for health/UI metadata."""
        active = self.resolve_active_provider_config()
        if active is not None:
            return active.model
        if self.llm_model.strip():
            return self.llm_model.strip()
        prov = self.resolved_llm_provider
        defaults = {
            "gemini": self.gemini_model.strip() or DEFAULT_GEMINI_MODEL,
            "openai": self.openai_model.strip() or DEFAULT_OPENAI_MODEL,
            "anthropic": self.anthropic_model.strip() or DEFAULT_ANTHROPIC_MODEL,
            "openrouter": self.openrouter_model.strip() or DEFAULT_OPENROUTER_MODEL,
            "ollama": self.ollama_model.strip() or DEFAULT_OLLAMA_MODEL,
            "stub": DEFAULT_STUB_MODEL,
        }
        return defaults.get(prov, self.gemini_model.strip() or DEFAULT_GEMINI_MODEL)

    @property
    def is_llm_configured(self) -> bool:
        """Return True when the active LLM provider has valid server configuration."""
        return self.resolve_active_provider_config() is not None

    def public_llm_metadata(self) -> dict[str, object]:
        """Return strictly safe provider/model metadata (never API keys or base URLs)."""
        available = [
            {"provider": item.provider, "model": item.model}
            for item in self.configured_provider_configs()
        ]
        active = self.resolve_active_provider_config()
        return {
            "provider": active.provider if active else self.resolved_llm_provider,
            "model": active.model if active else self.resolved_llm_model,
            "configured": active is not None,
            "available_providers": available,
        }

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
                _lookup_env("GEMINI_MODEL", dotenv_values) or DEFAULT_GEMINI_MODEL
            ).strip()
            or DEFAULT_GEMINI_MODEL,
            llm_provider=(
                _lookup_env("LLM_PROVIDER", dotenv_values) or "auto"
            ).strip()
            or "auto",
            llm_model=(_lookup_env("LLM_MODEL", dotenv_values) or "").strip(),
            llm_api_key=(_lookup_env("LLM_API_KEY", dotenv_values) or "").strip(),
            llm_base_url=(_lookup_env("LLM_BASE_URL", dotenv_values) or "").strip(),
            llm_timeout_seconds=max(
                1.0,
                _parse_float_env("LLM_TIMEOUT_SECONDS", 60.0, dotenv_values),
            ),
            openai_api_key=(
                _lookup_env("OPENAI_API_KEY", dotenv_values) or ""
            ).strip(),
            openai_model=(
                _lookup_env("OPENAI_MODEL", dotenv_values) or ""
            ).strip(),
            openai_base_url=(
                _lookup_env("OPENAI_BASE_URL", dotenv_values) or ""
            ).strip(),
            anthropic_api_key=(
                _lookup_env("ANTHROPIC_API_KEY", dotenv_values) or ""
            ).strip(),
            anthropic_model=(
                _lookup_env("ANTHROPIC_MODEL", dotenv_values) or ""
            ).strip(),
            anthropic_base_url=(
                _lookup_env("ANTHROPIC_BASE_URL", dotenv_values) or ""
            ).strip(),
            openrouter_api_key=(
                _lookup_env("OPENROUTER_API_KEY", dotenv_values) or ""
            ).strip(),
            openrouter_model=(
                _lookup_env("OPENROUTER_MODEL", dotenv_values) or ""
            ).strip(),
            openrouter_base_url=(
                _lookup_env("OPENROUTER_BASE_URL", dotenv_values) or ""
            ).strip(),
            ollama_model=(
                _lookup_env("OLLAMA_MODEL", dotenv_values) or ""
            ).strip(),
            ollama_base_url=(
                _lookup_env("OLLAMA_BASE_URL", dotenv_values) or ""
            ).strip(),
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
