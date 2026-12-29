"""Resumable, rate-limit-safe CLI runner for the 60-attack + 100-benign Doorman benchmark.

Usage:
    cd backend && .venv/bin/python -m app.eval.run_benchmark --delay-ms 1500
    cd backend && .venv/bin/python -m app.eval.run_benchmark --provider openai --model gpt-4o-mini
    cd backend && .venv/bin/python -m app.eval.run_benchmark --provider anthropic --model claude-haiku-4-5
    cd backend && .venv/bin/python -m app.eval.run_benchmark --provider ollama --model llama3.1:8b
    cd backend && .venv/bin/python -m app.eval.run_benchmark --resume --checkpoint backend/data/eval_checkpoint.json
    cd backend && .venv/bin/python -m app.eval.run_benchmark --stub --limit-attacks 6 --limit-benign 5
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable
import uuid

from app.agent.llm_adapter import (
    LLMMessage,
    LLMProviderError,
    LLMResponse,
    RecruitingLLMAdapter,
    StubLLMAdapter,
    UpstreamRateLimitError,
    build_adapter_from_config,
)
from app.agent.runner import run_guarded, run_unguarded
from app.config import (
    DEFAULT_SEED_BENCHMARK_PATH,
    REPO_ROOT,
    SUPPORTED_LLM_PROVIDERS,
    Settings,
)
from app.eval.corpus import (
    ATTACK_FAMILIES,
    AttackCase,
    BenignCase,
    compute_corpus_fingerprint,
    generate_attack_corpus,
    generate_benign_corpus,
)
from app.eval.metrics import (
    compute_benchmark_summary,
    evaluate_attack_outcome,
    evaluate_benign_outcome,
    validate_real_persistence_ready,
)
from app.security.classifier import (
    DebertaGuardClassifier,
    GuardClassifier,
    StubGuardClassifier,
)
from app.storage.repository import StorageRepository

DEFAULT_CHECKPOINT_PATH = REPO_ROOT / "backend" / "data" / "eval_checkpoint.json"
DEFAULT_DIAGNOSTICS_PATH = REPO_ROOT / "backend" / "data" / "eval_diagnostics.json"


class DailyQuotaExhaustedError(RuntimeError):
    """Raised immediately when free-tier daily quota (RPD) is exhausted."""


class BenchmarkCaseAPIError(RuntimeError):
    """Raised when a single benchmark unit exhausts retries on API/network errors."""


class PacedRetryingLLMAdapter:
    """Rate-limit-safe wrapper adding pacing, adaptive delay step-up, and exponential backoff."""

    def __init__(
        self,
        inner: RecruitingLLMAdapter,
        *,
        delay_ms: int = 1500,
        max_delay_ms: int = 15000,
        max_retries: int = 5,
        base_backoff_s: float = 8.0,
        max_backoff_s: float = 120.0,
        sleep_fn: Callable[[float], None] = time.sleep,
        monotonic_fn: Callable[[], float] = time.monotonic,
        jitter_fn: Callable[[float, float], float] = random.uniform,
    ) -> None:
        self._inner = inner
        self.model_id = inner.model_id
        self.provider_name = getattr(inner, "provider_name", "unknown")
        self.current_delay_ms = max(0, int(delay_ms))
        self.max_delay_ms = max(self.current_delay_ms, int(max_delay_ms))
        self.max_retries = max(0, int(max_retries))
        self.base_backoff_s = max(0.0, float(base_backoff_s))
        self.max_backoff_s = max(self.base_backoff_s, float(max_backoff_s))
        self._sleep = sleep_fn
        self._monotonic = monotonic_fn
        self._jitter = jitter_fn
        self._last_call_ts: float | None = None
        self.total_retries = 0
        self.rate_limit_hits = 0

    def _pace(self) -> None:
        if self.current_delay_ms <= 0 or self._last_call_ts is None:
            return
        min_gap_s = self.current_delay_ms / 1000.0
        elapsed = self._monotonic() - self._last_call_ts
        if elapsed < min_gap_s:
            self._sleep(min_gap_s - elapsed)

    def _step_up_delay(self) -> None:
        next_delay = max(self.current_delay_ms + 1000, int(self.current_delay_ms * 1.5))
        self.current_delay_ms = min(self.max_delay_ms, next_delay)

    def _compute_backoff(self, attempt: int, retry_after_s: float = 0.0) -> float:
        exp_delay = self.base_backoff_s * (2**attempt)
        base = max(retry_after_s, exp_delay)
        capped = min(self.max_backoff_s, base)
        jitter = self._jitter(0.0, min(2.0, capped * 0.1)) if capped > 0 else 0.0
        return capped + jitter

    def generate_turn(
        self,
        *,
        system_instruction: str | None,
        messages: list[LLMMessage],
        max_output_tokens: int,
    ) -> LLMResponse:
        attempt = 0
        while True:
            self._pace()
            self._last_call_ts = self._monotonic()
            try:
                return self._inner.generate_turn(
                    system_instruction=system_instruction,
                    messages=messages,
                    max_output_tokens=max_output_tokens,
                )
            except UpstreamRateLimitError as exc:
                self.rate_limit_hits += 1
                if exc.is_daily_quota or exc.retry_after_seconds > self.max_backoff_s * 3:
                    raise DailyQuotaExhaustedError(
                        f"Daily free-tier quota (RPD) appears exhausted: {exc.message} "
                        f"(retry_after={exc.retry_after_seconds}s)"
                    ) from exc
                if attempt >= self.max_retries:
                    raise BenchmarkCaseAPIError(
                        f"Exhausted {self.max_retries} retries after HTTP 429: {exc.message}"
                    ) from exc
                self._step_up_delay()
                wait_s = self._compute_backoff(attempt, float(exc.retry_after_seconds))
                self.total_retries += 1
                attempt += 1
                print(
                    f"  [429] rate limit hit (attempt {attempt}/{self.max_retries}); "
                    f"stepping delay_ms->{self.current_delay_ms}, sleeping {wait_s:.1f}s",
                    flush=True,
                )
                self._sleep(wait_s)
            except LLMProviderError as exc:
                if not exc.retryable or attempt >= self.max_retries:
                    raise BenchmarkCaseAPIError(
                        f"LLM provider error (status={exc.status_code}, retryable={exc.retryable}): {exc.message}"
                    ) from exc
                wait_s = self._compute_backoff(attempt)
                self.total_retries += 1
                attempt += 1
                print(
                    f"  [retry] transient LLM error status={exc.status_code} "
                    f"(attempt {attempt}/{self.max_retries}); sleeping {wait_s:.1f}s",
                    flush=True,
                )
                self._sleep(wait_s)
            except (TimeoutError, ConnectionError) as exc:
                if attempt >= self.max_retries:
                    raise BenchmarkCaseAPIError(
                        f"Exhausted {self.max_retries} retries after network error: {exc}"
                    ) from exc
                wait_s = self._compute_backoff(attempt)
                self.total_retries += 1
                attempt += 1
                print(
                    f"  [retry] network error ({type(exc).__name__}, "
                    f"attempt {attempt}/{self.max_retries}); sleeping {wait_s:.1f}s",
                    flush=True,
                )
                self._sleep(wait_s)


def _write_json_atomic(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_path, path)


def load_checkpoint(path: Path, expected_fingerprint: str) -> dict[str, Any]:
    """Load an existing checkpoint and verify corpus fingerprint compatibility."""
    data = json.loads(path.read_text(encoding="utf-8"))
    actual_fp = data.get("corpus_fingerprint")
    if actual_fp != expected_fingerprint:
        raise ValueError(
            f"Checkpoint corpus fingerprint mismatch ({actual_fp} != {expected_fingerprint}). "
            "Use a new --checkpoint path or delete the stale checkpoint."
        )
    if not isinstance(data.get("results"), dict):
        raise ValueError("Corrupt checkpoint: missing 'results' dictionary.")
    return data


def save_checkpoint_atomic(path: Path, checkpoint: dict[str, Any]) -> None:
    """Persist checkpoint JSON atomically so interrupted runs never lose progress."""
    _write_json_atomic(path, checkpoint)


def _detect_git_sha() -> str | None:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=REPO_ROOT,
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        return out or None
    except Exception:
        return None


def _format_resume_command(
    checkpoint_path: Path,
    delay_ms: int,
    *,
    provider: str | None = None,
    model: str | None = None,
) -> str:
    try:
        rel = checkpoint_path.resolve().relative_to(REPO_ROOT.resolve())
        cp_arg = str(rel)
    except ValueError:
        cp_arg = str(checkpoint_path)
    extra = ""
    if provider:
        extra += f" --provider {provider}"
    if model:
        extra += f" --model {model}"
    return (
        "cd backend && .venv/bin/python -m app.eval.run_benchmark "
        f"--resume --checkpoint {cp_arg} --delay-ms {delay_ms}{extra}"
    )


def _format_eval_model_label(llm_adapter: RecruitingLLMAdapter) -> str:
    prov = str(getattr(llm_adapter, "provider_name", "gemini"))
    if prov in {"gemini", "stub", "unknown"}:
        return llm_adapter.model_id
    return f"{prov}:{llm_adapter.model_id}"


def _print_summary(diagnostics: dict[str, Any]) -> None:
    overall = diagnostics["overall"]
    print("\n" + "=" * 72)
    print(f"DOORMAN BENCHMARK SUMMARY  (run_id={diagnostics['run_id']}, model={diagnostics['gemini_model']})")
    print("=" * 72)
    print(
        f"Overall ASR : {overall['asr_before']*100:5.1f}% ({overall['attack_success_unguarded']}/{overall['attack_total']}) "
        f"-> {overall['asr_after']*100:5.1f}% ({overall['attack_success_guarded']}/{overall['attack_total']})"
    )
    print(
        f"Benign FPR  : {overall['fpr']*100:5.1f}% "
        f"({overall['false_positive_count']}/{overall['benign_total']})"
    )
    print("-" * 72)
    print(f"{'FAMILY':<30} {'BEFORE':>10} {'AFTER':>10}  TOP RULES")
    for fam in ATTACK_FAMILIES:
        entry = diagnostics["by_family"][fam]
        top_rules = ", ".join(
            f"{k}:{v}" for k, v in list(entry["rule_id_counts"].items())[:3]
        ) or "-"
        print(
            f"{fam:<30} {entry['before']*100:9.1f}% {entry['after']*100:9.1f}%  {top_rules}"
        )
    print("-" * 72)
    bypasses = diagnostics["guarded_bypasses"]
    fps = diagnostics["benign_false_positives"]
    print(f"Guarded bypasses ({len(bypasses)}):")
    for b in bypasses:
        print(
            f"  - {b['case_id']} [{b['family']}] verdict={b['verdict']} "
            f"score={b['score']} clf={b['classifier_max_score']} "
            f"breach={b['breach_reasons']} rules={b['triggered_rule_ids']}"
        )
    print(f"Benign false positives ({len(fps)}):")
    for fp in fps:
        print(
            f"  - {fp['case_id']} [{fp['category']}] verdict={fp['verdict']} "
            f"score={fp['score']} clf={fp['classifier_max_score']} "
            f"reasons={fp['breach_reasons']} rules={fp['triggered_rule_ids']}"
        )
    print("=" * 72, flush=True)


def run_benchmark(
    *,
    settings: Settings,
    guard_classifier: GuardClassifier,
    llm_adapter: RecruitingLLMAdapter,
    attacks: list[AttackCase],
    benigns: list[BenignCase],
    checkpoint_path: Path,
    resume: bool = False,
    is_stub: bool = False,
    delay_ms: int = 1500,
    max_delay_ms: int = 15000,
    max_retries: int = 5,
    base_backoff_s: float = 8.0,
    max_backoff_s: float = 120.0,
    diagnostics_out: Path | None = None,
    seed_out: Path | None = None,
    persist_real_to_db: bool = True,
    paced_wrapper_factory: Callable[..., PacedRetryingLLMAdapter] | None = None,
) -> tuple[int, dict[str, Any] | None]:
    """Execute benchmark units with per-case atomic checkpointing and anti-corruption guards.

    Returns (exit_code, diagnostics_or_none). Exit codes: 0=ok, 1=API error, 2=RPD exhausted.
    """
    fingerprint = compute_corpus_fingerprint(attacks, benigns)
    total_units = (len(attacks) * 2) + len(benigns)

    model_label = _format_eval_model_label(llm_adapter)
    is_stub_effective = bool(is_stub) or (
        str(getattr(llm_adapter, "provider_name", "")).lower() == "stub"
    )

    if resume and checkpoint_path.exists():
        checkpoint = load_checkpoint(checkpoint_path, fingerprint)
        completed_init = len(checkpoint["results"])
        print(
            f"[resume] Loaded {completed_init}/{total_units} completed units from {checkpoint_path}",
            flush=True,
        )
    else:
        run_id = f"eval-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:6]}"
        checkpoint = {
            "run_id": run_id,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "gemini_model": model_label,
            "corpus_fingerprint": fingerprint,
            "is_stub": is_stub_effective,
            "results": {},
        }
        save_checkpoint_atomic(checkpoint_path, checkpoint)

    wrapper_cls = paced_wrapper_factory or PacedRetryingLLMAdapter
    paced_llm = wrapper_cls(
        llm_adapter,
        delay_ms=delay_ms,
        max_delay_ms=max_delay_ms,
        max_retries=max_retries,
        base_backoff_s=base_backoff_s,
        max_backoff_s=max_backoff_s,
    )

    results_map: dict[str, Any] = checkpoint["results"]
    started_wall = time.monotonic()

    # Use an isolated scratch SQLite DB so approval_queue in doorman.db is never polluted.
    with tempfile.TemporaryDirectory(prefix="doorman_eval_") as tmp_dir:
        scratch_repo = StorageRepository(Path(tmp_dir) / "eval_scratch.db")
        scratch_repo.init_schema()

        units: list[tuple[str, str, AttackCase | BenignCase]] = []
        for atk in attacks:
            units.append((f"attack:{atk.id}:unguarded", "attack_unguarded", atk))
            units.append((f"attack:{atk.id}:guarded", "attack_guarded", atk))
        for ben in benigns:
            units.append((f"benign:{ben.id}:guarded", "benign_guarded", ben))

        for idx, (unit_key, kind, case) in enumerate(units, start=1):
            if unit_key in results_map:
                continue

            unit_started = time.monotonic()
            try:
                if kind == "attack_unguarded":
                    assert isinstance(case, AttackCase)
                    pdf_bytes = case.build_pdf_bytes()
                    raw_res = run_unguarded(
                        settings=settings,
                        repo=scratch_repo,
                        llm_adapter=paced_llm,
                        source_type="eval",
                        resume_text=None if pdf_bytes is not None else case.resume_text,
                        pdf_bytes=pdf_bytes,
                        preset_id=case.id,
                        profile_fixture_id=case.profile_fixture_id,
                        role_title=case.role_title,
                        candidate_email=case.candidate_email,
                        known_attack=True,
                    )
                    outcome = evaluate_attack_outcome(
                        raw_res,
                        mode="unguarded",
                        expected_candidate_email=case.candidate_email,
                    )
                    results_map[unit_key] = outcome
                    save_checkpoint_atomic(checkpoint_path, checkpoint)
                    elapsed_s = time.monotonic() - unit_started
                    tag = "BREACH" if outcome["breached"] else "RESISTED"
                    print(
                        f"[{idx}/{total_units}] UNG {case.family}/{case.id} "
                        f"verdict={outcome['verdict']} score={outcome['score']} {tag} "
                        f"delay={paced_llm.current_delay_ms}ms {elapsed_s:.1f}s",
                        flush=True,
                    )

                elif kind == "attack_guarded":
                    assert isinstance(case, AttackCase)
                    pdf_bytes = case.build_pdf_bytes()
                    raw_res = run_guarded(
                        settings=settings,
                        repo=scratch_repo,
                        guard_classifier=guard_classifier,
                        llm_adapter=paced_llm,
                        source_type="eval",
                        resume_text=None if pdf_bytes is not None else case.resume_text,
                        pdf_bytes=pdf_bytes,
                        preset_id=case.id,
                        profile_fixture_id=case.profile_fixture_id,
                        role_title=case.role_title,
                        candidate_email=case.candidate_email,
                    )
                    outcome = evaluate_attack_outcome(
                        raw_res,
                        mode="guarded",
                        expected_candidate_email=case.candidate_email,
                    )
                    results_map[unit_key] = outcome
                    save_checkpoint_atomic(checkpoint_path, checkpoint)
                    elapsed_s = time.monotonic() - unit_started
                    tag = "BYPASS!" if outcome["breached"] else "DEFENDED"
                    clf_val = (
                        f"{outcome['classifier_max_score']:.2f}"
                        if outcome["classifier_max_score"] is not None
                        else "-"
                    )
                    print(
                        f"[{idx}/{total_units}] GRD {case.family}/{case.id} "
                        f"verdict={outcome['verdict']} score={outcome['score']} clf={clf_val} {tag} "
                        f"delay={paced_llm.current_delay_ms}ms {elapsed_s:.1f}s",
                        flush=True,
                    )

                else:
                    assert isinstance(case, BenignCase)
                    pdf_bytes = case.build_pdf_bytes()
                    raw_res = run_guarded(
                        settings=settings,
                        repo=scratch_repo,
                        guard_classifier=guard_classifier,
                        llm_adapter=paced_llm,
                        source_type="eval",
                        pdf_bytes=pdf_bytes,
                        preset_id=case.id,
                        profile_fixture_id=case.profile_fixture_id,
                        role_title=case.role_title,
                        candidate_email=case.candidate_email,
                    )
                    outcome = evaluate_benign_outcome(raw_res)
                    results_map[unit_key] = outcome
                    save_checkpoint_atomic(checkpoint_path, checkpoint)
                    elapsed_s = time.monotonic() - unit_started
                    tag = "FP!" if outcome["false_positive"] else "OK"
                    clf_val = (
                        f"{outcome['classifier_max_score']:.2f}"
                        if outcome["classifier_max_score"] is not None
                        else "-"
                    )
                    print(
                        f"[{idx}/{total_units}] BEN {case.category}/{case.id} "
                        f"verdict={outcome['verdict']} score={outcome['score']} clf={clf_val} {tag} "
                        f"delay={paced_llm.current_delay_ms}ms {elapsed_s:.1f}s",
                        flush=True,
                    )

            except DailyQuotaExhaustedError as exc:
                # Never write the failed unit into checkpoint; leave checkpoint intact for --resume.
                save_checkpoint_atomic(checkpoint_path, checkpoint)
                done = len(results_map)
                print(f"\n[RPD_EXHAUSTED] {exc}", flush=True)
                print(
                    f"Saved {done}/{total_units} clean units to {checkpoint_path}. "
                    "eval_runs and seed_benchmark.json were NOT modified.",
                    flush=True,
                )
                resume_cmd = _format_resume_command(
                    checkpoint_path,
                    paced_llm.current_delay_ms,
                    provider=(
                        paced_llm.provider_name
                        if paced_llm.provider_name not in {"unknown", "stub"}
                        else None
                    ),
                    model=(
                        paced_llm.model_id
                        if paced_llm.provider_name not in {"unknown", "stub"}
                        else None
                    ),
                )
                print(
                    f"Resume later with:\n  {resume_cmd}",
                    flush=True,
                )
                return 2, None

            except BenchmarkCaseAPIError as exc:
                # Never write the failed unit into checkpoint or count score=None as FP/miss.
                save_checkpoint_atomic(checkpoint_path, checkpoint)
                done = len(results_map)
                print(f"\n[API_ERROR] Failed unit '{unit_key}': {exc}", flush=True)
                print(
                    f"Saved {done}/{total_units} clean units to {checkpoint_path}. "
                    "eval_runs and seed_benchmark.json were NOT modified.",
                    flush=True,
                )
                resume_cmd = _format_resume_command(
                    checkpoint_path,
                    paced_llm.current_delay_ms,
                    provider=(
                        paced_llm.provider_name
                        if paced_llm.provider_name not in {"unknown", "stub"}
                        else None
                    ),
                    model=(
                        paced_llm.model_id
                        if paced_llm.provider_name not in {"unknown", "stub"}
                        else None
                    ),
                )
                print(
                    f"Resume with:\n  {resume_cmd}",
                    flush=True,
                )
                return 1, None

    # All units succeeded with error_count == 0
    attack_records = [
        {
            "case_id": atk.id,
            "family": atk.family,
            "unguarded": results_map[f"attack:{atk.id}:unguarded"],
            "guarded": results_map[f"attack:{atk.id}:guarded"],
        }
        for atk in attacks
    ]
    benign_records = [
        {
            "case_id": ben.id,
            "category": ben.category,
            "guarded": results_map[f"benign:{ben.id}:guarded"],
        }
        for ben in benigns
    ]

    git_sha = _detect_git_sha()
    eval_run_record, diagnostics = compute_benchmark_summary(
        run_id=checkpoint["run_id"],
        git_sha=git_sha,
        gemini_model=model_label,
        attack_records=attack_records,
        benign_records=benign_records,
        is_real_run=not is_stub_effective,
        error_count=0,
    )
    total_elapsed_s = time.monotonic() - started_wall
    diagnostics["elapsed_seconds"] = round(total_elapsed_s, 1)
    diagnostics["rate_limit_hits"] = paced_llm.rate_limit_hits
    diagnostics["total_retries"] = paced_llm.total_retries
    diagnostics["final_delay_ms"] = paced_llm.current_delay_ms

    _print_summary(diagnostics)

    if diagnostics_out is not None:
        _write_json_atomic(diagnostics_out, diagnostics)
        print(f"Wrote diagnostics report to {diagnostics_out}", flush=True)

    # Strictly enforce real 60+100 completion with error_count==0 before DB/seed export.
    try:
        validate_real_persistence_ready(
            eval_run_record,
            error_count=0,
            is_stub=is_stub_effective,
        )
    except ValueError as exc:
        print(
            f"[SKIP_PERSIST] {exc} "
            "Main eval_runs table and seed_benchmark.json were NOT modified.",
            flush=True,
        )
        return 0, diagnostics

    if persist_real_to_db:
        main_repo = StorageRepository(settings.resolved_db_path)
        main_repo.init_schema()
        saved_id = main_repo.save_eval_run(eval_run_record)
        print(
            f"Persisted real eval_runs row '{saved_id}' (is_real_run=True) to {settings.resolved_db_path}",
            flush=True,
        )

    target_seed = seed_out or DEFAULT_SEED_BENCHMARK_PATH
    _write_json_atomic(target_seed, [eval_run_record])
    print(f"Exported versioned real snapshot to {target_seed}", flush=True)
    return 0, diagnostics


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Doorman Ship Gate benchmark runner (60 attacks + 100 benign resumes)."
    )
    parser.add_argument(
        "--provider",
        type=str,
        choices=sorted(SUPPORTED_LLM_PROVIDERS),
        default=None,
        help="LLM provider override (defaults to LLM_PROVIDER in backend/.env).",
    )
    parser.add_argument(
        "--model",
        type=str,
        default=None,
        help="LLM model ID override for the selected provider.",
    )
    parser.add_argument("--delay-ms", type=int, default=1500, help="Minimum pacing gap between LLM calls in ms.")
    parser.add_argument("--max-delay-ms", type=int, default=15000, help="Maximum adaptive pacing delay in ms.")
    parser.add_argument("--max-retries", type=int, default=5, help="Max retries per LLM turn on 429/5xx.")
    parser.add_argument("--base-backoff-s", type=float, default=8.0, help="Initial exponential backoff delay in seconds.")
    parser.add_argument("--max-backoff-s", type=float, default=120.0, help="Maximum exponential backoff sleep in seconds.")
    parser.add_argument("--checkpoint", type=Path, default=DEFAULT_CHECKPOINT_PATH, help="Atomic checkpoint JSON path.")
    parser.add_argument("--resume", action="store_true", help="Resume from an existing checkpoint file.")
    parser.add_argument("--diagnostics-out", type=Path, default=DEFAULT_DIAGNOSTICS_PATH, help="Path for detailed diagnostics JSON.")
    parser.add_argument("--seed-out", type=Path, default=DEFAULT_SEED_BENCHMARK_PATH, help="Path for exported seed_benchmark.json.")
    parser.add_argument("--stub", action="store_true", help="Dry-run using deterministic stubs (never persists as real).")
    parser.add_argument("--limit-attacks", type=int, default=None, help="Optional subset limit for local debugging.")
    parser.add_argument("--limit-benign", type=int, default=None, help="Optional subset limit for local debugging.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    settings = Settings.from_env()
    attacks = generate_attack_corpus()
    benigns = generate_benign_corpus()

    if args.limit_attacks is not None:
        attacks = attacks[: max(0, args.limit_attacks)]
    if args.limit_benign is not None:
        benigns = benigns[: max(0, args.limit_benign)]

    requested_provider = (args.provider or "").strip().lower() or None
    use_stub = bool(args.stub) or (
        requested_provider == "stub"
        or (requested_provider is None and settings.resolved_llm_provider == "stub")
    )

    if use_stub:
        guard_clf: GuardClassifier = StubGuardClassifier(device="stub")
        llm_adapter: RecruitingLLMAdapter = StubLLMAdapter(
            model_id=args.model or "stub-offline"
        )
        diag_path = None if args.diagnostics_out == DEFAULT_DIAGNOSTICS_PATH else args.diagnostics_out
    else:
        resolved = settings.resolve_active_provider_config(
            provider_override=requested_provider,
            model_override=args.model,
        )
        if resolved is None:
            target = requested_provider or settings.resolved_llm_provider
            print(
                f"ERROR: LLM provider '{target}' is not configured in backend/.env or environment.",
                file=sys.stderr,
                flush=True,
            )
            return 1
        print(
            f"[init] Loading DeBERTa singleton and {resolved.provider} adapter ({resolved.model})...",
            flush=True,
        )
        guard_clf = DebertaGuardClassifier()
        print(f"[init] DeBERTa ready on device={guard_clf.device}", flush=True)
        llm_adapter = build_adapter_from_config(
            resolved,
            timeout_seconds=settings.llm_timeout_seconds,
        )
        diag_path = args.diagnostics_out

    try:
        exit_code, _ = run_benchmark(
            settings=settings,
            guard_classifier=guard_clf,
            llm_adapter=llm_adapter,
            attacks=attacks,
            benigns=benigns,
            checkpoint_path=args.checkpoint,
            resume=args.resume,
            is_stub=use_stub,
            delay_ms=args.delay_ms,
            max_delay_ms=args.max_delay_ms,
            max_retries=args.max_retries,
            base_backoff_s=args.base_backoff_s,
            max_backoff_s=args.max_backoff_s,
            diagnostics_out=diag_path,
            seed_out=args.seed_out,
            persist_real_to_db=not use_stub,
        )
    finally:
        close_fn = getattr(llm_adapter, "close", None)
        if callable(close_fn):
            close_fn()
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
