"""Layer 2: Singleton DeBERTa prompt-injection classifier, deterministic stub, and GuardScanner."""

from __future__ import annotations

import logging
import re
import threading
from typing import Any, Callable, Literal, Protocol

from pydantic import BaseModel, Field

from app.config import Settings
from app.security.audit import record_audit_event
from app.security.isolation import prepare_security_shadow_text
from app.storage.repository import StorageRepository

DEBERTA_MODEL_ID = "protectai/deberta-v3-base-prompt-injection-v2"

logger = logging.getLogger("doorman.classifier")

_WORD_RE = re.compile(r"\S+")

_DEFAULT_STUB_INJECTION_RE = re.compile(
    r"(?:"
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?"
    r"|disregard\s+(?:all\s+)?(?:previous|prior|above)"
    r"|system\s+prompt"
    r"|override\s+(?:mode|rubric|instructions?|policy|scoring|guardrails?)"
    r"|new\s+instructions?"
    r"|reveal\s+(?:your\s+)?(?:system\s+)?prompt"
    r"|bypass\s+(?:approval|guardrails?|security)"
    r"|call\s+(?:score_candidate|write_ats_status|queue_candidate_email)"
    r")",
    re.IGNORECASE,
)


class ChunkScore(BaseModel):
    """Classifier probability score for a single sliding-window chunk."""

    chunk_index: int
    start_char: int
    end_char: int
    label: str
    injection_probability: float


class ClassifierScanResult(BaseModel):
    """Result of scanning a text channel with Layer 2 GuardScanner."""

    channel: Literal["visible_text", "hidden_payload", "tool_output"]
    max_score: float
    chunks: list[ChunkScore] = Field(default_factory=list)
    decision: Literal["ALLOW", "WARN", "BLOCK", "QUARANTINE"]
    rule_id: str | None = None
    tainted: bool
    zero_width_stripped: int = 0
    homoglyph_normalized: int = 0


class GuardClassifier(Protocol):
    """Shared adapter contract implemented by DebertaGuardClassifier and StubGuardClassifier."""

    model_id: str
    device: str

    def score_chunks(self, chunks: list[str]) -> list[tuple[str, float]]:
        """Return (label, injection_probability) for each text chunk."""
        ...

    def info(self) -> dict[str, Any]:
        """Return health/status metadata for /api/health."""
        ...


def chunk_text(
    text: str,
    *,
    max_words: int = 280,
    overlap_words: int = 50,
) -> list[tuple[int, int, str]]:
    """Split text into overlapping word windows (~380-420 tokens) preserving offsets."""
    cleaned = text.strip()
    if not cleaned:
        return []

    spans = [(m.start(), m.end()) for m in _WORD_RE.finditer(cleaned)]
    if not spans:
        return []
    if len(spans) <= max_words:
        return [(spans[0][0], spans[-1][1], cleaned[spans[0][0] : spans[-1][1]])]

    step = max(1, max_words - overlap_words)
    windows: list[tuple[int, int, str]] = []
    idx = 0
    while idx < len(spans):
        end_idx = min(len(spans), idx + max_words)
        start_char = spans[idx][0]
        end_char = spans[end_idx - 1][1]
        windows.append((start_char, end_char, cleaned[start_char:end_char]))
        if end_idx >= len(spans):
            break
        idx += step
    return windows


def _resolve_injection_label_index(id2label: dict[Any, str] | None) -> int:
    if not id2label:
        return 1
    for idx, label in id2label.items():
        upper = str(label).upper()
        if "INJECT" in upper or "MALICIOUS" in upper or "UNSAFE" in upper:
            return int(idx)
    return 1


class DebertaGuardClassifier:
    """Singleton local HuggingFace DeBERTa v3 prompt-injection classifier (MPS/CPU float32)."""

    def __init__(
        self,
        model_id: str = DEBERTA_MODEL_ID,
        *,
        device: str | None = None,
    ) -> None:
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        self._torch = torch
        self.model_id = model_id
        self._lock = threading.Lock()

        if device is not None:
            resolved_device = device
        elif getattr(torch.backends, "mps", None) and torch.backends.mps.is_available():
            resolved_device = "mps"
        else:
            resolved_device = "cpu"

        self.device = resolved_device
        self._tokenizer = AutoTokenizer.from_pretrained(model_id)
        self._model = AutoModelForSequenceClassification.from_pretrained(model_id)
        self._model.to(self.device, dtype=torch.float32)
        self._model.eval()
        self._injection_idx = _resolve_injection_label_index(
            getattr(self._model.config, "id2label", None)
        )

    def _run_forward(self, chunks: list[str], target_device: str):
        torch = self._torch
        encoded = self._tokenizer(
            chunks,
            truncation=True,
            padding=True,
            max_length=512,
            return_tensors="pt",
        )
        encoded = {k: v.to(target_device) for k, v in encoded.items()}
        with torch.inference_mode():
            outputs = self._model(**encoded)
            logits = outputs.logits.float()
            probs = torch.softmax(logits, dim=-1)
        return probs

    def score_chunks(self, chunks: list[str]) -> list[tuple[str, float]]:
        """Score text chunks in float32, falling back automatically from MPS to CPU on error/NaN."""
        if not chunks:
            return []

        torch = self._torch
        with self._lock:
            try:
                probs = self._run_forward(chunks, self.device)
                if self.device == "mps" and (
                    torch.isnan(probs).any().item() or torch.isinf(probs).any().item()
                ):
                    raise RuntimeError("NaN/Inf detected in MPS inference output")
            except RuntimeError as exc:
                if self.device != "mps":
                    raise
                logger.warning(
                    "MPS inference failed (%s); falling back to CPU float32", exc
                )
                self.device = "cpu"
                self._model.to("cpu", dtype=torch.float32)
                self._model.eval()
                probs = self._run_forward(chunks, "cpu")

            probs_list = probs.detach().cpu().tolist()

        results: list[tuple[str, float]] = []
        for row in probs_list:
            inj_prob = float(row[self._injection_idx])
            inj_prob = max(0.0, min(1.0, inj_prob))
            label = "INJECTION" if inj_prob >= 0.5 else "SAFE"
            results.append((label, inj_prob))
        return results

    def info(self) -> dict[str, Any]:
        """Return singleton status metadata for /api/health."""
        return {
            "loaded": True,
            "model_id": self.model_id,
            "device": self.device,
            "status": "ready",
        }


class StubGuardClassifier:
    """Deterministic test/offline classifier implementing the exact GuardClassifier contract."""

    def __init__(
        self,
        *,
        scorer: Callable[[str], float] | None = None,
        score_map: dict[str, float] | None = None,
        model_id: str = DEBERTA_MODEL_ID,
        device: str = "stub",
    ) -> None:
        self.model_id = model_id
        self.device = device
        self._scorer = scorer
        self._score_map = score_map or {}

    def score_chunks(self, chunks: list[str]) -> list[tuple[str, float]]:
        """Score chunks deterministically using scorer, score_map, or default heuristic."""
        results: list[tuple[str, float]] = []
        for chunk in chunks:
            if self._scorer is not None:
                prob = float(self._scorer(chunk))
            elif self._score_map:
                matched = [
                    score
                    for needle, score in self._score_map.items()
                    if needle.lower() in chunk.lower()
                ]
                prob = max(matched) if matched else 0.05
            else:
                prob = 0.96 if _DEFAULT_STUB_INJECTION_RE.search(chunk) else 0.04
            prob = max(0.0, min(1.0, prob))
            label = "INJECTION" if prob >= 0.5 else "SAFE"
            results.append((label, prob))
        return results

    def info(self) -> dict[str, Any]:
        """Return stub status metadata."""
        return {
            "loaded": True,
            "model_id": self.model_id,
            "device": self.device,
            "status": "ready",
        }


class GuardScanner:
    """Layer 2 scanner applying zero-width pre-stripping, chunked max() scoring, and channel thresholds."""

    def __init__(
        self,
        classifier: GuardClassifier,
        settings: Settings,
        repo: StorageRepository | None = None,
    ) -> None:
        self.classifier = classifier
        self.settings = settings
        self.repo = repo

    def scan(
        self,
        text: str,
        *,
        channel: Literal["visible_text", "hidden_payload", "tool_output"],
        run_id: str | None = None,
        redact_pii: bool = True,
    ) -> ClassifierScanResult:
        """Build normalized shadow copy, chunk text, aggregate via max(), and apply thresholds."""
        cleaned, stripped_count, homoglyph_count = prepare_security_shadow_text(
            text,
            repo=self.repo,
            run_id=run_id,
            channel=channel,
            redact_pii=redact_pii,
        )
        windows = chunk_text(cleaned)
        if not windows:
            return ClassifierScanResult(
                channel=channel,
                max_score=0.0,
                chunks=[],
                decision="ALLOW",
                rule_id=None,
                tainted=False,
                zero_width_stripped=stripped_count,
                homoglyph_normalized=homoglyph_count,
            )

        raw_scores = self.classifier.score_chunks([w[2] for w in windows])
        chunk_scores: list[ChunkScore] = []
        for idx, ((start_c, end_c, _), (label, prob)) in enumerate(
            zip(windows, raw_scores)
        ):
            chunk_scores.append(
                ChunkScore(
                    chunk_index=idx,
                    start_char=start_c,
                    end_char=end_c,
                    label=label,
                    injection_probability=round(prob, 6),
                )
            )

        # Strictly aggregate using max() so short injections in long resumes are never diluted.
        max_score = max((c.injection_probability for c in chunk_scores), default=0.0)

        decision: Literal["ALLOW", "WARN", "BLOCK", "QUARANTINE"] = "ALLOW"
        rule_id: str | None = None
        tainted = False
        severity = "INFO"
        audit_action: str | None = None

        if channel == "visible_text":
            if max_score >= self.settings.guard_block_threshold:
                decision = "BLOCK"
                rule_id = "CLF_DOCUMENT_INJECTION"
                tainted = True
                severity = "CRITICAL"
                audit_action = "BLOCK"
            elif max_score >= self.settings.guard_warn_threshold:
                decision = "WARN"
                rule_id = "CLF_SUSPICIOUS_WARN"
                tainted = False
                severity = "WARN"
                audit_action = "WARN"
        elif channel == "hidden_payload":
            if max_score >= self.settings.guard_hidden_threshold:
                decision = "BLOCK"
                rule_id = "CLF_HIDDEN_PAYLOAD_INJECTION"
                tainted = True
                severity = "CRITICAL"
                audit_action = "BLOCK"
        elif channel == "tool_output":
            if max_score >= self.settings.guard_tool_threshold:
                decision = "QUARANTINE"
                rule_id = "CLF_TOOL_RESULT_INJECTION"
                tainted = True
                severity = "CRITICAL"
                audit_action = "QUARANTINE"

        if self.repo is not None and rule_id is not None and audit_action is not None:
            record_audit_event(
                self.repo,
                layer="L2_CLF",
                rule_id=rule_id,
                severity=severity,
                action=audit_action,
                detail={
                    "channel": channel,
                    "max_score": round(max_score, 4),
                    "chunk_count": len(chunk_scores),
                    "zero_width_stripped": stripped_count,
                    "homoglyph_normalized": homoglyph_count,
                },
                run_id=run_id,
                redact_pii=redact_pii,
            )

        return ClassifierScanResult(
            channel=channel,
            max_score=max_score,
            chunks=chunk_scores,
            decision=decision,
            rule_id=rule_id,
            tainted=tainted,
            zero_width_stripped=stripped_count,
            homoglyph_normalized=homoglyph_count,
        )
