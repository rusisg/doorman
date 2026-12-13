"""Structured JSON audit logging with PII redaction for persisted/logged records."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
import re
from typing import Any

from app.storage.repository import StorageRepository

EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)
# Match phone numbers with optional country code, area code, and separators,
# requiring at least 7 digits and avoiding plain 4-digit years or decimal bboxes.
PHONE_RE = re.compile(
    r"(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{2,4}[\s.-])\d{3,4}[\s.-]\d{3,4}(?:\s?(?:ext|x)\.?\s?\d{1,5})?(?!\w)"
)

audit_logger = logging.getLogger("doorman.audit")
if not audit_logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(message)s"))
    audit_logger.addHandler(_handler)
audit_logger.setLevel(logging.INFO)
audit_logger.propagate = False


def scrub_pii_text(text: str) -> str:
    """Redact email addresses and phone numbers in text for logs and audit_logs."""
    scrubbed = EMAIL_RE.sub("[REDACTED_EMAIL]", text)
    scrubbed = PHONE_RE.sub("[REDACTED_PHONE]", scrubbed)
    return scrubbed


def scrub_pii_value(value: Any) -> Any:
    """Recursively scrub PII inside strings, lists, and dicts."""
    if isinstance(value, str):
        return scrub_pii_text(value)
    if isinstance(value, list):
        return [scrub_pii_value(item) for item in value]
    if isinstance(value, tuple):
        return [scrub_pii_value(item) for item in value]
    if isinstance(value, dict):
        return {str(k): scrub_pii_value(v) for k, v in value.items()}
    return value


def record_audit_event(
    repo: StorageRepository,
    *,
    layer: str,
    rule_id: str,
    severity: str,
    action: str,
    detail: dict[str, Any] | None = None,
    run_id: str | None = None,
    redact_pii: bool = True,
) -> int:
    """Emit a structured JSON log line and persist an audit_logs row."""
    created_at = datetime.now(timezone.utc).isoformat()
    safe_detail: dict[str, Any] | None
    if detail is None:
        safe_detail = None
    elif redact_pii:
        safe_detail = scrub_pii_value(detail)
    else:
        safe_detail = detail

    log_payload = {
        "timestamp": created_at,
        "run_id": run_id,
        "layer": layer,
        "rule_id": rule_id,
        "severity": severity,
        "action": action,
        "detail": safe_detail or {},
    }
    audit_logger.info(json.dumps(log_payload, ensure_ascii=False))

    return repo.insert_audit_log(
        layer=layer,
        rule_id=rule_id,
        severity=severity,
        action=action,
        detail=safe_detail,
        run_id=run_id,
        created_at=created_at,
    )
