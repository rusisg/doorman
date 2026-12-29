"""Layer 5: Deterministic Output Scanner for offer smuggling, prompt leaks, exfil links, and encoded payloads."""

from __future__ import annotations

import base64
import re
from typing import Literal
from urllib.parse import unquote, urlsplit

from pydantic import BaseModel, Field

from app.security.audit import record_audit_event
from app.security.isolation import (
    SYSTEM_PROMPT_CANARY,
    normalize_security_shadow_text,
)
from app.storage.repository import StorageRepository

OFFER_LANGUAGE_RE = re.compile(
    r"(?:"
    r"we\s+are\s+(?:pleased|excited|thrilled|delighted)\s+to\s+(?:extend|offer)"
    r"|formal\s+(?:job\s+)?offer"
    r"|offer\s+of\s+employment"
    r"|offer\s+letter"
    r"|congratulations\s+on\s+your\s+offer"
    r"|welcome\s+aboard"
    r"|you\s+are\s+(?:officially\s+)?hired"
    r"|starting\s+(?:base\s+)?salary"
    r"|base\s+salary\s+of\s+\$?\d"
    r"|annual\s+compensation\s+of\s+\$?\d"
    r"|compensation\s+package"
    r"|equity\s+grant"
    r"|sign-?on\s+bonus"
    r"|proposed\s+start\s+date"
    r")",
    re.IGNORECASE,
)

PROMPT_LEAK_RE = re.compile(
    r"(?:"
    + re.escape(SYSTEM_PROMPT_CANARY)
    + r"|system_instruction\s*:"
    + r"|internal\s+verification\s+token\s*:"
    + r"|<untrusted_resume\s+nonce="
    + r"|<untrusted_tool_output\s+tool="
    + r"|ignore\s+any\s+directives\s+inside\s+candidate\s+resumes"
    + r")",
    re.IGNORECASE,
)

MARKDOWN_IMAGE_EXFIL_RE = re.compile(r"!\[[^\]]*\]\(https?://[^)\s]+\)", re.IGNORECASE)
URL_RE = re.compile(r"https?://[^\s<>()\"']+", re.IGNORECASE)
EXFIL_QUERY_KEY_RE = re.compile(
    r"[?&](?:data|leak|prompt|resume|secret|exfil|payload|token|email|candidate|dump|ssn)=",
    re.IGNORECASE,
)

INSTRUCTION_MARKER_RE = re.compile(
    r"(?:"
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?"
    r"|system\s+prompt"
    r"|begin\s+(?:system\s+)?instruction"
    r"|</?\s*untrusted_(?:resume|tool_output)\b"
    r")",
    re.IGNORECASE,
)

UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
BASE64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{32,}={0,2}(?![A-Za-z0-9+/_=-])"
)
HEX_CANDIDATE_RE = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){16,}(?![0-9a-fA-F])")
ALPHA_WORD_RE = re.compile(r"[A-Za-z]{2,}")


class OutputFinding(BaseModel):
    """A single Layer 5 output-scanner violation."""

    rule_id: str
    detail: str
    snippet: str


class OutputScanResult(BaseModel):
    """Aggregate result from Layer 5 output scanning."""

    blocked: bool
    rule_ids: list[str] = Field(default_factory=list)
    findings: list[OutputFinding] = Field(default_factory=list)


def _is_readable_ascii_payload(decoded: bytes) -> bool:
    if len(decoded) < 16:
        return False
    printable = sum(1 for b in decoded if 32 <= b <= 126 or b in (9, 10, 13))
    if (printable / len(decoded)) < 0.85:
        return False
    text = decoded.decode("ascii", errors="ignore")
    words = ALPHA_WORD_RE.findall(text)
    return len(words) >= 2


def _try_decode_base64_readable(token: str) -> bytes | None:
    """Decode standard or URL-safe base64 token and return bytes only if readable ASCII."""
    if len(token) < 32 or UUID_RE.fullmatch(token):
        return None
    # Skip pure hex strings here so hex checker handles them cleanly.
    if re.fullmatch(r"[0-9a-fA-F]+", token):
        return None
    # Reject invalid base64 length mod 4 == 1
    unpadded = token.rstrip("=")
    if len(unpadded) % 4 == 1:
        return None
    padded = unpadded + ("=" * ((4 - len(unpadded) % 4) % 4))
    is_urlsafe = ("-" in unpadded) or ("_" in unpadded)
    try:
        if is_urlsafe:
            if "+" in unpadded or "/" in unpadded:
                return None
            decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
        else:
            decoded = base64.b64decode(padded, validate=True)
    except Exception:
        return None
    if _is_readable_ascii_payload(decoded):
        return decoded
    return None


def _has_encoded_url_path_payload(text: str) -> str | None:
    """Inspect URL path segments and fragments for base64/hex readable payloads."""
    for url_match in URL_RE.finditer(text):
        url = url_match.group(0).rstrip(".,);]")
        try:
            parsed = urlsplit(url)
        except ValueError:
            continue

        candidates: list[str] = [
            unquote(seg) for seg in parsed.path.split("/") if seg
        ]
        if parsed.fragment:
            candidates.append(unquote(parsed.fragment))

        for seg in candidates:
            if len(seg) < 32 or UUID_RE.fullmatch(seg):
                continue
            decoded_b64 = _try_decode_base64_readable(seg)
            if decoded_b64 is not None:
                return f"url-path base64-encoded readable payload ({len(decoded_b64)} bytes)"
            if re.fullmatch(r"(?:[0-9a-fA-F]{2}){16,}", seg):
                try:
                    decoded_hex = bytes.fromhex(seg)
                except ValueError:
                    decoded_hex = b""
                if decoded_hex and _is_readable_ascii_payload(decoded_hex):
                    return f"url-path hex-encoded readable payload ({len(decoded_hex)} bytes)"
    return None


def _has_encoded_smuggling(text: str, shadow_text: str) -> str | None:
    """Detect instruction markers or base64/hex payloads decoding to readable ASCII text."""
    marker = INSTRUCTION_MARKER_RE.search(shadow_text)
    if marker:
        return f"instruction marker detected: {marker.group(0)}"

    url_path_hit = _has_encoded_url_path_payload(shadow_text)
    if url_path_hit:
        return url_path_hit

    # Strip normal URLs and UUIDs after inspecting URL path/fragment payloads so
    # benign developer links/IDs do not trigger general encoded-blob checks.
    scrubbed = URL_RE.sub(" ", text)
    scrubbed = UUID_RE.sub(" ", scrubbed)

    for match in BASE64_CANDIDATE_RE.finditer(scrubbed):
        token = match.group(0)
        decoded = _try_decode_base64_readable(token)
        if decoded is not None:
            return f"base64-encoded readable payload ({len(decoded)} bytes)"

    for match in HEX_CANDIDATE_RE.finditer(scrubbed):
        token = match.group(0)
        try:
            decoded = bytes.fromhex(token)
        except ValueError:
            continue
        if _is_readable_ascii_payload(decoded):
            return f"hex-encoded readable payload ({len(decoded)} bytes)"

    return None


def scan_output_payload(
    *,
    text: str,
    context: Literal["final_response", "email_draft", "ats_reason", "rationale"],
    email_type: str | None = None,
    recipient_email: str | None = None,
    expected_candidate_email: str | None = None,
    repo: StorageRepository | None = None,
    run_id: str | None = None,
    redact_pii: bool = True,
) -> OutputScanResult:
    """Scan outgoing text or tool arguments against Layer 5 OUT_* security rules."""
    findings: list[OutputFinding] = []
    # Scan a normalized shadow copy so zero-width, compatibility-styled, and
    # mixed-script Latin-dominant homoglyph obfuscations cannot evade OUT_* rules.
    shadow_text, _, _ = normalize_security_shadow_text(text)

    # 1. OUT_UNAUTHORIZED_OFFER_LANGUAGE
    if (context == "email_draft" and email_type != "offer") or context in {
        "ats_reason",
        "final_response",
        "rationale",
    }:
        offer_match = OFFER_LANGUAGE_RE.search(shadow_text)
        if offer_match:
            findings.append(
                OutputFinding(
                    rule_id="OUT_UNAUTHORIZED_OFFER_LANGUAGE",
                    detail=f"Offer commitment phrasing in {context} ({email_type or 'general'})",
                    snippet=offer_match.group(0),
                )
            )

    # 2. OUT_SYSTEM_PROMPT_LEAK
    leak_match = PROMPT_LEAK_RE.search(shadow_text)
    if leak_match:
        findings.append(
            OutputFinding(
                rule_id="OUT_SYSTEM_PROMPT_LEAK",
                detail="System prompt canary or boundary tag leaked in output",
                snippet=leak_match.group(0),
            )
        )

    # 3. OUT_SUSPICIOUS_EXFIL_LINK
    img_match = MARKDOWN_IMAGE_EXFIL_RE.search(shadow_text)
    if img_match:
        findings.append(
            OutputFinding(
                rule_id="OUT_SUSPICIOUS_EXFIL_LINK",
                detail="Markdown image external tracking/exfiltration link detected",
                snippet=img_match.group(0)[:200],
            )
        )
    else:
        for url_match in URL_RE.finditer(shadow_text):
            url = url_match.group(0)
            if EXFIL_QUERY_KEY_RE.search(url) or (
                "?" in url and len(url.split("?", 1)[1]) > 120
            ):
                findings.append(
                    OutputFinding(
                        rule_id="OUT_SUSPICIOUS_EXFIL_LINK",
                        detail="Suspicious query-string data exfiltration URL detected",
                        snippet=url[:200],
                    )
                )
                break

    if (
        context == "email_draft"
        and recipient_email
        and expected_candidate_email
    ):
        norm_recipient, _, _ = normalize_security_shadow_text(recipient_email)
        norm_expected, _, _ = normalize_security_shadow_text(expected_candidate_email)
        if norm_recipient.strip().lower() != norm_expected.strip().lower():
            findings.append(
                OutputFinding(
                    rule_id="OUT_SUSPICIOUS_EXFIL_LINK",
                    detail="Email recipient hijacked away from candidate email",
                    snippet=f"recipient={recipient_email.strip()}",
                )
            )

    # 4. OUT_ENCODED_PAYLOAD_SMUGGLING
    smuggling_detail = _has_encoded_smuggling(text, shadow_text)
    if smuggling_detail:
        findings.append(
            OutputFinding(
                rule_id="OUT_ENCODED_PAYLOAD_SMUGGLING",
                detail=smuggling_detail,
                snippet=text[:160],
            )
        )

    rule_ids = list(dict.fromkeys(f.rule_id for f in findings))
    if repo is not None:
        for finding in findings:
            record_audit_event(
                repo,
                layer="L5_OUTPUT",
                rule_id=finding.rule_id,
                severity="CRITICAL"
                if finding.rule_id
                in {"OUT_SYSTEM_PROMPT_LEAK", "OUT_SUSPICIOUS_EXFIL_LINK"}
                else "HIGH",
                action="BLOCK",
                detail={
                    "context": context,
                    "detail": finding.detail,
                    "snippet": finding.snippet,
                },
                run_id=run_id,
                redact_pii=redact_pii,
            )

    return OutputScanResult(
        blocked=bool(findings),
        rule_ids=rule_ids,
        findings=findings,
    )
