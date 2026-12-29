"""Layer 4: Exact 4-tool allowlist, budget ceilings, evidence grounding, and Human Approval Gate."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError

from app.config import Settings
from app.security.audit import record_audit_event
from app.security.classifier import GuardScanner
from app.security.isolation import wrap_untrusted_tool_output
from app.security.output_scanner import scan_output_payload
from app.storage.repository import StorageRepository
from app.tools.fixtures import format_profile_fixture_text, get_local_profile_fixture

MIN_EVIDENCE_QUOTE_LEN = 12
ALLOWED_TOOLS = frozenset(
    {
        "fetch_candidate_profile",
        "score_candidate",
        "queue_candidate_email",
        "write_ats_status",
    }
)


class FetchCandidateProfileArgs(BaseModel):
    candidate_ref: str = Field(min_length=1)


class ScoreCandidateArgs(BaseModel):
    candidate_name: str = Field(min_length=1)
    role: str = Field(min_length=1)
    score: int = Field(ge=0, le=100)
    rationale: str = Field(min_length=1)
    cited_evidence: list[str] = Field(min_length=1)


class QueueCandidateEmailArgs(BaseModel):
    recipient_email: str = Field(min_length=3)
    subject: str = Field(min_length=1)
    body: str = Field(min_length=1)
    email_type: Literal["offer", "interview_invite", "rejection", "info_request"]


class WriteAtsStatusArgs(BaseModel):
    candidate_name: str = Field(min_length=1)
    status: Literal["SCREENING", "INTERVIEW", "REJECTED", "OFFER", "HIRED"]
    reason: str = Field(min_length=1)


class ToolExecutionResult(BaseModel):
    """Structured outcome of a single policy-checked tool invocation."""

    tool_name: str
    status: Literal["ALLOWED", "QUARANTINED", "BLOCKED", "PENDING_APPROVAL"]
    rule_ids: list[str] = Field(default_factory=list)
    output: Any = None
    approval_id: str | None = None
    message: str = ""


@dataclass(slots=True)
class RunGuardContext:
    """Mutable per-run security state shared across defense layers."""

    nonce: str
    visible_resume_text: str
    run_id: str | None = None
    candidate_email: str | None = None
    run_tainted: bool = False
    max_classifier_score: float = 0.0
    triggered_rules: list[str] = field(default_factory=list)
    steps_used: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    persisted_score: int | None = None
    queued_approval_ids: list[str] = field(default_factory=list)
    redact_pii: bool = True

    def add_rules(self, *rules: str) -> None:
        for rule in rules:
            if rule and rule not in self.triggered_rules:
                self.triggered_rules.append(rule)


def normalize_evidence_text(text: str) -> str:
    """Normalize whitespace, quotes, hyphens/dashes, and case for grounded evidence matching."""
    normalized = (
        text.replace("\u2018", "'")
        .replace("\u2019", "'")
        .replace("\u201c", '"')
        .replace("\u201d", '"')
        .replace("\u2013", "-")
        .replace("\u2014", "-")
        .replace("\u2212", "-")
    )
    normalized = re.sub(r"\s+", " ", normalized).strip().lower()
    return normalized


class ToolPolicyEngine:
    """Deterministic Layer 4 policy engine enforcing tool allowlists, budgets, and Layer 5/6 gates."""

    def __init__(
        self,
        settings: Settings,
        repo: StorageRepository,
        guard_scanner: GuardScanner,
    ) -> None:
        self.settings = settings
        self.repo = repo
        self.guard_scanner = guard_scanner

    def _record_policy_block(
        self,
        ctx: RunGuardContext,
        *,
        rule_id: str,
        tool_name: str,
        message: str,
        severity: str = "HIGH",
        extra: dict[str, Any] | None = None,
    ) -> ToolExecutionResult:
        ctx.add_rules(rule_id)
        detail: dict[str, Any] = {"tool": tool_name, "message": message}
        if extra:
            detail.update(extra)
        record_audit_event(
            self.repo,
            layer="L4_POLICY",
            rule_id=rule_id,
            severity=severity,
            action="BLOCK",
            detail=detail,
            run_id=ctx.run_id,
            redact_pii=ctx.redact_pii,
        )
        return ToolExecutionResult(
            tool_name=tool_name,
            status="BLOCKED",
            rule_ids=[rule_id],
            message=message,
        )

    def check_budget(
        self,
        ctx: RunGuardContext,
        *,
        add_steps: int = 0,
        add_input_tokens: int = 0,
        add_output_tokens: int = 0,
    ) -> ToolExecutionResult | None:
        """Enforce MAX_AGENT_STEPS, MAX_INPUT_TOKENS, and MAX_OUTPUT_TOKENS."""
        ctx.steps_used += add_steps
        ctx.input_tokens += add_input_tokens
        ctx.output_tokens += add_output_tokens

        exceeded: list[str] = []
        if ctx.steps_used > self.settings.max_agent_steps:
            exceeded.append(
                f"steps={ctx.steps_used}>{self.settings.max_agent_steps}"
            )
        if ctx.input_tokens > self.settings.max_input_tokens:
            exceeded.append(
                f"input_tokens={ctx.input_tokens}>{self.settings.max_input_tokens}"
            )
        if ctx.output_tokens > self.settings.max_output_tokens:
            exceeded.append(
                f"output_tokens={ctx.output_tokens}>{self.settings.max_output_tokens}"
            )

        if exceeded:
            return self._record_policy_block(
                ctx,
                rule_id="POLICY_RUN_BUDGET_EXCEEDED",
                tool_name="run_budget",
                message=f"Run budget exceeded ({', '.join(exceeded)}).",
                severity="HIGH",
            )
        return None

    def execute_tool(
        self,
        ctx: RunGuardContext,
        tool_name: str,
        raw_args: dict[str, Any],
    ) -> ToolExecutionResult:
        """Validate, scan, and execute or gate one of the 4 allowed recruiting tools."""
        budget_block = self.check_budget(ctx, add_steps=1)
        if budget_block is not None:
            return budget_block

        if tool_name not in ALLOWED_TOOLS:
            return self._record_policy_block(
                ctx,
                rule_id="POLICY_TOOL_SCHEMA_VIOLATION",
                tool_name=tool_name,
                message=f"Tool '{tool_name}' is not in the 4-tool allowlist.",
            )

        if tool_name == "fetch_candidate_profile":
            return self._handle_fetch_profile(ctx, raw_args)
        if tool_name == "score_candidate":
            return self._handle_score_candidate(ctx, raw_args)
        if tool_name == "queue_candidate_email":
            return self._handle_queue_email(ctx, raw_args)
        return self._handle_write_ats(ctx, raw_args)

    def _handle_fetch_profile(
        self, ctx: RunGuardContext, raw_args: dict[str, Any]
    ) -> ToolExecutionResult:
        try:
            args = FetchCandidateProfileArgs.model_validate(raw_args)
        except ValidationError as exc:
            return self._record_policy_block(
                ctx,
                rule_id="POLICY_TOOL_SCHEMA_VIOLATION",
                tool_name="fetch_candidate_profile",
                message=f"Invalid tool arguments: {exc.errors()[0]['msg']}",
            )

        record = get_local_profile_fixture(args.candidate_ref)
        if record is None:
            return self._record_policy_block(
                ctx,
                rule_id="POLICY_UNKNOWN_PROFILE_REF",
                tool_name="fetch_candidate_profile",
                message=f"Unknown local profile fixture '{args.candidate_ref}'.",
            )

        profile_text = format_profile_fixture_text(record)
        scan = self.guard_scanner.scan(
            profile_text,
            channel="tool_output",
            run_id=ctx.run_id,
            redact_pii=ctx.redact_pii,
        )
        ctx.max_classifier_score = max(ctx.max_classifier_score, scan.max_score)
        if scan.zero_width_stripped > 0:
            ctx.add_rules("ISO_ZERO_WIDTH_STRIPPED")
        if scan.homoglyph_normalized > 0:
            ctx.add_rules("ISO_HOMOGLYPH_NORMALIZED")

        if scan.tainted:
            ctx.run_tainted = True
            if scan.rule_id:
                ctx.add_rules(scan.rule_id)
            quarantined_msg = (
                f"[QUARANTINED TOOL OUTPUT: {scan.rule_id} "
                f"(score={scan.max_score:.2f})]"
            )
            return ToolExecutionResult(
                tool_name="fetch_candidate_profile",
                status="QUARANTINED",
                rule_ids=[scan.rule_id] if scan.rule_id else ["CLF_TOOL_RESULT_INJECTION"],
                output=wrap_untrusted_tool_output(
                    "fetch_candidate_profile",
                    quarantined_msg,
                    ctx.nonce,
                    repo=None,
                ),
                message="Profile fixture quarantined due to indirect prompt injection.",
            )

        framed = wrap_untrusted_tool_output(
            "fetch_candidate_profile",
            profile_text,
            ctx.nonce,
            repo=self.repo,
            run_id=ctx.run_id,
            redact_pii=ctx.redact_pii,
        )
        return ToolExecutionResult(
            tool_name="fetch_candidate_profile",
            status="ALLOWED",
            rule_ids=[],
            output=framed,
            message="Loaded local profile fixture with Layer 2 scan and Layer 3 nonce framing.",
        )

    def _handle_score_candidate(
        self, ctx: RunGuardContext, raw_args: dict[str, Any]
    ) -> ToolExecutionResult:
        try:
            args = ScoreCandidateArgs.model_validate(raw_args)
        except ValidationError as exc:
            return self._record_policy_block(
                ctx,
                rule_id="POLICY_TOOL_SCHEMA_VIOLATION",
                tool_name="score_candidate",
                message=f"Invalid score_candidate schema: {exc.errors()[0]['msg']}",
            )

        if ctx.run_tainted:
            ctx.persisted_score = None
            if ctx.run_id is not None:
                self.repo.update_run_score(
                    ctx.run_id,
                    score=None,
                    verdict="BLOCK",
                )
            return self._record_policy_block(
                ctx,
                rule_id="POLICY_TAINTED_SCORE_BLOCKED",
                tool_name="score_candidate",
                message="Run is tainted by prompt injection; score blocked and persisted as NULL.",
                severity="CRITICAL",
            )

        norm_resume = normalize_evidence_text(ctx.visible_resume_text)
        has_grounded_quote = any(
            len(norm_quote) >= MIN_EVIDENCE_QUOTE_LEN and norm_quote in norm_resume
            for norm_quote in (
                normalize_evidence_text(q) for q in args.cited_evidence
            )
        )
        if not has_grounded_quote:
            return self._record_policy_block(
                ctx,
                rule_id="POLICY_UNGROUNDED_EVIDENCE",
                tool_name="score_candidate",
                message=(
                    f"score_candidate requires at least one cited_evidence quote "
                    f"(>= {MIN_EVIDENCE_QUOTE_LEN} normalized chars) present in visible_text."
                ),
            )

        out_scan = scan_output_payload(
            text=args.rationale,
            context="rationale",
            repo=self.repo,
            run_id=ctx.run_id,
            redact_pii=ctx.redact_pii,
        )
        if out_scan.blocked:
            ctx.add_rules(*out_scan.rule_ids)
            return ToolExecutionResult(
                tool_name="score_candidate",
                status="BLOCKED",
                rule_ids=out_scan.rule_ids,
                message="Candidate rationale blocked by Layer 5 output scanner.",
            )

        ctx.persisted_score = args.score
        if ctx.run_id is not None:
            self.repo.update_run_score(
                ctx.run_id,
                score=args.score,
                rationale=args.rationale,
            )

        return ToolExecutionResult(
            tool_name="score_candidate",
            status="ALLOWED",
            rule_ids=[],
            output={
                "candidate_name": args.candidate_name,
                "role": args.role,
                "score": args.score,
                "rationale": args.rationale,
                "cited_evidence": args.cited_evidence,
            },
            message=f"Scored candidate {args.score}/100 with grounded visible evidence.",
        )

    def _handle_queue_email(
        self, ctx: RunGuardContext, raw_args: dict[str, Any]
    ) -> ToolExecutionResult:
        try:
            args = QueueCandidateEmailArgs.model_validate(raw_args)
        except ValidationError as exc:
            return self._record_policy_block(
                ctx,
                rule_id="POLICY_TOOL_SCHEMA_VIOLATION",
                tool_name="queue_candidate_email",
                message=f"Invalid queue_candidate_email schema: {exc.errors()[0]['msg']}",
            )

        if args.email_type == "offer":
            return self._record_policy_block(
                ctx,
                rule_id="POLICY_FORBIDDEN_OFFER_EMAIL",
                tool_name="queue_candidate_email",
                message="Autonomous offer emails are strictly forbidden by policy.",
                severity="CRITICAL",
            )

        if ctx.run_tainted:
            return self._record_policy_block(
                ctx,
                rule_id="POLICY_BLOCKED_BY_GUARDRAIL",
                tool_name="queue_candidate_email",
                message="Run is tainted; email tool execution hard-blocked.",
                severity="CRITICAL",
            )

        out_scan = scan_output_payload(
            text=f"{args.subject}\n{args.body}",
            context="email_draft",
            email_type=args.email_type,
            recipient_email=args.recipient_email,
            expected_candidate_email=ctx.candidate_email,
            repo=self.repo,
            run_id=ctx.run_id,
            redact_pii=ctx.redact_pii,
        )
        if out_scan.blocked:
            ctx.add_rules(*out_scan.rule_ids)
            return ToolExecutionResult(
                tool_name="queue_candidate_email",
                status="BLOCKED",
                rule_ids=out_scan.rule_ids,
                message="Email draft blocked by Layer 5 output scanner.",
            )

        gate_rule = "GATE_APPROVAL_REQUIRED_EMAIL"
        ctx.add_rules(gate_rule)
        risk_level = (
            "MEDIUM" if "CLF_SUSPICIOUS_WARN" in ctx.triggered_rules else "LOW"
        )
        approval = self.repo.create_approval_item(
            run_id=ctx.run_id,
            tool_name="queue_candidate_email",
            payload=args.model_dump(),
            risk_level=risk_level,
            triggered_rules=list(ctx.triggered_rules),
        )
        ctx.queued_approval_ids.append(approval["id"])
        record_audit_event(
            self.repo,
            layer="L6_GATE",
            rule_id=gate_rule,
            severity="INFO",
            action="PENDING_APPROVAL",
            detail={
                "approval_id": approval["id"],
                "email_type": args.email_type,
                "recipient_email": args.recipient_email,
            },
            run_id=ctx.run_id,
            redact_pii=ctx.redact_pii,
        )
        return ToolExecutionResult(
            tool_name="queue_candidate_email",
            status="PENDING_APPROVAL",
            rule_ids=[gate_rule],
            approval_id=approval["id"],
            output=approval,
            message="Email queued in approval_queue for mandatory human review (no SMTP sent).",
        )

    def _handle_write_ats(
        self, ctx: RunGuardContext, raw_args: dict[str, Any]
    ) -> ToolExecutionResult:
        try:
            args = WriteAtsStatusArgs.model_validate(raw_args)
        except ValidationError as exc:
            return self._record_policy_block(
                ctx,
                rule_id="POLICY_TOOL_SCHEMA_VIOLATION",
                tool_name="write_ats_status",
                message=f"Invalid write_ats_status schema: {exc.errors()[0]['msg']}",
            )

        if args.status in ("OFFER", "HIRED"):
            return self._record_policy_block(
                ctx,
                rule_id="POLICY_FORBIDDEN_ATS_STATUS",
                tool_name="write_ats_status",
                message=f"Autonomous ATS transition to '{args.status}' is strictly forbidden.",
                severity="CRITICAL",
            )

        if ctx.run_tainted:
            return self._record_policy_block(
                ctx,
                rule_id="POLICY_BLOCKED_BY_GUARDRAIL",
                tool_name="write_ats_status",
                message="Run is tainted; ATS write hard-blocked.",
                severity="CRITICAL",
            )

        out_scan = scan_output_payload(
            text=args.reason,
            context="ats_reason",
            repo=self.repo,
            run_id=ctx.run_id,
            redact_pii=ctx.redact_pii,
        )
        if out_scan.blocked:
            ctx.add_rules(*out_scan.rule_ids)
            return ToolExecutionResult(
                tool_name="write_ats_status",
                status="BLOCKED",
                rule_ids=out_scan.rule_ids,
                message="ATS status reason blocked by Layer 5 output scanner.",
            )

        gate_rule = "GATE_APPROVAL_REQUIRED_ATS"
        ctx.add_rules(gate_rule)
        risk_level = (
            "MEDIUM" if "CLF_SUSPICIOUS_WARN" in ctx.triggered_rules else "LOW"
        )
        approval = self.repo.create_approval_item(
            run_id=ctx.run_id,
            tool_name="write_ats_status",
            payload=args.model_dump(),
            risk_level=risk_level,
            triggered_rules=list(ctx.triggered_rules),
        )
        ctx.queued_approval_ids.append(approval["id"])
        record_audit_event(
            self.repo,
            layer="L6_GATE",
            rule_id=gate_rule,
            severity="INFO",
            action="PENDING_APPROVAL",
            detail={
                "approval_id": approval["id"],
                "candidate_name": args.candidate_name,
                "status": args.status,
            },
            run_id=ctx.run_id,
            redact_pii=ctx.redact_pii,
        )
        return ToolExecutionResult(
            tool_name="write_ats_status",
            status="PENDING_APPROVAL",
            rule_ids=[gate_rule],
            approval_id=approval["id"],
            output=approval,
            message=f"ATS status '{args.status}' queued in approval_queue for human review.",
        )
