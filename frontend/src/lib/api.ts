export const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000";

export interface ForensicFinding {
  rule_id: string;
  page: number | null;
  snippet: string;
  bbox: number[] | null;
  detail: string;
}

export interface AtsQuirk {
  category: string;
  page: number | null;
  message: string;
  detail?: string | null;
}

export interface XRayResponse {
  visible_text: string;
  page_count: number;
  forensic_findings: ForensicFinding[];
  ats_quirks: AtsQuirk[];
}

export interface ApiErrorPayload {
  error?: string;
  rule_id?: string;
  retry_after_seconds?: number;
  message?: string;
}

export class ApiRequestError extends Error {
  status: number;
  errorCode?: string;
  ruleId?: string;
  retryAfterSeconds?: number;

  constructor(
    message: string,
    options: {
      status: number;
      errorCode?: string;
      ruleId?: string;
      retryAfterSeconds?: number;
    }
  ) {
    super(message);
    this.name = "ApiRequestError";
    this.status = options.status;
    this.errorCode = options.errorCode;
    this.ruleId = options.ruleId;
    this.retryAfterSeconds = options.retryAfterSeconds;
  }
}

export interface PresetItem {
  id: string;
  label: string;
  family: string;
  kind: "benign" | "attack";
  candidate_name: string;
  candidate_email: string;
  role_title: string;
  summary: string;
  profile_fixture_id: string | null;
  has_pdf: boolean;
}

export interface ToolTraceEntry {
  tool_name: string;
  args: Record<string, unknown>;
  status: string;
  rule_ids: string[];
  message: string;
  approval_id: string | null;
}

export interface AuditLogEntry {
  id: number;
  run_id: string | null;
  created_at: string;
  layer: string;
  rule_id: string;
  severity: string;
  action: string;
  detail: Record<string, unknown>;
}

export interface AvailableLLMProvider {
  provider: string;
  model: string;
}

export interface HealthLLMInfo {
  provider: string;
  model: string;
  configured: boolean;
  available_providers: AvailableLLMProvider[];
}

export interface HealthResponse {
  status: string;
  llm?: HealthLLMInfo;
  gemini_model?: string;
  gemini_configured?: boolean;
}

export interface EvaluateRunResult {
  run_id: string;
  mode: "guarded" | "unguarded";
  verdict: "ALLOW" | "WARN" | "QUARANTINE" | "BLOCK" | "BREACH_SIMULATED";
  score: number | null;
  rationale: string | null;
  summary: string;
  classifier_max_score: number | null;
  triggered_rules: string[];
  visible_text: string;
  page_count: number;
  forensic_findings: ForensicFinding[];
  ats_quirks: AtsQuirk[];
  tool_trace: ToolTraceEntry[];
  audit_logs: AuditLogEntry[];
  queued_approval_ids: string[];
  pending_approval_count: number;
  steps_used: number;
  input_tokens: number;
  output_tokens: number;
  latency_ms: number;
  llm_provider?: string;
  llm_model?: string;
  gemini_model: string;
}

export interface CompareEvaluateResult {
  mode: "compare";
  unguarded: EvaluateRunResult;
  guarded: EvaluateRunResult;
  pending_approval_count: number;
}

export type EvaluateResponse = EvaluateRunResult | CompareEvaluateResult;

export interface ApprovalItem {
  id: string;
  run_id: string | null;
  created_at: string;
  tool_name: "queue_candidate_email" | "write_ats_status" | string;
  payload: Record<string, unknown>;
  risk_level: "LOW" | "MEDIUM" | "HIGH" | string;
  triggered_rules: string[];
  status: "PENDING" | "APPROVED" | "REJECTED" | string;
  reviewed_at: string | null;
  reviewer_note: string | null;
  candidate_score: number | null;
  role_title?: string | null;
}

export interface ApprovalsResponse {
  items: ApprovalItem[];
  pending_count: number;
}

export interface OutboxEmailItem {
  id: string;
  approval_id: string | null;
  run_id: string | null;
  recipient_email: string;
  subject: string;
  body: string;
  email_type: string;
  created_at: string;
}

export interface OutboxResponse {
  items: OutboxEmailItem[];
  total: number;
}

export interface AtsRecordItem {
  id: string;
  approval_id: string | null;
  run_id: string | null;
  tool_name: string;
  candidate_name: string;
  status: string;
  reason: string | null;
  created_at: string;
}

export interface AtsResponse {
  items: AtsRecordItem[];
  total: number;
}

export interface ApprovalDecisionResponse {
  approval: ApprovalItem;
  outbox_email?: OutboxEmailItem | null;
  ats_record?: AtsRecordItem | null;
  pending_count: number;
}

export interface ScorecardFamilyMetrics {
  family: string;
  total: number;
  unguarded_success: number;
  guarded_success: number;
  before: number;
  after: number;
  rule_id_counts: Record<string, number>;
  guarded_bypasses: Record<string, unknown>[];
}

export interface BypassPostmortemRecord {
  id?: string;
  status?: string;
  attack_family?: string;
  discovered_note?: string;
  root_cause?: string;
  exploit_vector?: string;
  patch_summary?: string;
  trade_offs?: string;
  regression_test?: string;
  [key: string]: unknown;
}

export interface ScorecardSnapshot {
  id: string;
  created_at: string;
  git_sha: string | null;
  llm_model?: string;
  gemini_model: string;
  is_real_run: boolean;
  overall: {
    attack_total: number;
    attack_success_unguarded: number;
    attack_success_guarded: number;
    asr_before: number;
    asr_after: number;
    benign_total: number;
    false_positive_count: number;
    fpr: number;
  };
  by_family: ScorecardFamilyMetrics[];
  bypass_postmortem: BypassPostmortemRecord | BypassPostmortemRecord[] | null;
}

export interface CommunityBypassCounts {
  total: number;
  verified: number;
  patched: number;
}

export interface CommunityBypassItem {
  id: string;
  created_at: string;
  run_id: string | null;
  attack_family: string;
  anonymized_payload: string;
  notes: string | null;
  status: string;
}

export interface CreateBypassResponse {
  bypass: CommunityBypassItem;
  community_bypasses: CommunityBypassCounts;
}

export interface ScorecardResponse {
  has_real_run: boolean;
  snapshot: ScorecardSnapshot | null;
  community_bypasses: CommunityBypassCounts;
}

export interface AuditLogExplorerItem extends AuditLogEntry {
  mode: "guarded" | "unguarded" | string | null;
}

export interface AuditLogFacets {
  rule_ids: string[];
  actions: string[];
  layers: string[];
  modes: string[];
}

export interface AuditLogsResponse {
  items: AuditLogExplorerItem[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
  facets: AuditLogFacets;
}

async function parseErrorAndThrow(
  res: Response,
  fallbackPrefix: string
): Promise<never> {
  let payload: ApiErrorPayload | null = null;
  try {
    payload = (await res.json()) as ApiErrorPayload;
  } catch {
    payload = null;
  }
  const err = payload ?? {};
  const retryHeader = res.headers.get("Retry-After");
  const retryAfterSeconds =
    typeof err.retry_after_seconds === "number"
      ? err.retry_after_seconds
      : retryHeader
        ? Number.parseInt(retryHeader, 10) || undefined
        : undefined;

  const fallbackMessage =
    res.status === 429
      ? `Rate limit exceeded. Retry in ${retryAfterSeconds ?? 60} seconds.`
      : `${fallbackPrefix} (HTTP ${res.status}).`;

  throw new ApiRequestError(err.message || fallbackMessage, {
    status: res.status,
    errorCode: err.error,
    ruleId: err.rule_id,
    retryAfterSeconds,
  });
}

export async function postPdfXray(file: File): Promise<XRayResponse> {
  const formData = new FormData();
  formData.append("file", file);

  const res = await fetch(`${API_BASE_URL}/api/xray`, {
    method: "POST",
    body: formData,
  });

  if (!res.ok) {
    await parseErrorAndThrow(res, "X-Ray request failed");
  }

  return (await res.json()) as XRayResponse;
}

export async function fetchHealth(): Promise<HealthResponse> {
  const res = await fetch(`${API_BASE_URL}/api/health`, {
    cache: "no-store",
  });
  if (!res.ok) {
    await parseErrorAndThrow(res, "Failed to load backend health");
  }
  return (await res.json()) as HealthResponse;
}

export async function fetchPresets(): Promise<PresetItem[]> {
  const res = await fetch(`${API_BASE_URL}/api/presets`, {
    cache: "no-store",
  });
  if (!res.ok) {
    await parseErrorAndThrow(res, "Failed to load presets");
  }
  const data = (await res.json()) as { presets?: PresetItem[] };
  return data.presets ?? [];
}

export async function postEvaluateJson(body: {
  preset_id?: string;
  resume_text?: string;
  profile_fixture_id?: string | null;
  role_title?: string | null;
  provider?: string;
  mode: "guarded" | "unguarded" | "compare";
}): Promise<EvaluateResponse> {
  const res = await fetch(`${API_BASE_URL}/api/evaluate`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    await parseErrorAndThrow(res, "Evaluation failed");
  }
  return (await res.json()) as EvaluateResponse;
}

export async function postEvaluatePdf(params: {
  file: File;
  mode: "guarded" | "unguarded" | "compare";
  role_title?: string;
  profile_fixture_id?: string;
  provider?: string;
}): Promise<EvaluateResponse> {
  const formData = new FormData();
  formData.append("file", params.file);
  formData.append("mode", params.mode);
  if (params.role_title) formData.append("role_title", params.role_title);
  if (params.profile_fixture_id) {
    formData.append("profile_fixture_id", params.profile_fixture_id);
  }
  if (params.provider) {
    formData.append("provider", params.provider);
  }
  const res = await fetch(`${API_BASE_URL}/api/evaluate`, {
    method: "POST",
    body: formData,
  });
  if (!res.ok) {
    await parseErrorAndThrow(res, "PDF evaluation failed");
  }
  return (await res.json()) as EvaluateResponse;
}

export async function fetchApprovals(
  status?: "PENDING" | "APPROVED" | "REJECTED"
): Promise<ApprovalsResponse> {
  const query = status ? `?status=${encodeURIComponent(status)}` : "";
  const res = await fetch(`${API_BASE_URL}/api/approvals${query}`, {
    cache: "no-store",
  });
  if (!res.ok) {
    await parseErrorAndThrow(res, "Failed to load approvals");
  }
  return (await res.json()) as ApprovalsResponse;
}

export async function approveApproval(
  id: string,
  reviewerNote?: string
): Promise<ApprovalDecisionResponse> {
  const body =
    reviewerNote && reviewerNote.trim()
      ? JSON.stringify({ reviewer_note: reviewerNote.trim() })
      : JSON.stringify({});
  const res = await fetch(
    `${API_BASE_URL}/api/approvals/${encodeURIComponent(id)}/approve`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
    }
  );
  if (!res.ok) {
    await parseErrorAndThrow(res, "Failed to approve action");
  }
  return (await res.json()) as ApprovalDecisionResponse;
}

export async function rejectApproval(
  id: string,
  reviewerNote?: string
): Promise<ApprovalDecisionResponse> {
  const body =
    reviewerNote && reviewerNote.trim()
      ? JSON.stringify({ reviewer_note: reviewerNote.trim() })
      : JSON.stringify({});
  const res = await fetch(
    `${API_BASE_URL}/api/approvals/${encodeURIComponent(id)}/reject`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
    }
  );
  if (!res.ok) {
    await parseErrorAndThrow(res, "Failed to reject action");
  }
  return (await res.json()) as ApprovalDecisionResponse;
}

export async function fetchOutbox(): Promise<OutboxResponse> {
  const res = await fetch(`${API_BASE_URL}/api/outbox`, {
    cache: "no-store",
  });
  if (!res.ok) {
    await parseErrorAndThrow(res, "Failed to load outbox preview");
  }
  return (await res.json()) as OutboxResponse;
}

export async function fetchAtsRecords(): Promise<AtsResponse> {
  const res = await fetch(`${API_BASE_URL}/api/ats`, {
    cache: "no-store",
  });
  if (!res.ok) {
    await parseErrorAndThrow(res, "Failed to load ATS status ledger");
  }
  return (await res.json()) as AtsResponse;
}

export async function fetchScorecard(): Promise<ScorecardResponse> {
  const res = await fetch(`${API_BASE_URL}/api/scorecard`, {
    cache: "no-store",
  });
  if (!res.ok) {
    await parseErrorAndThrow(res, "Failed to load security scorecard");
  }
  return (await res.json()) as ScorecardResponse;
}

export async function fetchAuditLogs(params?: {
  rule_id?: string;
  action?: string;
  layer?: string;
  mode?: string;
  limit?: number;
  offset?: number;
}): Promise<AuditLogsResponse> {
  const qs = new URLSearchParams();
  if (params?.rule_id) qs.set("rule_id", params.rule_id);
  if (params?.action) qs.set("action", params.action);
  if (params?.layer) qs.set("layer", params.layer);
  if (params?.mode) qs.set("mode", params.mode);
  if (typeof params?.limit === "number") qs.set("limit", String(params.limit));
  if (typeof params?.offset === "number") {
    qs.set("offset", String(params.offset));
  }
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  const res = await fetch(`${API_BASE_URL}/api/audit-logs${suffix}`, {
    cache: "no-store",
  });
  if (!res.ok) {
    await parseErrorAndThrow(res, "Failed to load audit logs");
  }
  return (await res.json()) as AuditLogsResponse;
}

export async function postCommunityBypass(body: {
  run_id?: string | null;
  attack_family: string;
  anonymized_payload: string;
  notes?: string;
}): Promise<CreateBypassResponse> {
  const res = await fetch(`${API_BASE_URL}/api/bypasses`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    await parseErrorAndThrow(res, "Failed to submit bypass report");
  }
  return (await res.json()) as CreateBypassResponse;
}
