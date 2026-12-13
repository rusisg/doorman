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

export async function postPdfXray(file: File): Promise<XRayResponse> {
  const formData = new FormData();
  formData.append("file", file);

  const res = await fetch(`${API_BASE_URL}/api/xray`, {
    method: "POST",
    body: formData,
  });

  let payload: ApiErrorPayload | XRayResponse | null = null;
  try {
    payload = (await res.json()) as ApiErrorPayload | XRayResponse;
  } catch {
    payload = null;
  }

  if (!res.ok) {
    const err = (payload ?? {}) as ApiErrorPayload;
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
        : `X-Ray request failed (HTTP ${res.status}).`;

    throw new ApiRequestError(err.message || fallbackMessage, {
      status: res.status,
      errorCode: err.error,
      ruleId: err.rule_id,
      retryAfterSeconds,
    });
  }

  return payload as XRayResponse;
}
