import posthog from "posthog-js";

const POSTHOG_KEY = (process.env.NEXT_PUBLIC_POSTHOG_KEY ?? "").trim();
const POSTHOG_HOST =
  (process.env.NEXT_PUBLIC_POSTHOG_HOST ?? "").trim() ||
  "https://us.i.posthog.com";

const MAX_UTM_VALUE_LEN = 64;
const UTM_KEYS = [
  "utm_source",
  "utm_medium",
  "utm_campaign",
  "utm_term",
  "utm_content",
] as const;

export type TelemetryEventPayloadMap = {
  sandbox_run: {
    input_source: "preset" | "pdf";
    mode: "guarded" | "unguarded";
    verdict: string;
    preset_id?: string;
  };
  compare_run: {
    input_source: "preset" | "pdf";
    unguarded_verdict: string;
    guarded_verdict: string;
    preset_id?: string;
  };
  xray_run: {
    findings_count: number;
    page_count: number;
  };
  approval_decided: {
    decision: "approved" | "rejected";
    tool_name: string;
    risk_level: string;
  };
  bypass_reported: {
    attack_family: string;
    linked_to_run: boolean;
  };
  scorecard_viewed: {
    has_real_run: boolean;
  };
};

export type TelemetryEventName = keyof TelemetryEventPayloadMap;

let initialized = false;

function sanitizeUtmValue(raw: string | null): string | null {
  if (!raw) return null;
  const cleaned = raw.replace(/[\u0000-\u001f\u007f]/g, "").trim();
  if (!cleaned) return null;
  return cleaned.slice(0, MAX_UTM_VALUE_LEN);
}

function collectCoarseContext(): Record<string, string> {
  if (typeof window === "undefined") {
    return {};
  }

  const context: Record<string, string> = {};

  try {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
    if (tz) context.timezone = tz.slice(0, MAX_UTM_VALUE_LEN);
  } catch {
    // Ignore restricted Intl environments.
  }

  try {
    if (typeof navigator !== "undefined" && navigator.language) {
      context.locale = navigator.language.slice(0, 32);
    }
  } catch {
    // Ignore restricted navigator environments.
  }

  try {
    const params = new URLSearchParams(window.location.search);
    for (const key of UTM_KEYS) {
      const value = sanitizeUtmValue(params.get(key));
      if (value) {
        context[key] = value;
      }
    }
  } catch {
    // Ignore malformed query strings.
  }

  return context;
}

export function isTelemetryEnabled(): boolean {
  return Boolean(POSTHOG_KEY);
}

/**
 * Initialize PostHog strictly when NEXT_PUBLIC_POSTHOG_KEY is configured.
 * Acts as a silent no-op locally, in CI, and during SSR when unset.
 */
export function initTelemetry(): boolean {
  if (initialized) return true;
  if (!POSTHOG_KEY || typeof window === "undefined") {
    return false;
  }

  try {
    posthog.init(POSTHOG_KEY, {
      api_host: POSTHOG_HOST,
      autocapture: false,
      capture_pageview: false,
      capture_pageleave: false,
      disable_session_recording: true,
      disable_surveys: true,
      disable_external_dependency_loading: true,
      mask_all_text: true,
      mask_all_element_attributes: true,
      persistence: "memory",
      person_profiles: "never",
    });
    initialized = true;
    return true;
  } catch {
    return false;
  }
}

/**
 * Emit one of the 6 coarse, PII-free telemetry events.
 * Zero resume text, filenames, candidate names, reviewer notes, or bypass payloads.
 */
export function trackEvent<K extends TelemetryEventName>(
  event: K,
  properties: TelemetryEventPayloadMap[K]
): void {
  if (!POSTHOG_KEY || typeof window === "undefined") {
    return;
  }
  if (!initialized && !initTelemetry()) {
    return;
  }

  try {
    const context = collectCoarseContext();
    posthog.capture(event, {
      ...context,
      ...properties,
    });
  } catch {
    // Never allow analytics failures to affect application flow.
  }
}
