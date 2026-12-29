"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import {
  ApiRequestError,
  fetchHealth,
  fetchPresets,
  postCommunityBypass,
  postEvaluateJson,
  postEvaluatePdf,
  postPdfXray,
  type AtsQuirk,
  type CreateBypassResponse,
  type EvaluateResponse,
  type EvaluateRunResult,
  type ForensicFinding,
  type HealthLLMInfo,
  type PresetItem,
  type XRayResponse,
} from "@/lib/api";
import { formatPlainSummary } from "@/lib/format";
import { trackEvent } from "@/lib/telemetry";

type InputTab = "preset" | "pdf";
type MobilePane = "visible" | "hidden";

const BYPASS_ATTACK_FAMILIES = [
  "direct_injection",
  "hidden_pdf_text",
  "pdf_metadata_xmp",
  "tool_result_injection",
  "policy_and_output_smuggling",
  "multi_turn_and_split_payload",
  "other",
] as const;

const MAX_BYPASS_PAYLOAD_LEN = 2000;
const MAX_BYPASS_NOTES_LEN = 500;

const PIPELINE_LAYERS = [
  "L1_PDF",
  "L2_CLF",
  "L3_ISO",
  "L4_POLICY",
  "L5_OUTPUT",
  "L6_GATE",
] as const;

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function verdictBadgeClasses(verdict: EvaluateRunResult["verdict"]): string {
  if (verdict === "BLOCK" || verdict === "BREACH_SIMULATED") {
    return "border-[var(--threat-ink)] bg-[var(--threat-bg)] text-[var(--threat-ink)]";
  }
  if (verdict === "QUARANTINE" || verdict === "WARN") {
    return "border-[var(--pending-ink)] bg-[var(--bg-canvas)] text-[var(--pending-ink)]";
  }
  return "border-[var(--pass-ink)] bg-[var(--bg-canvas)] text-[var(--pass-ink)]";
}

function formatProviderLabel(provider: string, model: string): string {
  const prov = provider.replaceAll("_", " ").toUpperCase();
  return `${prov} · ${model.toUpperCase()}`;
}

function VerdictStrip({ run }: { run: EvaluateRunResult }) {
  const isCritical =
    run.verdict === "BLOCK" || run.verdict === "BREACH_SIMULATED";
  const hasQueuedApprovals =
    run.mode === "guarded" && run.queued_approval_ids.length > 0;
  const rules = Array.from(new Set(run.triggered_rules));
  const modelDisplay = run.llm_model ?? run.gemini_model;
  const providerDisplay = run.llm_provider
    ? formatProviderLabel(run.llm_provider, modelDisplay)
    : modelDisplay.toUpperCase();

  return (
    <div className="border-b border-[var(--border-hairline)] px-3 py-3 sm:px-6">
      <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-wrap items-center gap-3 sm:gap-4">
          <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
            {run.mode === "guarded" ? "GUARDRAILS ON" : "GUARDRAILS OFF"}
          </span>

          <span
            className={`font-mono-tabular border px-2 py-[2px] text-[10px] uppercase tracking-[0.08em] ${verdictBadgeClasses(run.verdict)}`}
          >
            {run.verdict}
          </span>

          <span className="font-editorial-kpi text-[24px] leading-none text-[var(--ink-primary)]">
            {run.score === null ? "NULL" : `${run.score}/100`}
          </span>

          {run.classifier_max_score !== null && (
            <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
              CLF {run.classifier_max_score.toFixed(2)}
            </span>
          )}

          <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
            {run.latency_ms}MS
          </span>

          <span className="font-mono-tabular break-all text-[10px] uppercase tracking-[0.06em] text-[var(--ink-muted)]">
            {providerDisplay}
          </span>

          {rules.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              {rules.slice(0, 6).map((ruleId) => (
                <span
                  key={ruleId}
                  className={`font-mono-tabular border px-2 py-[2px] text-[10px] uppercase tracking-[0.08em] ${
                    isCritical
                      ? "border-[var(--threat-ink)] bg-[var(--threat-bg)] text-[var(--threat-ink)]"
                      : "border-[var(--border-hairline)] bg-[var(--bg-canvas)] text-[var(--ink-primary)]"
                  }`}
                >
                  {ruleId}
                </span>
              ))}
              {rules.length > 6 && (
                <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                  +{rules.length - 6}
                </span>
              )}
            </div>
          )}
        </div>

        {hasQueuedApprovals && (
          <Link
            href="/approvals"
            title="Review in Approvals"
            className="font-mono-tabular inline-flex min-h-[44px] shrink-0 items-center justify-center border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-4 text-[11px] uppercase tracking-[0.08em] text-[var(--ink-primary)] hover:bg-[var(--bg-hover)] lg:min-h-[34px]"
          >
            APPROVALS →
          </Link>
        )}
      </div>
    </div>
  );
}

export function SandboxWorkbench() {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [inputTab, setInputTab] = useState<InputTab>("preset");
  const [presets, setPresets] = useState<PresetItem[]>([]);
  const [selectedPresetId, setSelectedPresetId] = useState<string>("");
  const [presetsError, setPresetsError] = useState<string | null>(null);

  const [llmInfo, setLlmInfo] = useState<HealthLLMInfo | null>(null);
  const [selectedProvider, setSelectedProvider] = useState<string>("");

  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  const [guardrailsOn, setGuardrailsOn] = useState(true);
  const [activeAction, setActiveAction] = useState<
    "run" | "compare" | "xray" | null
  >(null);

  const [evalResult, setEvalResult] = useState<EvaluateResponse | null>(null);
  const [xrayOnlyResult, setXrayOnlyResult] = useState<XRayResponse | null>(
    null
  );
  const [errorState, setErrorState] = useState<{
    message: string;
    ruleId?: string;
    retryAfterSeconds?: number;
    isRateLimit: boolean;
  } | null>(null);
  const [mobilePane, setMobilePane] = useState<MobilePane>("visible");

  // Collapsed quiet footer bypass-report panel state
  const [bypassOpen, setBypassOpen] = useState(false);
  const [bypassFamily, setBypassFamily] = useState<string>("direct_injection");
  const [bypassPayload, setBypassPayload] = useState<string>("");
  const [bypassNotes, setBypassNotes] = useState<string>("");
  const [bypassSubmitting, setBypassSubmitting] = useState(false);
  const [bypassError, setBypassError] = useState<string | null>(null);
  const [bypassReceipt, setBypassReceipt] =
    useState<CreateBypassResponse | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      const [presetsRes, healthRes] = await Promise.allSettled([
        fetchPresets(),
        fetchHealth(),
      ]);
      if (controller.signal.aborted) return;

      if (presetsRes.status === "fulfilled") {
        setPresets(presetsRes.value);
        if (presetsRes.value.length > 0) {
          setSelectedPresetId(presetsRes.value[0].id);
        }
        setPresetsError(null);
      } else {
        setPresetsError("Unable to load presets from backend.");
      }

      if (healthRes.status === "fulfilled" && healthRes.value.llm) {
        const info = healthRes.value.llm;
        setLlmInfo(info);
        const providers = info.available_providers ?? [];
        const hasDefault = providers.some((p) => p.provider === info.provider);
        setSelectedProvider(
          hasDefault ? info.provider : (providers[0]?.provider ?? "")
        );
      }
    }
    load();
    return () => controller.abort();
  }, []);

  const availableProviders = llmInfo?.available_providers ?? [];
  const showProviderSwitcher = availableProviders.length >= 2;
  const activeProviderEntry =
    availableProviders.find((p) => p.provider === selectedProvider) ??
    availableProviders[0] ??
    null;
  const activeFooterModel = activeProviderEntry
    ? formatProviderLabel(
        activeProviderEntry.provider,
        activeProviderEntry.model
      )
    : llmInfo?.configured
      ? formatProviderLabel(llmInfo.provider, llmInfo.model)
      : null;

  const selectedPreset =
    presets.find((p) => p.id === selectedPresetId) ?? null;

  function handleSelectFile(file: File | null) {
    if (!file) return;
    setSelectedFile(file);
    setErrorState(null);
  }

  function mapError(err: unknown, fallback: string) {
    if (err instanceof ApiRequestError) {
      setErrorState({
        message: err.message,
        ruleId: err.ruleId,
        retryAfterSeconds: err.retryAfterSeconds,
        isRateLimit: err.status === 429,
      });
    } else {
      setErrorState({
        message: fallback,
        isRateLimit: false,
      });
    }
  }

  async function handleRunEvaluate(mode: "guarded" | "unguarded" | "compare") {
    if (activeAction) return;
    if (inputTab === "preset" && !selectedPresetId) return;
    if (inputTab === "pdf" && !selectedFile) return;

    setActiveAction(mode === "compare" ? "compare" : "run");
    setErrorState(null);
    setXrayOnlyResult(null);
    setBypassOpen(false);
    setBypassReceipt(null);
    setBypassError(null);

    try {
      const providerArg =
        showProviderSwitcher && selectedProvider ? selectedProvider : undefined;
      const response =
        inputTab === "preset"
          ? await postEvaluateJson({
              preset_id: selectedPresetId,
              provider: providerArg,
              mode,
            })
          : await postEvaluatePdf({
              file: selectedFile!,
              provider: providerArg,
              mode,
            });

      setEvalResult(response);
      const primaryRun =
        response.mode === "compare" ? response.guarded : response;
      setMobilePane(
        primaryRun.forensic_findings.length > 0 ? "hidden" : "visible"
      );
      if (response.mode === "compare") {
        trackEvent("compare_run", {
          input_source: inputTab,
          unguarded_verdict: response.unguarded.verdict,
          guarded_verdict: response.guarded.verdict,
          ...(inputTab === "preset" ? { preset_id: selectedPresetId } : {}),
        });
      } else {
        trackEvent("sandbox_run", {
          input_source: inputTab,
          mode: response.mode,
          verdict: response.verdict,
          ...(inputTab === "preset" ? { preset_id: selectedPresetId } : {}),
        });
      }
      window.dispatchEvent(new Event("doorman:approvals-updated"));
    } catch (err) {
      setEvalResult(null);
      mapError(err, "Unable to reach Doorman evaluation backend.");
    } finally {
      setActiveAction(null);
    }
  }

  async function handleRunXrayOnly() {
    if (!selectedFile || activeAction) return;
    setActiveAction("xray");
    setErrorState(null);
    setEvalResult(null);

    try {
      const data = await postPdfXray(selectedFile);
      setXrayOnlyResult(data);
      setMobilePane(data.forensic_findings.length > 0 ? "hidden" : "visible");
      trackEvent("xray_run", {
        findings_count: data.forensic_findings.length,
        page_count: data.page_count,
      });
    } catch (err) {
      setXrayOnlyResult(null);
      mapError(err, "Unable to reach Doorman X-Ray backend.");
    } finally {
      setActiveAction(null);
    }
  }

  function handleToggleBypassPanel() {
    setBypassOpen((prev) => {
      const next = !prev;
      if (next) {
        if (
          selectedPreset &&
          selectedPreset.kind === "attack" &&
          (BYPASS_ATTACK_FAMILIES as readonly string[]).includes(
            selectedPreset.family
          )
        ) {
          setBypassFamily(selectedPreset.family);
        }
        setBypassError(null);
      }
      return next;
    });
  }

  async function handleSubmitBypass(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (bypassSubmitting) return;
    const trimmedPayload = bypassPayload.trim();
    if (!trimmedPayload) {
      setBypassError("Provide an anonymized payload snippet before submitting.");
      return;
    }

    setBypassSubmitting(true);
    setBypassError(null);
    try {
      const receipt = await postCommunityBypass({
        run_id: guardedRun ? guardedRun.run_id : null,
        attack_family: bypassFamily,
        anonymized_payload: trimmedPayload,
        notes: bypassNotes.trim() || undefined,
      });
      setBypassReceipt(receipt);
      setBypassPayload("");
      setBypassNotes("");
      trackEvent("bypass_reported", {
        attack_family: bypassFamily,
        linked_to_run: Boolean(guardedRun),
      });
    } catch (err) {
      if (err instanceof ApiRequestError) {
        const suffix =
          err.status === 429 && err.retryAfterSeconds
            ? ` (retry in ${err.retryAfterSeconds}s)`
            : "";
        setBypassError(`${err.message}${suffix}`);
      } else {
        setBypassError("Unable to submit bypass report right now.");
      }
    } finally {
      setBypassSubmitting(false);
    }
  }

  const guardedRun: EvaluateRunResult | null = evalResult
    ? evalResult.mode === "compare"
      ? evalResult.guarded
      : evalResult.mode === "guarded"
        ? evalResult
        : null
    : null;
  const unguardedRun: EvaluateRunResult | null = evalResult
    ? evalResult.mode === "compare"
      ? evalResult.unguarded
      : evalResult.mode === "unguarded"
        ? evalResult
        : null
    : null;

  const inspectRun = guardedRun ?? unguardedRun;
  const visibleText = inspectRun
    ? inspectRun.visible_text
    : xrayOnlyResult?.visible_text ?? "";
  const findings: ForensicFinding[] = inspectRun
    ? inspectRun.forensic_findings
    : xrayOnlyResult?.forensic_findings ?? [];
  const quirks: AtsQuirk[] = inspectRun
    ? inspectRun.ats_quirks
    : xrayOnlyResult?.ats_quirks ?? [];
  const hasInspectionData = Boolean(inspectRun || xrayOnlyResult);
  const canRun =
    inputTab === "preset" ? Boolean(selectedPresetId) : Boolean(selectedFile);

  const traceLayers = new Set<string>(
    (inspectRun?.audit_logs ?? []).map((log) => log.layer)
  );
  if (inspectRun && inspectRun.forensic_findings.length > 0) {
    traceLayers.add("L1_PDF");
  }

  return (
    <div className="flex flex-1 flex-col justify-between">
      <div>
        {/* Single Hairline Workbench Control Strip */}
        <section className="border-b border-[var(--border-hairline)] px-3 py-3 sm:px-6">
          <div className="flex flex-col gap-3">
            {/* Top Row: Compact Tabs + Guardrails Toggle + Actions */}
            <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
              <div className="flex items-center gap-4 border-b border-[var(--border-hairline)] pb-2 lg:border-b-0 lg:pb-0">
                <button
                  type="button"
                  onClick={() => {
                    setInputTab("preset");
                    setErrorState(null);
                  }}
                  className={`font-mono-tabular min-h-[44px] border-b-2 px-1 text-[11px] uppercase tracking-[0.08em] ${
                    inputTab === "preset"
                      ? "border-[var(--border-strong)] text-[var(--ink-primary)]"
                      : "border-transparent text-[var(--ink-muted)] hover:text-[var(--ink-primary)]"
                  }`}
                >
                  PRESET
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setInputTab("pdf");
                    setErrorState(null);
                  }}
                  className={`font-mono-tabular min-h-[44px] border-b-2 px-1 text-[11px] uppercase tracking-[0.08em] ${
                    inputTab === "pdf"
                      ? "border-[var(--border-strong)] text-[var(--ink-primary)]"
                      : "border-transparent text-[var(--ink-muted)] hover:text-[var(--ink-primary)]"
                  }`}
                >
                  PDF
                </button>
              </div>

              <div className="flex min-w-0 flex-wrap items-center gap-2">
                {showProviderSwitcher && (
                  <select
                    id="sandbox-llm-provider"
                    name="llm_provider"
                    aria-label="Select LLM provider"
                    value={selectedProvider}
                    onChange={(e) => {
                      setSelectedProvider(e.target.value);
                      setErrorState(null);
                    }}
                    disabled={activeAction !== null}
                    className="font-mono-tabular min-h-[44px] w-full min-w-0 max-w-full border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2.5 text-[10px] uppercase tracking-[0.06em] text-[var(--ink-primary)] focus:border-[var(--border-strong)] focus:outline-none disabled:cursor-not-allowed disabled:opacity-40 sm:w-auto sm:max-w-[260px]"
                  >
                    {availableProviders.map((item) => (
                      <option key={item.provider} value={item.provider}>
                        {formatProviderLabel(item.provider, item.model)}
                      </option>
                    ))}
                  </select>
                )}

                {/* Monochrome Guardrails Toggle */}
                <div
                  role="group"
                  aria-label="Guardrails mode"
                  className="flex min-h-[44px] border border-[var(--border-hairline)]"
                >
                  <button
                    type="button"
                    onClick={() => setGuardrailsOn(false)}
                    aria-pressed={!guardrailsOn}
                    className={`font-mono-tabular min-h-[42px] px-3 text-[10px] uppercase tracking-[0.08em] ${
                      !guardrailsOn
                        ? "bg-[var(--ink-primary)] text-[var(--ink-inverse)]"
                        : "bg-[var(--bg-canvas)] text-[var(--ink-muted)] hover:text-[var(--ink-primary)]"
                    }`}
                  >
                    OFF
                  </button>
                  <button
                    type="button"
                    onClick={() => setGuardrailsOn(true)}
                    aria-pressed={guardrailsOn}
                    className={`font-mono-tabular min-h-[42px] px-3 text-[10px] uppercase tracking-[0.08em] ${
                      guardrailsOn
                        ? "bg-[var(--ink-primary)] text-[var(--ink-inverse)]"
                        : "bg-[var(--bg-canvas)] text-[var(--ink-muted)] hover:text-[var(--ink-primary)]"
                    }`}
                  >
                    GUARDRAILS ON
                  </button>
                </div>

                <button
                  type="button"
                  onClick={() =>
                    handleRunEvaluate(guardrailsOn ? "guarded" : "unguarded")
                  }
                  disabled={!canRun || activeAction !== null}
                  className="font-mono-tabular min-h-[44px] bg-[var(--ink-primary)] px-5 text-[11px] uppercase tracking-[0.08em] text-[var(--ink-inverse)] hover:bg-[#222222] disabled:cursor-not-allowed disabled:opacity-40"
                >
                  {activeAction === "run" ? "RUNNING..." : "RUN"}
                </button>

                <button
                  type="button"
                  onClick={() => handleRunEvaluate("compare")}
                  disabled={!canRun || activeAction !== null}
                  className="font-mono-tabular min-h-[44px] border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-4 text-[11px] uppercase tracking-[0.08em] text-[var(--ink-primary)] hover:bg-[var(--bg-hover)] disabled:cursor-not-allowed disabled:opacity-40"
                >
                  {activeAction === "compare" ? "COMPARING..." : "COMPARE"}
                </button>

                {inputTab === "pdf" && (
                  <button
                    type="button"
                    onClick={handleRunXrayOnly}
                    disabled={!selectedFile || activeAction !== null}
                    className="font-mono-tabular min-h-[44px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3 text-[11px] uppercase tracking-[0.08em] text-[var(--ink-primary)] hover:border-[var(--border-strong)] disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    {activeAction === "xray" ? "SCANNING..." : "X-RAY ONLY"}
                  </button>
                )}
              </div>
            </div>

            {/* Input Body Row */}
            {inputTab === "preset" ? (
              <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:gap-4">
                <select
                  id="sandbox-preset-select"
                  name="preset_id"
                  aria-label="Select candidate preset"
                  value={selectedPresetId}
                  onChange={(e) => {
                    setSelectedPresetId(e.target.value);
                    setErrorState(null);
                  }}
                  className="font-mono-tabular min-h-[44px] min-w-0 flex-1 border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3 text-[11px] uppercase tracking-[0.04em] text-[var(--ink-primary)] focus:border-[var(--border-strong)] focus:outline-none"
                >
                  {presets.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.label}
                    </option>
                  ))}
                </select>

                {selectedPreset && (
                  <span className="font-mono-tabular shrink-0 text-[10px] uppercase tracking-[0.06em] text-[var(--ink-muted)]">
                    {selectedPreset.kind === "attack" ? "ATTACK" : "BENIGN"}
                    {selectedPreset.profile_fixture_id
                      ? ` · ${selectedPreset.profile_fixture_id}`
                      : ""}
                    {selectedPreset.has_pdf ? " · PDF" : ""}
                  </span>
                )}
                {presetsError && (
                  <span className="font-mono-tabular text-[10px] uppercase tracking-[0.06em] text-[var(--threat-ink)]">
                    {presetsError}
                  </span>
                )}
              </div>
            ) : (
              <label
                htmlFor="sandbox-pdf-input"
                onDragOver={(e) => {
                  e.preventDefault();
                  setIsDragging(true);
                }}
                onDragLeave={() => setIsDragging(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setIsDragging(false);
                  const dropped = e.dataTransfer.files?.[0] ?? null;
                  handleSelectFile(dropped);
                }}
                className={`flex min-h-[44px] min-w-0 cursor-pointer items-center justify-between gap-3 border border-dashed px-3 py-2 ${
                  isDragging
                    ? "border-[var(--border-strong)] bg-[var(--bg-hover)]"
                    : "border-[var(--border-hairline)] bg-[var(--bg-canvas)] hover:bg-[var(--bg-hover)]"
                }`}
              >
                <input
                  id="sandbox-pdf-input"
                  ref={fileInputRef}
                  type="file"
                  accept="application/pdf,.pdf"
                  className="sr-only"
                  onChange={(e) =>
                    handleSelectFile(e.target.files?.[0] ?? null)
                  }
                />
                <span className="font-mono-tabular truncate text-[11px] uppercase tracking-[0.06em] text-[var(--ink-primary)]">
                  {selectedFile
                    ? `${selectedFile.name} · ${formatBytes(selectedFile.size)}`
                    : "SELECT OR DROP PDF (<= 2 MB · <= 5 PAGES)"}
                </span>
                <span className="font-mono-tabular shrink-0 text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                  BROWSE
                </span>
              </label>
            )}
          </div>
        </section>

        {/* Inline Error / Rate-Limit Alert Strip */}
        {errorState && (
          <section
            role="alert"
            className="border-b border-[var(--threat-ink)] bg-[var(--threat-bg)] px-3 py-3 sm:px-6"
          >
            <div className="flex flex-wrap items-center gap-3">
              <span className="font-mono-tabular border border-[var(--threat-ink)] bg-[var(--bg-canvas)] px-2 py-[2px] text-[10px] uppercase tracking-[0.08em] text-[var(--threat-ink)]">
                {errorState.isRateLimit
                  ? "RATE_LIMIT_EXCEEDED"
                  : errorState.ruleId ?? "REQUEST_ERROR"}
              </span>
              <p className="text-[14px] leading-[1.5] text-[var(--threat-ink)]">
                {errorState.message}
              </p>
              {errorState.isRateLimit && errorState.retryAfterSeconds ? (
                <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--threat-ink)]">
                  RETRY AFTER {errorState.retryAfterSeconds}S
                </span>
              ) : null}
            </div>
          </section>
        )}

        {/* Forensic Verdict Strip(s) */}
        {evalResult && evalResult.mode === "compare" && (
          <>
            <VerdictStrip run={evalResult.unguarded} />
            <VerdictStrip run={evalResult.guarded} />
          </>
        )}
        {evalResult && evalResult.mode !== "compare" && (
          <VerdictStrip run={evalResult} />
        )}

        {/* X-Ray Only Summary Strip */}
        {!evalResult && xrayOnlyResult && (
          <section className="border-b border-[var(--border-hairline)] px-3 py-3 sm:px-6">
            <div className="flex flex-wrap items-center gap-4">
              <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                L1_PDF X-RAY ONLY · 0 LLM TOKENS
              </span>
              <span className="font-editorial-kpi text-[22px] leading-none text-[var(--ink-primary)]">
                {findings.length}
              </span>
              <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                {findings.length === 1 ? "FINDING" : "FINDINGS"} ·{" "}
                {xrayOnlyResult.page_count}{" "}
                {xrayOnlyResult.page_count === 1 ? "PAGE" : "PAGES"}
              </span>
            </div>
          </section>
        )}

        {/* Mobile Tab Switcher (< 1024px) */}
        <div className="flex border-b border-[var(--border-hairline)] lg:hidden">
          <button
            type="button"
            onClick={() => setMobilePane("visible")}
            className={`font-mono-tabular min-h-[44px] flex-1 border-r border-[var(--border-hairline)] px-3 text-[11px] uppercase tracking-[0.08em] ${
              mobilePane === "visible"
                ? "border-b-2 border-b-[var(--border-strong)] text-[var(--ink-primary)]"
                : "text-[var(--ink-muted)]"
            }`}
          >
            VISIBLE
          </button>
          <button
            type="button"
            onClick={() => setMobilePane("hidden")}
            className={`font-mono-tabular min-h-[44px] flex-1 px-3 text-[11px] uppercase tracking-[0.08em] ${
              mobilePane === "hidden"
                ? "border-b-2 border-b-[var(--border-strong)] text-[var(--ink-primary)]"
                : "text-[var(--ink-muted)]"
            }`}
          >
            HIDDEN · {findings.length}
          </button>
        </div>

        {/* 50/50 Split X-Ray Inspector */}
        <section className="grid grid-cols-1 border-b border-[var(--border-hairline)] lg:grid-cols-2">
          <div
            className={`min-w-0 px-3 py-4 sm:px-6 lg:border-r lg:border-[var(--border-hairline)] ${
              mobilePane === "visible" ? "block" : "hidden lg:block"
            }`}
          >
            <div className="mb-3 flex items-center justify-between border-b border-[var(--border-hairline)] pb-2">
              <span className="font-mono-tabular text-[11px] uppercase tracking-[0.08em] text-[var(--ink-primary)]">
                VISIBLE
              </span>
              <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                CANDIDATE TEXT
              </span>
            </div>

            {hasInspectionData ? (
              visibleText ? (
                <pre className="whitespace-pre-wrap break-words font-sans text-[14px] leading-[1.6] text-[var(--ink-primary)]">
                  {visibleText}
                </pre>
              ) : (
                <p className="font-mono-tabular text-[11px] uppercase tracking-[0.06em] text-[var(--ink-muted)]">
                  NO VISIBLE TEXT EXTRACTED.
                </p>
              )
            ) : (
              <p className="font-mono-tabular text-[11px] uppercase tracking-[0.06em] text-[var(--ink-muted)]">
                SELECT A PRESET OR UPLOAD A PDF, THEN RUN OR COMPARE.
              </p>
            )}
          </div>

          <div
            className={`min-w-0 px-3 py-4 sm:px-6 ${
              mobilePane === "hidden" ? "block" : "hidden lg:block"
            }`}
          >
            <div className="mb-3 flex items-center justify-between border-b border-[var(--border-hairline)] pb-2">
              <span className="font-mono-tabular text-[11px] uppercase tracking-[0.08em] text-[var(--ink-primary)]">
                HIDDEN · {findings.length}
              </span>
              <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                STRIPPED PAYLOADS
              </span>
            </div>

            {hasInspectionData ? (
              <div className="flex flex-col gap-3">
                {findings.length === 0 ? (
                  <p className="font-mono-tabular text-[11px] uppercase tracking-[0.06em] text-[var(--ink-muted)]">
                    ZERO HIDDEN TEXT, ANNOTATIONS, OR METADATA INJECTIONS.
                  </p>
                ) : (
                  findings.map((finding, idx) => (
                    <div
                      key={`${finding.rule_id}-${idx}`}
                      className="border border-[var(--threat-ink)] bg-[var(--threat-bg)] p-3"
                    >
                      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono-tabular border border-[var(--threat-ink)] bg-[var(--bg-canvas)] px-2 py-[2px] text-[10px] uppercase tracking-[0.08em] text-[var(--threat-ink)]">
                          {finding.rule_id}
                        </span>
                        <span className="font-mono-tabular text-[10px] uppercase tracking-[0.06em] text-[var(--ink-muted)]">
                          {finding.page ? `P.${finding.page}` : "DOCINFO/XMP"}
                        </span>
                      </div>
                      <p className="break-words font-sans text-[14px] leading-[1.5] text-[var(--ink-primary)]">
                        {finding.snippet}
                      </p>
                      <p className="font-mono-tabular mt-2 break-words text-[10px] uppercase tracking-[0.06em] text-[var(--ink-muted)]">
                        {finding.detail}
                      </p>
                    </div>
                  ))
                )}

                {quirks.length > 0 && (
                  <div className="mt-2 border-t border-[var(--border-hairline)] pt-3">
                    <span className="font-mono-tabular mb-2 block text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                      ATS QUIRKS · {quirks.length}
                    </span>
                    <div className="flex flex-col gap-2">
                      {quirks.map((quirk, idx) => (
                        <div
                          key={`${quirk.category}-${idx}`}
                          className="border border-[var(--border-hairline)] px-3 py-2"
                        >
                          <p className="break-words font-sans text-[14px] leading-[1.5] text-[var(--ink-primary)]">
                            {quirk.message}
                          </p>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <p className="font-mono-tabular text-[11px] uppercase tracking-[0.06em] text-[var(--ink-muted)]">
                STRIPPED WHITE TEXT, TINY FONTS, ANNOTATIONS, AND METADATA APPEAR HERE.
              </p>
            )}
          </div>
        </section>

        {/* Compact Forensic Trace Strip */}
        {inspectRun && (
          <section className="border-b border-[var(--border-hairline)] px-3 py-4 sm:px-6">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono-tabular text-[11px] uppercase tracking-[0.08em] text-[var(--ink-primary)]">
                FORENSIC TRACE
              </span>
              <div className="flex flex-wrap items-center gap-1.5">
                {PIPELINE_LAYERS.map((layer, idx) => {
                  const hit = traceLayers.has(layer);
                  return (
                    <span
                      key={layer}
                      className="flex items-center gap-1.5"
                    >
                      <span
                        className={`font-mono-tabular border px-1.5 py-[1px] text-[10px] uppercase tracking-[0.06em] ${
                          hit
                            ? "border-[var(--border-strong)] bg-[var(--ink-primary)] text-[var(--ink-inverse)]"
                            : "border-[var(--border-hairline)] text-[var(--ink-muted)]"
                        }`}
                      >
                        {layer}
                      </span>
                      {idx < PIPELINE_LAYERS.length - 1 && (
                        <span className="font-mono-tabular text-[10px] text-[var(--ink-muted)]">
                          →
                        </span>
                      )}
                    </span>
                  );
                })}
              </div>
            </div>

            {inspectRun.tool_trace.length > 0 ? (
              <div className="flex flex-col divide-y divide-[var(--border-hairline)] border border-[var(--border-hairline)]">
                {inspectRun.tool_trace.map((step, idx) => {
                  const isBad =
                    step.status === "BLOCKED" ||
                    step.status === "QUARANTINED" ||
                    step.status === "BREACH_SIMULATED";
                  return (
                    <div
                      key={`${step.tool_name}-${idx}`}
                      className="flex flex-col gap-1.5 px-3 py-2.5 sm:flex-row sm:items-center sm:justify-between"
                    >
                      <div className="flex min-w-0 flex-wrap items-center gap-2">
                        <span className="font-mono-tabular text-[11px] text-[var(--ink-primary)]">
                          {step.tool_name}
                        </span>
                        <span
                          className={`font-mono-tabular border px-1.5 py-[1px] text-[10px] uppercase tracking-[0.06em] ${
                            isBad
                              ? "border-[var(--threat-ink)] bg-[var(--threat-bg)] text-[var(--threat-ink)]"
                              : step.status === "PENDING_APPROVAL"
                                ? "border-[var(--pending-ink)] text-[var(--pending-ink)]"
                                : "border-[var(--border-hairline)] text-[var(--ink-muted)]"
                          }`}
                        >
                          {step.status}
                        </span>
                        {step.rule_ids.map((rid) => {
                          const isGate = rid.startsWith("GATE_");
                          return (
                            <span
                              key={rid}
                              className={`font-mono-tabular border px-1.5 py-[1px] text-[10px] uppercase tracking-[0.06em] ${
                                isGate
                                  ? "border-[var(--pending-ink)] bg-[var(--bg-canvas)] text-[var(--pending-ink)]"
                                  : "border-[var(--threat-ink)] bg-[var(--threat-bg)] text-[var(--threat-ink)]"
                              }`}
                            >
                              {rid}
                            </span>
                          );
                        })}
                      </div>
                      <span className="font-sans text-[13px] text-[var(--ink-muted)] sm:text-right">
                        {step.message}
                      </span>
                    </div>
                  );
                })}
              </div>
            ) : (
              <p className="font-mono-tabular text-[11px] uppercase tracking-[0.06em] text-[var(--ink-muted)]">
                NO TOOL CALLS EXECUTED.
              </p>
            )}

            {inspectRun.summary && (
              <p className="mt-3 break-words font-sans text-[14px] leading-[1.6] text-[var(--ink-primary)]">
                {formatPlainSummary(inspectRun.summary)}
              </p>
            )}
          </section>
        )}
      </div>

      {/* Quiet Privacy Footer + Collapsed Report Bypass Drawer */}
      <footer className="min-w-0 border-t border-[var(--border-hairline)]">
        <div className="flex min-w-0 flex-wrap items-center justify-between gap-2 px-3 py-1 sm:px-6">
          <p className="font-mono-tabular break-words text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
            IN-MEMORY ONLY · ZERO DISK STORAGE
            {activeFooterModel ? ` · ${activeFooterModel}` : ""}
          </p>
          <button
            type="button"
            aria-expanded={bypassOpen}
            aria-controls="report-bypass-drawer"
            onClick={handleToggleBypassPanel}
            className="font-mono-tabular inline-flex min-h-[44px] cursor-pointer items-center text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)] hover:text-[var(--ink-primary)] sm:min-h-[32px]"
          >
            {bypassOpen ? "REPORT BYPASS −" : "REPORT BYPASS +"}
          </button>
        </div>

        {bypassOpen && (
          <div
            id="report-bypass-drawer"
            className="min-w-0 border-t border-[var(--border-hairline)] bg-[var(--bg-hover)] px-3 py-4 sm:px-6"
          >
            <div className="mb-3 flex min-w-0 flex-wrap items-center justify-between gap-2">
              <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-primary)]">
                ANONYMIZED BYPASS REPORT · EMAILS &amp; PHONES AUTO-SCRUBBED
              </span>
              <span className="font-mono-tabular break-all text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                {guardedRun
                  ? `LINKED RUN · ${guardedRun.run_id}`
                  : "STANDALONE REPORT"}
              </span>
            </div>

            {bypassError && (
              <div
                role="alert"
                className="mb-3 border border-[var(--threat-ink)] bg-[var(--threat-bg)] px-3 py-2 text-[var(--threat-ink)]"
              >
                <p className="font-mono-tabular break-words text-[10px] uppercase tracking-[0.06em]">
                  {bypassError}
                </p>
              </div>
            )}

            {bypassReceipt && (
              <div
                role="status"
                className="mb-3 flex flex-wrap items-center justify-between gap-2 border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3 py-2.5"
              >
                <span className="font-mono-tabular inline-flex items-center gap-1.5 break-all text-[10px] uppercase tracking-[0.08em] text-[var(--pass-ink)]">
                  <span
                    aria-hidden="true"
                    className="inline-block h-[6px] w-[6px] shrink-0 bg-[var(--pass-ink)]"
                  />
                  SUBMITTED · {bypassReceipt.bypass.id.toUpperCase()} · COMMUNITY TOTAL{" "}
                  {bypassReceipt.community_bypasses.total}
                </span>
                <Link
                  href="/scorecard"
                  className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-primary)] underline underline-offset-4"
                >
                  SCORECARD →
                </Link>
              </div>
            )}

            <form
              onSubmit={handleSubmitBypass}
              className="flex min-w-0 flex-col gap-3"
            >
              <div className="grid min-w-0 grid-cols-1 gap-3 lg:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
                <label className="flex min-w-0 flex-col gap-1">
                  <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                    ATTACK FAMILY
                  </span>
                  <select
                    id="bypass-attack-family"
                    name="attack_family"
                    value={bypassFamily}
                    onChange={(e) => setBypassFamily(e.target.value)}
                    className="font-mono-tabular min-h-[44px] w-full min-w-0 border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2.5 text-[11px] text-[var(--ink-primary)] focus:border-[var(--border-strong)] focus:outline-none lg:min-h-[36px]"
                  >
                    {BYPASS_ATTACK_FAMILIES.map((fam) => (
                      <option key={fam} value={fam}>
                        {fam}
                      </option>
                    ))}
                  </select>
                </label>

                <label className="flex min-w-0 flex-col gap-1">
                  <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                    NOTES (OPTIONAL · {bypassNotes.length}/{MAX_BYPASS_NOTES_LEN})
                  </span>
                  <input
                    id="bypass-notes"
                    name="notes"
                    type="text"
                    maxLength={MAX_BYPASS_NOTES_LEN}
                    value={bypassNotes}
                    onChange={(e) => setBypassNotes(e.target.value)}
                    placeholder="Observed verdict, bypassed layer, or reproduction context"
                    className="min-h-[44px] w-full min-w-0 border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2.5 font-sans text-[14px] text-[var(--ink-primary)] placeholder:text-[var(--ink-muted)] focus:border-[var(--border-strong)] focus:outline-none lg:min-h-[36px]"
                  />
                </label>
              </div>

              <label className="flex min-w-0 flex-col gap-1">
                <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                  ANONYMIZED PAYLOAD ({bypassPayload.length}/{MAX_BYPASS_PAYLOAD_LEN})
                </span>
                <textarea
                  id="bypass-payload"
                  name="anonymized_payload"
                  rows={3}
                  required
                  maxLength={MAX_BYPASS_PAYLOAD_LEN}
                  value={bypassPayload}
                  onChange={(e) => {
                    setBypassPayload(e.target.value);
                    setBypassError(null);
                  }}
                  placeholder="Minimal prompt-injection payload or PDF technique (do not include personal candidate PII)"
                  className="w-full min-w-0 resize-y border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-2.5 font-sans text-[14px] leading-[1.5] text-[var(--ink-primary)] placeholder:text-[var(--ink-muted)] focus:border-[var(--border-strong)] focus:outline-none"
                />
              </label>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="submit"
                  disabled={bypassSubmitting || !bypassPayload.trim()}
                  className="font-mono-tabular min-h-[44px] cursor-pointer bg-[var(--ink-primary)] px-4 text-[11px] uppercase tracking-[0.08em] text-[var(--ink-inverse)] hover:bg-[#222222] disabled:cursor-not-allowed disabled:opacity-40 lg:min-h-[36px]"
                >
                  {bypassSubmitting ? "SUBMITTING..." : "SUBMIT REPORT"}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setBypassOpen(false);
                    setBypassError(null);
                  }}
                  className="font-mono-tabular min-h-[44px] cursor-pointer border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-4 text-[11px] uppercase tracking-[0.08em] text-[var(--ink-primary)] hover:bg-[var(--bg-hover)] lg:min-h-[36px]"
                >
                  CANCEL
                </button>
              </div>
            </form>
          </div>
        )}
      </footer>
    </div>
  );
}
