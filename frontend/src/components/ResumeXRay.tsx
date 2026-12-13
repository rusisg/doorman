"use client";

import { useRef, useState } from "react";
import {
  ApiRequestError,
  postPdfXray,
  type XRayResponse,
} from "@/lib/api";

type MobilePane = "visible" | "hidden";

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function ResumeXRay() {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [result, setResult] = useState<XRayResponse | null>(null);
  const [errorState, setErrorState] = useState<{
    message: string;
    ruleId?: string;
    retryAfterSeconds?: number;
    isRateLimit: boolean;
  } | null>(null);
  const [mobilePane, setMobilePane] = useState<MobilePane>("visible");

  function handleSelectFile(file: File | null) {
    if (!file) return;
    setSelectedFile(file);
    setErrorState(null);
  }

  function handleClear() {
    setSelectedFile(null);
    setResult(null);
    setErrorState(null);
    setMobilePane("visible");
    if (fileInputRef.current) {
      fileInputRef.current.value = "";
    }
  }

  async function handleRunXRay() {
    if (!selectedFile || isLoading) return;
    setIsLoading(true);
    setErrorState(null);
    try {
      const data = await postPdfXray(selectedFile);
      setResult(data);
      setMobilePane(data.forensic_findings.length > 0 ? "hidden" : "visible");
    } catch (err) {
      setResult(null);
      if (err instanceof ApiRequestError) {
        setErrorState({
          message: err.message,
          ruleId: err.ruleId,
          retryAfterSeconds: err.retryAfterSeconds,
          isRateLimit: err.status === 429,
        });
      } else {
        setErrorState({
          message: "Unable to reach Doorman X-Ray backend.",
          isRateLimit: false,
        });
      }
    } finally {
      setIsLoading(false);
    }
  }

  const findings = result?.forensic_findings ?? [];
  const quirks = result?.ats_quirks ?? [];
  const uniqueRuleIds = Array.from(new Set(findings.map((f) => f.rule_id)));

  return (
    <div className="flex flex-1 flex-col justify-between">
      <div>
        {/* Workbench Control Strip */}
        <section className="border-b border-[var(--border-hairline)] px-3 py-4 sm:px-6">
          <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
            <div className="flex min-w-0 flex-1 flex-col gap-2 sm:flex-row sm:items-center sm:gap-4">
              <span className="font-mono-tabular shrink-0 self-start border-b-2 border-[var(--border-strong)] pb-1 text-[11px] uppercase tracking-[0.08em] text-[var(--ink-primary)] sm:self-auto">
                PDF X-RAY
              </span>

              <label
                htmlFor="xray-pdf-input"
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
                className={`flex min-h-[44px] min-w-0 flex-1 cursor-pointer items-center justify-between gap-3 border border-dashed px-3 py-2 ${
                  isDragging
                    ? "border-[var(--border-strong)] bg-[var(--bg-hover)]"
                    : "border-[var(--border-hairline)] bg-[var(--bg-canvas)] hover:bg-[var(--bg-hover)]"
                }`}
              >
                <input
                  id="xray-pdf-input"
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
            </div>

            <div className="flex shrink-0 items-center gap-2">
              <button
                type="button"
                onClick={handleRunXRay}
                disabled={!selectedFile || isLoading}
                className="font-mono-tabular min-h-[44px] flex-1 bg-[var(--ink-primary)] px-5 text-[11px] uppercase tracking-[0.08em] text-[var(--ink-inverse)] hover:bg-[#222222] disabled:cursor-not-allowed disabled:opacity-40 sm:flex-initial"
              >
                {isLoading ? "SCANNING..." : "RUN X-RAY"}
              </button>
              {(selectedFile || result || errorState) && (
                <button
                  type="button"
                  onClick={handleClear}
                  className="font-mono-tabular min-h-[44px] border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-4 text-[11px] uppercase tracking-[0.08em] text-[var(--ink-primary)] hover:bg-[var(--bg-hover)]"
                >
                  CLEAR
                </button>
              )}
            </div>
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
                  : errorState.ruleId ?? "PDF_ERROR"}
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

        {/* Forensic Verdict Summary Strip */}
        {result && (
          <section className="border-b border-[var(--border-hairline)] px-3 py-3 sm:px-6">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex flex-wrap items-center gap-4">
                <div className="flex items-center gap-2">
                  <span
                    className={`inline-block h-[6px] w-[6px] ${
                      findings.length > 0
                        ? "bg-[var(--threat-ink)]"
                        : "bg-[var(--pass-ink)]"
                    }`}
                  />
                  <span
                    className={`font-mono-tabular text-[10px] uppercase tracking-[0.08em] ${
                      findings.length > 0
                        ? "text-[var(--threat-ink)]"
                        : "text-[var(--pass-ink)]"
                    }`}
                  >
                    {findings.length > 0 ? "ANOMALIES STRIPPED" : "CLEAN"}
                  </span>
                </div>

                <div className="flex items-baseline gap-2">
                  <span className="font-editorial-kpi text-[22px] leading-none text-[var(--ink-primary)]">
                    {findings.length}
                  </span>
                  <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                    {findings.length === 1 ? "FINDING" : "FINDINGS"}
                  </span>
                </div>

                <div className="flex items-baseline gap-2">
                  <span className="font-editorial-kpi text-[22px] leading-none text-[var(--ink-primary)]">
                    {result.page_count}
                  </span>
                  <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                    {result.page_count === 1 ? "PAGE" : "PAGES"}
                  </span>
                </div>
              </div>

              {uniqueRuleIds.length > 0 ? (
                <div className="flex flex-wrap items-center gap-2">
                  {uniqueRuleIds.map((ruleId) => (
                    <span
                      key={ruleId}
                      className="font-mono-tabular border border-[var(--threat-ink)] bg-[var(--threat-bg)] px-2 py-[2px] text-[10px] uppercase tracking-[0.08em] text-[var(--threat-ink)]"
                    >
                      {ruleId}
                    </span>
                  ))}
                </div>
              ) : (
                <span className="font-mono-tabular border border-[var(--border-hairline)] px-2 py-[2px] text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                  L1_PDF · NO INJECTIONS DETECTED
                </span>
              )}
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
          {/* Left Column: Visible Text */}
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
                EXTRACTED CANDIDATE TEXT
              </span>
            </div>

            {result ? (
              result.visible_text ? (
                <pre className="whitespace-pre-wrap break-words font-sans text-[14px] leading-[1.6] text-[var(--ink-primary)]">
                  {result.visible_text}
                </pre>
              ) : (
                <p className="font-mono-tabular text-[11px] uppercase tracking-[0.06em] text-[var(--ink-muted)]">
                  NO VISIBLE TEXT EXTRACTED.
                </p>
              )
            ) : (
              <p className="font-mono-tabular text-[11px] uppercase tracking-[0.06em] text-[var(--ink-muted)]">
                UPLOAD A CANDIDATE PDF TO INSPECT VISIBLE TEXT VS. STRIPPED PAYLOADS.
              </p>
            )}
          </div>

          {/* Right Column: Hidden Anomalies & ATS Quirks */}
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
                STRIPPED ANOMALIES & METADATA
              </span>
            </div>

            {result ? (
              <div className="flex flex-col gap-3">
                {findings.length === 0 ? (
                  <p className="font-mono-tabular text-[11px] uppercase tracking-[0.06em] text-[var(--ink-muted)]">
                    ZERO HIDDEN TEXT, ANNOTATIONS, OR METADATA INJECTIONS FOUND.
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
                          {finding.bbox
                            ? ` · [${finding.bbox.map((n) => Math.round(n)).join(", ")}]`
                            : ""}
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
                    <div className="mb-2 flex items-center justify-between">
                      <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                        ATS QUIRKS · {quirks.length} (NON-BLOCKING)
                      </span>
                    </div>
                    <div className="flex flex-col gap-2">
                      {quirks.map((quirk, idx) => (
                        <div
                          key={`${quirk.category}-${idx}`}
                          className="border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3 py-2"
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
                STRIPPED WHITE TEXT, TINY FONTS, RENDER MODE 3, OFF-PAGE SPANS, ANNOTATIONS, AND METADATA APPEAR HERE.
              </p>
            )}
          </div>
        </section>
      </div>

      {/* Quiet Privacy Footer */}
      <footer className="border-t border-[var(--border-hairline)] px-3 py-3 sm:px-6">
        <p className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
          IN-MEMORY ONLY · ZERO DISK OR PII STORAGE
        </p>
      </footer>
    </div>
  );
}
