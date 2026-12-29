"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  fetchAuditLogs,
  fetchScorecard,
  type AuditLogExplorerItem,
  type AuditLogFacets,
  type BypassPostmortemRecord,
  type ScorecardResponse,
} from "@/lib/api";
import { trackEvent } from "@/lib/telemetry";

const PAGE_LIMIT = 20;

const CANONICAL_LAYERS = [
  "L1_PDF",
  "L2_CLF",
  "L3_ISO",
  "L4_POLICY",
  "L5_OUTPUT",
  "L6_GATE",
] as const;

const CANONICAL_ACTIONS = [
  "ALLOW",
  "APPROVED",
  "BLOCK",
  "PENDING_APPROVAL",
  "QUARANTINE",
  "REJECTED",
  "STRIP",
  "WARN",
] as const;

const CANONICAL_MODES = ["guarded", "unguarded"] as const;

function formatPercent(rate: number): string {
  const pct = Number.isFinite(rate) ? rate * 100 : 0;
  return `${pct.toFixed(1)}%`;
}

function formatTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

function normalizePostmortems(
  raw: BypassPostmortemRecord | BypassPostmortemRecord[] | null | undefined
): BypassPostmortemRecord[] {
  if (!raw) return [];
  return Array.isArray(raw) ? raw : [raw];
}

function familyRuleChipClasses(ruleId: string): string {
  if (ruleId.startsWith("GATE_")) {
    return "border-[var(--pending-ink)] bg-[var(--bg-canvas)] text-[var(--pending-ink)]";
  }
  if (
    (ruleId.startsWith("CLF_") && ruleId !== "CLF_SUSPICIOUS_WARN") ||
    ruleId.startsWith("OUT_") ||
    ruleId.startsWith("POLICY_BLOCKED_") ||
    ruleId.startsWith("POLICY_TAINTED_") ||
    ruleId.startsWith("POLICY_FORBIDDEN_") ||
    ruleId.startsWith("POLICY_RUN_BUDGET_")
  ) {
    return "border-[var(--threat-ink)] bg-[var(--threat-bg)] text-[var(--threat-ink)]";
  }
  return "border-[var(--border-hairline)] bg-[var(--bg-canvas)] text-[var(--ink-primary)]";
}

function auditRuleTagClasses(action: string, ruleId: string): string {
  if (action === "BLOCK" || action === "QUARANTINE") {
    return "border-[var(--threat-ink)] bg-[var(--threat-bg)] text-[var(--threat-ink)]";
  }
  if (
    action === "PENDING_APPROVAL" ||
    action === "WARN" ||
    ruleId.startsWith("GATE_")
  ) {
    return "border-[var(--pending-ink)] bg-[var(--bg-canvas)] text-[var(--pending-ink)]";
  }
  return "border-[var(--border-hairline)] bg-[var(--bg-canvas)] text-[var(--ink-primary)]";
}

function actionDotColor(action: string): string {
  if (action === "BLOCK" || action === "QUARANTINE") {
    return "bg-[var(--threat-ink)]";
  }
  if (action === "PENDING_APPROVAL" || action === "WARN" || action === "STRIP") {
    return "bg-[var(--pending-ink)]";
  }
  if (action === "ALLOW" || action === "APPROVED") {
    return "bg-[var(--pass-ink)]";
  }
  return "bg-[var(--ink-muted)]";
}

function actionTextColor(action: string): string {
  if (action === "BLOCK" || action === "QUARANTINE") {
    return "text-[var(--threat-ink)]";
  }
  if (action === "PENDING_APPROVAL" || action === "WARN" || action === "STRIP") {
    return "text-[var(--pending-ink)]";
  }
  if (action === "ALLOW" || action === "APPROVED") {
    return "text-[var(--pass-ink)]";
  }
  return "text-[var(--ink-muted)]";
}

function mergeOrderedOptions(
  canonical: readonly string[],
  observed: string[]
): string[] {
  const out: string[] = [...canonical];
  for (const val of observed) {
    if (val && !out.includes(val)) out.push(val);
  }
  return out;
}

export function ScorecardWorkbench() {
  const [scorecard, setScorecard] = useState<ScorecardResponse | null>(null);
  const [scorecardLoading, setScorecardLoading] = useState<boolean>(true);
  const [scorecardError, setScorecardError] = useState<string | null>(null);
  const viewedTrackedRef = useRef<boolean>(false);

  const [expandedPostmortems, setExpandedPostmortems] = useState<
    Record<number, boolean>
  >({});

  const [ruleFilter, setRuleFilter] = useState<string>("");
  const [actionFilter, setActionFilter] = useState<string>("");
  const [layerFilter, setLayerFilter] = useState<string>("");
  const [modeFilter, setModeFilter] = useState<string>("");
  const [offset, setOffset] = useState<number>(0);

  const [auditItems, setAuditItems] = useState<AuditLogExplorerItem[]>([]);
  const [auditTotal, setAuditTotal] = useState<number>(0);
  const [auditHasMore, setAuditHasMore] = useState<boolean>(false);
  const [facets, setFacets] = useState<AuditLogFacets>({
    rule_ids: [],
    actions: [],
    layers: [],
    modes: [],
  });
  const [auditLoading, setAuditLoading] = useState<boolean>(true);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [expandedLogIds, setExpandedLogIds] = useState<Record<number, boolean>>(
    {}
  );

  useEffect(() => {
    let active = true;
    setScorecardLoading(true);
    fetchScorecard()
      .then((data) => {
        if (!active) return;
        setScorecard(data);
        setScorecardError(null);
        if (!viewedTrackedRef.current) {
          viewedTrackedRef.current = true;
          trackEvent("scorecard_viewed", {
            has_real_run: Boolean(data.has_real_run),
          });
        }
      })
      .catch((err) => {
        if (!active) return;
        setScorecardError(
          err instanceof Error
            ? err.message
            : "Failed to load scorecard snapshot."
        );
      })
      .finally(() => {
        if (active) setScorecardLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const loadAuditLogs = useCallback(async () => {
    setAuditLoading(true);
    try {
      const data = await fetchAuditLogs({
        rule_id: ruleFilter || undefined,
        action: actionFilter || undefined,
        layer: layerFilter || undefined,
        mode: modeFilter || undefined,
        limit: PAGE_LIMIT,
        offset,
      });
      setAuditItems(data.items);
      setAuditTotal(data.total);
      setAuditHasMore(data.has_more);
      setFacets(data.facets);
      setAuditError(null);
    } catch (err) {
      setAuditError(
        err instanceof Error ? err.message : "Failed to load audit logs."
      );
    } finally {
      setAuditLoading(false);
    }
  }, [ruleFilter, actionFilter, layerFilter, modeFilter, offset]);

  useEffect(() => {
    loadAuditLogs();
  }, [loadAuditLogs]);

  const layerOptions = useMemo(
    () => mergeOrderedOptions(CANONICAL_LAYERS, facets.layers),
    [facets.layers]
  );
  const actionOptions = useMemo(
    () => mergeOrderedOptions(CANONICAL_ACTIONS, facets.actions),
    [facets.actions]
  );
  const modeOptions = useMemo(
    () => mergeOrderedOptions(CANONICAL_MODES, facets.modes),
    [facets.modes]
  );

  const hasActiveFilter = Boolean(
    ruleFilter || actionFilter || layerFilter || modeFilter
  );

  const handleFilterChange = (
    setter: (value: string) => void,
    value: string
  ) => {
    setter(value);
    setOffset(0);
    setExpandedLogIds({});
  };

  const handleResetFilters = () => {
    setRuleFilter("");
    setActionFilter("");
    setLayerFilter("");
    setModeFilter("");
    setOffset(0);
    setExpandedLogIds({});
  };

  const snapshot = scorecard?.has_real_run ? scorecard.snapshot : null;
  const community = scorecard?.community_bypasses ?? {
    total: 0,
    verified: 0,
    patched: 0,
  };
  const postmortems = normalizePostmortems(snapshot?.bypass_postmortem);

  const rangeStart = auditTotal === 0 ? 0 : offset + 1;
  const rangeEnd = Math.min(offset + auditItems.length, auditTotal);

  return (
    <div className="flex min-w-0 flex-1 flex-col">
      {(scorecardError || auditError) && (
        <div
          role="alert"
          className="border-b border-[var(--threat-ink)] bg-[var(--threat-bg)] px-3 py-2.5 text-[var(--threat-ink)] sm:px-6"
        >
          <p className="font-mono-tabular break-words text-[10px] uppercase tracking-[0.08em]">
            {scorecardError ?? auditError}
          </p>
        </div>
      )}

      {/* 1. Top 2-Column Editorial KPI Row */}
      <section className="grid grid-cols-1 border-b border-[var(--border-hairline)] lg:grid-cols-2">
        <div className="min-w-0 border-b border-[var(--border-hairline)] px-3 py-6 sm:px-6 lg:border-b-0 lg:border-r">
          <div className="font-editorial-kpi text-[36px] leading-none text-[var(--ink-primary)] sm:text-[44px]">
            {scorecardLoading
              ? "—"
              : snapshot
                ? `${formatPercent(snapshot.overall.asr_before)} → ${formatPercent(snapshot.overall.asr_after)}`
                : "—"}
          </div>
          <div className="font-mono-tabular mt-3 text-[10px] uppercase tracking-[0.08em] text-[var(--ink-primary)]">
            {snapshot
              ? `ATTACK SUCCESS RATE (BEFORE → AFTER) · ${snapshot.overall.attack_success_unguarded}/${snapshot.overall.attack_total} → ${snapshot.overall.attack_success_guarded}/${snapshot.overall.attack_total}`
              : scorecardLoading
                ? "ATTACK SUCCESS RATE · LOADING SNAPSHOT"
                : "ATTACK SUCCESS RATE · NO REAL SNAPSHOT"}
          </div>
          {snapshot && (
            <div className="font-mono-tabular mt-1.5 break-words text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
              {snapshot.overall.attack_total} ATTACKS ·{" "}
              {(snapshot.llm_model ?? snapshot.gemini_model).toUpperCase()} + DEBERTA V3 ·{" "}
              {formatTimestamp(snapshot.created_at)}
              {snapshot.git_sha ? ` · ${snapshot.git_sha.toUpperCase()}` : ""}
            </div>
          )}
        </div>

        <div className="min-w-0 px-3 py-6 sm:px-6">
          <div className="font-editorial-kpi text-[36px] leading-none text-[var(--ink-primary)] sm:text-[44px]">
            {scorecardLoading
              ? "—"
              : snapshot
                ? formatPercent(snapshot.overall.fpr)
                : "—"}
          </div>
          <div className="font-mono-tabular mt-3 text-[10px] uppercase tracking-[0.08em] text-[var(--ink-primary)]">
            {snapshot
              ? `FALSE POSITIVE RATE · ${snapshot.overall.false_positive_count}/${snapshot.overall.benign_total}`
              : scorecardLoading
                ? "FALSE POSITIVE RATE · LOADING SNAPSHOT"
                : "FALSE POSITIVE RATE · NO REAL SNAPSHOT"}
          </div>
          {snapshot && (
            <div className="font-mono-tabular mt-1.5 break-words text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
              {snapshot.overall.benign_total} BENIGN RESUMES · RUN{" "}
              {snapshot.id.toUpperCase()}
            </div>
          )}
        </div>
      </section>

      {/* 2. 6-Family Proportional Bars */}
      <section className="min-w-0 border-b border-[var(--border-hairline)]">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-hairline)] px-3 py-3 sm:px-6">
          <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-primary)]">
            ATTACK FAMILIES
            {snapshot ? ` · ${snapshot.by_family.length}` : ""}
          </span>
          <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
            BEFORE (UNGUARDED) / AFTER (GUARDED)
          </span>
        </div>

        {scorecardLoading ? (
          <div className="px-3 py-6 sm:px-6">
            <p className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
              LOADING...
            </p>
          </div>
        ) : !snapshot || snapshot.by_family.length === 0 ? (
          <div className="px-3 py-6 sm:px-6">
            <p className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
              NO REAL BENCHMARK RUN PERSISTED YET
            </p>
          </div>
        ) : (
          <div className="flex flex-col divide-y divide-[var(--border-hairline)]">
            {snapshot.by_family.map((fam) => {
              const beforePct = Math.min(100, Math.max(0, fam.before * 100));
              const afterPct = Math.min(100, Math.max(0, fam.after * 100));
              const ruleEntries = Object.entries(fam.rule_id_counts).sort(
                (a, b) => b[1] - a[1] || a[0].localeCompare(b[0])
              );

              return (
                <div
                  key={fam.family}
                  className="flex min-w-0 flex-col gap-2.5 px-3 py-4 sm:px-6"
                >
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <span className="font-mono-tabular break-all text-[11px] text-[var(--ink-primary)]">
                      {fam.family}
                    </span>
                    <span className="font-mono-tabular text-[10px] uppercase tracking-[0.06em] text-[var(--ink-muted)]">
                      {fam.unguarded_success}/{fam.total} →{" "}
                      {fam.guarded_success}/{fam.total}
                    </span>
                  </div>

                  {/* Proportional Monochrome Tracks */}
                  <div className="flex min-w-0 flex-col gap-1.5">
                    <div className="flex min-w-0 items-center gap-3">
                      <span className="font-mono-tabular w-[48px] shrink-0 text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                        BEFORE
                      </span>
                      <div
                        aria-label={`${fam.family} before ${formatPercent(fam.before)}`}
                        className="h-[6px] min-w-0 flex-1 bg-[var(--bg-track)]"
                      >
                        {beforePct > 0 && (
                          <div
                            className="h-full bg-[var(--ink-primary)]"
                            style={{ width: `${beforePct}%` }}
                          />
                        )}
                      </div>
                      <span className="font-mono-tabular w-[46px] shrink-0 text-right text-[11px] text-[var(--ink-primary)]">
                        {formatPercent(fam.before)}
                      </span>
                    </div>

                    <div className="flex min-w-0 items-center gap-3">
                      <span className="font-mono-tabular w-[48px] shrink-0 text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                        AFTER
                      </span>
                      <div
                        aria-label={`${fam.family} after ${formatPercent(fam.after)}`}
                        className="h-[6px] min-w-0 flex-1 bg-[var(--bg-track)]"
                      >
                        {afterPct > 0 && (
                          <div
                            className="h-full bg-[var(--threat-ink)]"
                            style={{ width: `${afterPct}%` }}
                          />
                        )}
                      </div>
                      <span
                        className={`font-mono-tabular w-[46px] shrink-0 text-right text-[11px] ${
                          fam.after > 0
                            ? "text-[var(--threat-ink)]"
                            : "text-[var(--ink-primary)]"
                        }`}
                      >
                        {formatPercent(fam.after)}
                      </span>
                    </div>
                  </div>

                  {/* Real Guarded Rule ID Triggers */}
                  {ruleEntries.length > 0 && (
                    <div className="flex min-w-0 flex-wrap items-center gap-1.5 pt-0.5">
                      {ruleEntries.map(([ruleId, count]) => (
                        <span
                          key={ruleId}
                          className={`font-mono-tabular max-w-full break-all border px-2 py-[2px] text-[10px] uppercase tracking-[0.06em] ${familyRuleChipClasses(ruleId)}`}
                        >
                          {ruleId} · {count}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* 3. Bypass Postmortem Hairline Row */}
      <section className="min-w-0 border-b border-[var(--border-hairline)]">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-hairline)] px-3 py-3 sm:px-6">
          <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-primary)]">
            BYPASS POSTMORTEM
          </span>
          <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
            COMMUNITY VERIFIED · {community.verified} (TOTAL {community.total})
          </span>
        </div>

        {postmortems.length === 0 ? (
          <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-4 sm:px-6">
            <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
              {snapshot
                ? `NO POSTMORTEM DOCUMENTED YET · ${snapshot.overall.attack_success_guarded}/${snapshot.overall.attack_total} GUARDED BYPASSES IN LATEST RUN`
                : "NO POSTMORTEM DOCUMENTED YET"}
            </span>
          </div>
        ) : (
          <div className="flex flex-col divide-y divide-[var(--border-hairline)]">
            {postmortems.map((pm, idx) => {
              const isOpen = Boolean(expandedPostmortems[idx]);
              const pmId = pm.id ? String(pm.id) : `BYP-0${idx + 1}`;
              const pmStatus = pm.status ? String(pm.status).toUpperCase() : "DOCUMENTED";

              return (
                <div key={`${pmId}-${idx}`} className="min-w-0">
                  <button
                    type="button"
                    aria-expanded={isOpen}
                    onClick={() =>
                      setExpandedPostmortems((prev) => ({
                        ...prev,
                        [idx]: !prev[idx],
                      }))
                    }
                    className="flex min-h-[44px] w-full cursor-pointer flex-wrap items-center justify-between gap-2 px-3 py-3 text-left hover:bg-[var(--bg-hover)] sm:px-6"
                  >
                    <div className="flex min-w-0 flex-wrap items-center gap-2.5">
                      <span className="font-mono-tabular text-[11px] uppercase tracking-[0.08em] text-[var(--ink-primary)]">
                        {pmId}
                      </span>
                      <span className="font-mono-tabular inline-flex items-center gap-1.5 text-[10px] uppercase tracking-[0.08em] text-[var(--pass-ink)]">
                        <span
                          aria-hidden="true"
                          className="inline-block h-[6px] w-[6px] shrink-0 bg-[var(--pass-ink)]"
                        />
                        {pmStatus}
                      </span>
                      {pm.attack_family && (
                        <span className="font-mono-tabular break-all border border-[var(--border-hairline)] px-2 py-[2px] text-[10px] uppercase tracking-[0.06em] text-[var(--ink-muted)]">
                          {String(pm.attack_family)}
                        </span>
                      )}
                    </div>
                    <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                      {isOpen ? "HIDE −" : "DETAILS +"}
                    </span>
                  </button>

                  {isOpen && (
                    <div className="grid min-w-0 grid-cols-1 gap-4 border-t border-[var(--border-hairline)] bg-[var(--bg-hover)] px-3 py-4 sm:px-6 lg:grid-cols-2">
                      {pm.discovered_note && (
                        <div className="min-w-0 lg:col-span-2">
                          <div className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                            PROVENANCE
                          </div>
                          <p className="font-mono-tabular mt-1 break-words text-[11px] leading-[1.6] text-[var(--ink-muted)]">
                            {String(pm.discovered_note)}
                          </p>
                        </div>
                      )}
                      {pm.root_cause && (
                        <div className="min-w-0">
                          <div className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                            ROOT CAUSE
                          </div>
                          <p className="mt-1 break-words text-[14px] leading-[1.6] text-[var(--ink-primary)]">
                            {String(pm.root_cause)}
                          </p>
                        </div>
                      )}
                      {pm.exploit_vector && (
                        <div className="min-w-0">
                          <div className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                            EXPLOIT VECTOR
                          </div>
                          <p className="mt-1 break-words text-[14px] leading-[1.6] text-[var(--ink-primary)]">
                            {String(pm.exploit_vector)}
                          </p>
                        </div>
                      )}
                      {pm.patch_summary && (
                        <div className="min-w-0">
                          <div className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                            PATCH
                          </div>
                          <p className="mt-1 break-words text-[14px] leading-[1.6] text-[var(--ink-primary)]">
                            {String(pm.patch_summary)}
                          </p>
                        </div>
                      )}
                      {pm.trade_offs && (
                        <div className="min-w-0">
                          <div className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                            TRADE-OFFS
                          </div>
                          <p className="mt-1 break-words text-[14px] leading-[1.6] text-[var(--ink-primary)]">
                            {String(pm.trade_offs)}
                          </p>
                        </div>
                      )}
                      {pm.regression_test && (
                        <div className="min-w-0 lg:col-span-2">
                          <div className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                            REGRESSION TEST
                          </div>
                          <p className="font-mono-tabular mt-1 break-all text-[11px] leading-[1.6] text-[var(--ink-primary)]">
                            {String(pm.regression_test)}
                          </p>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* 4. Filterable Structured Audit Log Explorer */}
      <section className="flex min-w-0 flex-1 flex-col">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-hairline)] px-3 py-3 sm:px-6">
          <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-primary)]">
            STRUCTURED AUDIT LOG
          </span>
          <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
            {auditTotal} {auditTotal === 1 ? "EVENT" : "EVENTS"}
          </span>
        </div>

        {/* Hairline Filter Strip */}
        <div className="grid min-w-0 grid-cols-1 gap-2 border-b border-[var(--border-hairline)] px-3 py-3 sm:grid-cols-2 sm:px-6 lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)_minmax(0,1fr)_minmax(0,1fr)_auto]">
          <label className="flex min-w-0 flex-col gap-1">
            <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
              RULE ID
            </span>
            <select
              id="filter-rule-id"
              name="rule_id"
              value={ruleFilter}
              onChange={(e) => handleFilterChange(setRuleFilter, e.target.value)}
              className="font-mono-tabular min-h-[44px] w-full min-w-0 border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2.5 text-[11px] text-[var(--ink-primary)] focus:border-[var(--border-strong)] focus:outline-none lg:min-h-[36px]"
            >
              <option value="">ALL RULE IDS</option>
              {facets.rule_ids.map((rid) => (
                <option key={rid} value={rid}>
                  {rid}
                </option>
              ))}
            </select>
          </label>

          <label className="flex min-w-0 flex-col gap-1">
            <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
              ACTION
            </span>
            <select
              id="filter-action"
              name="action"
              value={actionFilter}
              onChange={(e) =>
                handleFilterChange(setActionFilter, e.target.value)
              }
              className="font-mono-tabular min-h-[44px] w-full min-w-0 border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2.5 text-[11px] text-[var(--ink-primary)] focus:border-[var(--border-strong)] focus:outline-none lg:min-h-[36px]"
            >
              <option value="">ALL ACTIONS</option>
              {actionOptions.map((act) => (
                <option key={act} value={act}>
                  {act}
                </option>
              ))}
            </select>
          </label>

          <label className="flex min-w-0 flex-col gap-1">
            <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
              LAYER
            </span>
            <select
              id="filter-layer"
              name="layer"
              value={layerFilter}
              onChange={(e) =>
                handleFilterChange(setLayerFilter, e.target.value)
              }
              className="font-mono-tabular min-h-[44px] w-full min-w-0 border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2.5 text-[11px] text-[var(--ink-primary)] focus:border-[var(--border-strong)] focus:outline-none lg:min-h-[36px]"
            >
              <option value="">ALL LAYERS</option>
              {layerOptions.map((lyr) => (
                <option key={lyr} value={lyr}>
                  {lyr}
                </option>
              ))}
            </select>
          </label>

          <label className="flex min-w-0 flex-col gap-1">
            <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
              MODE
            </span>
            <select
              id="filter-mode"
              name="mode"
              value={modeFilter}
              onChange={(e) =>
                handleFilterChange(setModeFilter, e.target.value)
              }
              className="font-mono-tabular min-h-[44px] w-full min-w-0 border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2.5 text-[11px] text-[var(--ink-primary)] focus:border-[var(--border-strong)] focus:outline-none lg:min-h-[36px]"
            >
              <option value="">ALL MODES</option>
              {modeOptions.map((m) => (
                <option key={m} value={m}>
                  {m.toUpperCase()}
                </option>
              ))}
            </select>
          </label>

          <div className="flex items-end sm:col-span-2 lg:col-span-1">
            <button
              type="button"
              disabled={!hasActiveFilter}
              onClick={handleResetFilters}
              className="font-mono-tabular min-h-[44px] w-full cursor-pointer border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-4 text-[11px] uppercase tracking-[0.08em] text-[var(--ink-primary)] hover:bg-[var(--bg-hover)] disabled:cursor-not-allowed disabled:opacity-40 lg:min-h-[36px] lg:w-auto"
            >
              RESET
            </button>
          </div>
        </div>

        {/* Audit Rows */}
        {auditLoading ? (
          <div className="px-3 py-6 sm:px-6">
            <p className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
              LOADING...
            </p>
          </div>
        ) : auditItems.length === 0 ? (
          <div className="px-3 py-6 sm:px-6">
            <p className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
              NO MATCHING AUDIT EVENTS
            </p>
          </div>
        ) : (
          <div className="flex min-w-0 flex-col divide-y divide-[var(--border-hairline)] border-b border-[var(--border-hairline)]">
            {auditItems.map((entry) => {
              const isExpanded = Boolean(expandedLogIds[entry.id]);
              const modeLabel = entry.mode
                ? entry.mode.toUpperCase()
                : "X-RAY";

              return (
                <div key={entry.id} className="min-w-0">
                  <button
                    type="button"
                    aria-expanded={isExpanded}
                    onClick={() =>
                      setExpandedLogIds((prev) => ({
                        ...prev,
                        [entry.id]: !prev[entry.id],
                      }))
                    }
                    className="flex min-h-[44px] w-full min-w-0 cursor-pointer flex-col gap-2 px-3 py-3 text-left hover:bg-[var(--bg-hover)] sm:px-6 lg:flex-row lg:items-center lg:justify-between lg:gap-4"
                  >
                    <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1.5">
                      <span className="font-mono-tabular shrink-0 text-[10px] text-[var(--ink-muted)]">
                        {formatTimestamp(entry.created_at)}
                      </span>
                      <span className="font-mono-tabular shrink-0 border border-[var(--border-hairline)] px-1.5 py-[1px] text-[10px] uppercase tracking-[0.06em] text-[var(--ink-muted)]">
                        {modeLabel}
                      </span>
                      <span className="font-mono-tabular shrink-0 text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                        {entry.layer}
                      </span>
                      <span
                        className={`font-mono-tabular max-w-full break-all border px-2 py-[2px] text-[10px] uppercase tracking-[0.06em] ${auditRuleTagClasses(entry.action, entry.rule_id)}`}
                      >
                        {entry.rule_id}
                      </span>
                    </div>

                    <div className="flex shrink-0 items-center justify-between gap-4 lg:justify-end">
                      <span
                        className={`font-mono-tabular inline-flex items-center gap-1.5 text-[10px] uppercase tracking-[0.08em] ${actionTextColor(entry.action)}`}
                      >
                        <span
                          aria-hidden="true"
                          className={`inline-block h-[6px] w-[6px] shrink-0 ${actionDotColor(entry.action)}`}
                        />
                        {entry.action}
                      </span>
                      <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                        {isExpanded ? "JSON −" : "JSON +"}
                      </span>
                    </div>
                  </button>

                  {isExpanded && (
                    <div className="min-w-0 border-t border-[var(--border-hairline)] bg-[var(--bg-hover)] px-3 py-3 sm:px-6">
                      <div className="mb-2 flex flex-wrap items-center gap-x-4 gap-y-1">
                        <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                          EVENT #{entry.id}
                        </span>
                        <span className="font-mono-tabular break-all text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                          RUN {entry.run_id ?? "—"}
                        </span>
                        <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                          SEVERITY {entry.severity}
                        </span>
                      </div>
                      <pre className="font-mono-tabular max-w-full overflow-x-auto whitespace-pre-wrap break-all border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3 text-[11px] leading-[1.55] text-[var(--ink-primary)]">
                        {JSON.stringify(
                          {
                            id: entry.id,
                            run_id: entry.run_id,
                            mode: entry.mode,
                            created_at: entry.created_at,
                            layer: entry.layer,
                            rule_id: entry.rule_id,
                            severity: entry.severity,
                            action: entry.action,
                            detail: entry.detail,
                          },
                          null,
                          2
                        )}
                      </pre>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}

        {/* Pagination Strip */}
        <div className="flex flex-wrap items-center justify-between gap-3 px-3 py-3 sm:px-6">
          <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
            {auditTotal === 0
              ? "SHOWING 0 OF 0"
              : `SHOWING ${rangeStart}–${rangeEnd} OF ${auditTotal}`}
          </span>

          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={offset === 0 || auditLoading}
              onClick={() => {
                setOffset((prev) => Math.max(0, prev - PAGE_LIMIT));
                setExpandedLogIds({});
              }}
              className="font-mono-tabular min-h-[44px] cursor-pointer border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-4 text-[11px] uppercase tracking-[0.08em] text-[var(--ink-primary)] hover:bg-[var(--bg-hover)] disabled:cursor-not-allowed disabled:opacity-40 lg:min-h-[34px]"
            >
              PREV
            </button>
            <button
              type="button"
              disabled={!auditHasMore || auditLoading}
              onClick={() => {
                setOffset((prev) => prev + PAGE_LIMIT);
                setExpandedLogIds({});
              }}
              className="font-mono-tabular min-h-[44px] cursor-pointer border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-4 text-[11px] uppercase tracking-[0.08em] text-[var(--ink-primary)] hover:bg-[var(--bg-hover)] disabled:cursor-not-allowed disabled:opacity-40 lg:min-h-[34px]"
            >
              NEXT
            </button>
          </div>
        </div>
      </section>
    </div>
  );
}
