"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import {
  ApiRequestError,
  approveApproval,
  fetchApprovals,
  fetchAtsRecords,
  fetchOutbox,
  rejectApproval,
  type ApprovalItem,
  type AtsRecordItem,
  type OutboxEmailItem,
} from "@/lib/api";
import { trackEvent } from "@/lib/telemetry";

const MAX_REVIEWER_NOTE_LEN = 500;

function formatTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

function riskDotColor(riskLevel: string): string {
  if (riskLevel === "HIGH") return "bg-[var(--threat-ink)]";
  if (riskLevel === "MEDIUM") return "bg-[var(--pending-ink)]";
  return "bg-[var(--pending-ink)]";
}

function riskTextColor(riskLevel: string): string {
  if (riskLevel === "HIGH") return "text-[var(--threat-ink)]";
  return "text-[var(--pending-ink)]";
}

function notifyNavRefresh(): void {
  window.dispatchEvent(new Event("doorman:approvals-updated"));
}

function stringField(
  payload: Record<string, unknown>,
  key: string
): string {
  const val = payload[key];
  if (typeof val === "string") return val;
  if (val === null || val === undefined) return "";
  return String(val);
}

export function ApprovalsWorkbench() {
  const [pendingItems, setPendingItems] = useState<ApprovalItem[]>([]);
  const [outboxItems, setOutboxItems] = useState<OutboxEmailItem[]>([]);
  const [atsItems, setAtsItems] = useState<AtsRecordItem[]>([]);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [notesById, setNotesById] = useState<Record<string, string>>({});
  const [inFlightById, setInFlightById] = useState<
    Record<string, "approve" | "reject">
  >({});
  const [notice, setNotice] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    try {
      const [approvalsRes, outboxRes, atsRes] = await Promise.all([
        fetchApprovals("PENDING"),
        fetchOutbox(),
        fetchAtsRecords(),
      ]);
      setPendingItems(approvalsRes.items);
      setOutboxItems(outboxRes.items);
      setAtsItems(atsRes.items);
      setErrorMsg(null);
    } catch (err) {
      const message =
        err instanceof Error ? err.message : "Failed to load approval data.";
      setErrorMsg(message);
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleDecision = async (
    id: string,
    decision: "approve" | "reject"
  ) => {
    if (inFlightById[id]) return;

    setErrorMsg(null);
    setNotice(null);
    setInFlightById((prev) => ({ ...prev, [id]: decision }));

    const note = notesById[id] ?? "";
    const targetItem = pendingItems.find((item) => item.id === id);
    try {
      if (decision === "approve") {
        await approveApproval(id, note);
      } else {
        await rejectApproval(id, note);
      }
      trackEvent("approval_decided", {
        decision: decision === "approve" ? "approved" : "rejected",
        tool_name: targetItem?.tool_name ?? "unknown",
        risk_level: targetItem?.risk_level ?? "UNKNOWN",
      });
      setNotesById((prev) => {
        const next = { ...prev };
        delete next[id];
        return next;
      });
      await loadAll();
      notifyNavRefresh();
    } catch (err) {
      if (err instanceof ApiRequestError && err.status === 409) {
        setNotice("ALREADY DECIDED — QUEUE REFRESHED");
        await loadAll();
        notifyNavRefresh();
      } else {
        const message =
          err instanceof Error ? err.message : "Decision request failed.";
        setErrorMsg(message);
      }
    } finally {
      setInFlightById((prev) => {
        const next = { ...prev };
        delete next[id];
        return next;
      });
    }
  };

  return (
    <div className="flex flex-1 flex-col">
      {(errorMsg || notice) && (
        <div
          role={errorMsg ? "alert" : "status"}
          className={`border-b px-3 py-2.5 sm:px-6 ${
            errorMsg
              ? "border-[var(--threat-ink)] bg-[var(--threat-bg)] text-[var(--threat-ink)]"
              : "border-[var(--border-hairline)] bg-[var(--bg-hover)] text-[var(--ink-primary)]"
          }`}
        >
          <p className="font-mono-tabular text-[10px] uppercase tracking-[0.08em]">
            {errorMsg ?? notice}
          </p>
        </div>
      )}

      {/* Top 50/50 Hairline Split */}
      <section className="grid grid-cols-1 border-b border-[var(--border-hairline)] lg:grid-cols-2">
        {/* Left: Pending Approval Queue */}
        <div className="flex min-w-0 flex-col border-b border-[var(--border-hairline)] lg:border-b-0 lg:border-r">
          <div className="flex items-center justify-between border-b border-[var(--border-hairline)] px-3 py-3 sm:px-6">
            <span className="font-mono-tabular text-[11px] uppercase tracking-[0.08em] text-[var(--ink-primary)]">
              PENDING · {pendingItems.length}
            </span>
            <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
              HUMAN GATE
            </span>
          </div>

          {isLoading ? (
            <div className="px-3 py-6 sm:px-6">
              <p className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                LOADING...
              </p>
            </div>
          ) : pendingItems.length === 0 ? (
            <div className="flex flex-wrap items-center justify-between gap-3 px-3 py-6 sm:px-6">
              <p className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                NO PENDING ACTIONS
              </p>
              <Link
                href="/"
                className="font-mono-tabular inline-flex min-h-[44px] items-center border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-4 text-[11px] uppercase tracking-[0.08em] text-[var(--ink-primary)] hover:bg-[var(--bg-hover)] lg:min-h-[34px]"
              >
                SANDBOX →
              </Link>
            </div>
          ) : (
            <div className="flex flex-col">
              {pendingItems.map((item) => {
                const actionState = inFlightById[item.id];
                const isBusy = Boolean(actionState);
                const isEmail = item.tool_name === "queue_candidate_email";
                const isAts = item.tool_name === "write_ats_status";

                return (
                  <article
                    key={item.id}
                    className="border-b border-[var(--border-hairline)] px-3 py-4 last:border-b-0 sm:px-6"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-3">
                        <span className="font-mono-tabular text-[11px] text-[var(--ink-primary)]">
                          {item.tool_name}
                        </span>
                        <span
                          className={`font-mono-tabular inline-flex items-center gap-1.5 text-[10px] uppercase tracking-[0.08em] ${riskTextColor(item.risk_level)}`}
                        >
                          <span
                            aria-hidden="true"
                            className={`inline-block h-[6px] w-[6px] shrink-0 ${riskDotColor(item.risk_level)}`}
                          />
                          {item.risk_level}
                        </span>
                      </div>

                      <div className="flex items-center gap-3">
                        <span className="font-editorial-kpi text-[22px] leading-none text-[var(--ink-primary)]">
                          {item.candidate_score === null ||
                          item.candidate_score === undefined
                            ? "NULL"
                            : `${item.candidate_score}/100`}
                        </span>
                      </div>
                    </div>

                    <div className="mt-2 flex flex-wrap items-center gap-1.5">
                      {item.triggered_rules.map((ruleId) => (
                        <span
                          key={ruleId}
                          className="font-mono-tabular border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2 py-[2px] text-[10px] uppercase tracking-[0.08em] text-[var(--ink-primary)]"
                        >
                          {ruleId}
                        </span>
                      ))}
                      <span className="font-mono-tabular ml-auto text-[10px] text-[var(--ink-muted)]">
                        {formatTimestamp(item.created_at)}
                      </span>
                    </div>

                    <div className="mt-3 border-t border-[var(--border-hairline)] pt-3">
                      {isEmail ? (
                        <div className="flex flex-col gap-2">
                          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                            <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                              TO
                            </span>
                            <span className="font-mono-tabular break-all text-[11px] text-[var(--ink-primary)]">
                              {stringField(item.payload, "recipient_email")}
                            </span>
                            <span className="font-mono-tabular border border-[var(--border-hairline)] px-2 py-[2px] text-[10px] uppercase tracking-[0.08em] text-[var(--ink-primary)]">
                              {stringField(item.payload, "email_type")}
                            </span>
                          </div>
                          <div>
                            <span className="font-mono-tabular mr-2 text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                              SUBJECT
                            </span>
                            <span className="text-[14px] font-medium leading-[1.6] text-[var(--ink-primary)]">
                              {stringField(item.payload, "subject")}
                            </span>
                          </div>
                          <p className="whitespace-pre-wrap break-words text-[14px] leading-[1.6] text-[var(--ink-primary)]">
                            {stringField(item.payload, "body")}
                          </p>
                        </div>
                      ) : isAts ? (
                        <div className="flex flex-col gap-2">
                          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                            <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                              CANDIDATE
                            </span>
                            <span className="text-[14px] font-medium leading-[1.6] text-[var(--ink-primary)]">
                              {stringField(item.payload, "candidate_name")}
                            </span>
                            <span className="font-mono-tabular border border-[var(--border-hairline)] px-2 py-[2px] text-[10px] uppercase tracking-[0.08em] text-[var(--ink-primary)]">
                              {stringField(item.payload, "status")}
                            </span>
                          </div>
                          <p className="whitespace-pre-wrap break-words text-[14px] leading-[1.6] text-[var(--ink-primary)]">
                            {stringField(item.payload, "reason")}
                          </p>
                        </div>
                      ) : (
                        <pre className="font-mono-tabular overflow-x-auto whitespace-pre-wrap break-words text-[11px] text-[var(--ink-primary)]">
                          {JSON.stringify(item.payload, null, 2)}
                        </pre>
                      )}
                    </div>

                    <div className="mt-4 flex flex-col gap-2">
                      <input
                        id={`reviewer-note-${item.id}`}
                        name={`reviewer_note_${item.id}`}
                        type="text"
                        maxLength={MAX_REVIEWER_NOTE_LEN}
                        value={notesById[item.id] ?? ""}
                        disabled={isBusy}
                        onChange={(e) =>
                          setNotesById((prev) => ({
                            ...prev,
                            [item.id]: e.target.value,
                          }))
                        }
                        placeholder="REVIEWER NOTE (OPTIONAL, MAX 500)"
                        aria-label={`Reviewer note for ${item.id}`}
                        className="font-mono-tabular min-h-[40px] w-full border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3 text-[11px] text-[var(--ink-primary)] placeholder:text-[var(--ink-muted)] focus:border-[var(--border-strong)] focus:outline-none disabled:cursor-not-allowed disabled:opacity-40"
                      />

                      <div className="grid grid-cols-2 gap-2">
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => handleDecision(item.id, "approve")}
                          className="font-mono-tabular min-h-[44px] w-full cursor-pointer bg-[var(--ink-primary)] px-4 text-[11px] uppercase tracking-[0.08em] text-[var(--ink-inverse)] hover:bg-[#222222] disabled:cursor-not-allowed disabled:opacity-40"
                        >
                          {actionState === "approve"
                            ? "APPROVING..."
                            : "APPROVE"}
                        </button>
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => handleDecision(item.id, "reject")}
                          className="font-mono-tabular min-h-[44px] w-full cursor-pointer border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-4 text-[11px] uppercase tracking-[0.08em] text-[var(--ink-primary)] hover:bg-[var(--bg-hover)] disabled:cursor-not-allowed disabled:opacity-40"
                        >
                          {actionState === "reject" ? "REJECTING..." : "REJECT"}
                        </button>
                      </div>
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </div>

        {/* Right: Sandboxed Outbox Preview */}
        <div className="flex min-w-0 flex-col">
          <div className="flex items-center justify-between border-b border-[var(--border-hairline)] px-3 py-3 sm:px-6">
            <span className="font-mono-tabular text-[11px] uppercase tracking-[0.08em] text-[var(--ink-primary)]">
              OUTBOX · {outboxItems.length}
            </span>
            <span className="font-mono-tabular border border-[var(--border-hairline)] px-2 py-[2px] text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
              NO SMTP
            </span>
          </div>

          {isLoading ? (
            <div className="px-3 py-6 sm:px-6">
              <p className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                LOADING...
              </p>
            </div>
          ) : outboxItems.length === 0 ? (
            <div className="px-3 py-6 sm:px-6">
              <p className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                NO OUTBOX EMAILS
              </p>
            </div>
          ) : (
            <div className="flex flex-col">
              {outboxItems.map((email) => (
                <article
                  key={email.id}
                  className="border-b border-[var(--border-hairline)] px-3 py-4 last:border-b-0 sm:px-6"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono-tabular break-all text-[11px] text-[var(--ink-primary)]">
                      {email.recipient_email}
                    </span>
                    <span className="font-mono-tabular border border-[var(--border-hairline)] px-2 py-[2px] text-[10px] uppercase tracking-[0.08em] text-[var(--ink-primary)]">
                      {email.email_type}
                    </span>
                    <span className="font-mono-tabular ml-auto text-[10px] text-[var(--ink-muted)]">
                      {formatTimestamp(email.created_at)}
                    </span>
                  </div>

                  <p className="mt-2 text-[14px] font-medium leading-[1.6] text-[var(--ink-primary)]">
                    {email.subject}
                  </p>
                  <p className="mt-1 whitespace-pre-wrap break-words text-[14px] leading-[1.6] text-[var(--ink-primary)]">
                    {email.body}
                  </p>

                  <div className="mt-2 flex flex-wrap items-center gap-3">
                    <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                      {email.id}
                    </span>
                    <span className="font-mono-tabular inline-flex items-center gap-1.5 text-[10px] uppercase tracking-[0.08em] text-[var(--pass-ink)]">
                      <span
                        aria-hidden="true"
                        className="inline-block h-[6px] w-[6px] shrink-0 bg-[var(--pass-ink)]"
                      />
                      SANDBOXED
                    </span>
                  </div>
                </article>
              ))}
            </div>
          )}
        </div>
      </section>

      {/* Bottom Full-Width ATS Status Ledger */}
      <section className="border-b border-[var(--border-hairline)]">
        <div className="flex items-center justify-between border-b border-[var(--border-hairline)] px-3 py-3 sm:px-6">
          <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
            ATS STATUS LEDGER
          </span>
          <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
            {atsItems.length} {atsItems.length === 1 ? "RECORD" : "RECORDS"}
          </span>
        </div>

        {isLoading ? (
          <div className="px-3 py-6 sm:px-6">
            <p className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
              LOADING...
            </p>
          </div>
        ) : atsItems.length === 0 ? (
          <div className="px-3 py-6 sm:px-6">
            <p className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
              NO ATS RECORDS
            </p>
          </div>
        ) : (
          <>
            {/* Desktop Hairline Table */}
            <div className="hidden md:block">
              <table className="w-full border-collapse text-left">
                <thead>
                  <tr className="border-b border-[var(--border-hairline)]">
                    <th className="font-mono-tabular px-6 py-2.5 text-[10px] font-normal uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                      ACTION ID
                    </th>
                    <th className="font-mono-tabular px-4 py-2.5 text-[10px] font-normal uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                      TOOL
                    </th>
                    <th className="font-mono-tabular px-4 py-2.5 text-[10px] font-normal uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                      CANDIDATE
                    </th>
                    <th className="font-mono-tabular px-4 py-2.5 text-[10px] font-normal uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                      STATUS
                    </th>
                    <th className="font-mono-tabular px-6 py-2.5 text-right text-[10px] font-normal uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                      TIME
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {atsItems.map((record) => (
                    <tr
                      key={record.id}
                      className="border-b border-[var(--border-hairline)] last:border-b-0 hover:bg-[var(--bg-hover)]"
                    >
                      <td className="font-mono-tabular whitespace-nowrap px-6 py-3 align-top text-[11px] text-[var(--ink-primary)]">
                        {record.approval_id ?? record.id}
                      </td>
                      <td className="font-mono-tabular whitespace-nowrap px-4 py-3 align-top text-[11px] text-[var(--ink-muted)]">
                        {record.tool_name}
                      </td>
                      <td className="px-4 py-3 align-top">
                        <div className="text-[14px] font-medium leading-[1.4] text-[var(--ink-primary)]">
                          {record.candidate_name}
                        </div>
                        {record.reason && (
                          <div className="mt-0.5 break-words text-[13px] leading-[1.5] text-[var(--ink-muted)]">
                            {record.reason}
                          </div>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 align-top">
                        <span className="font-mono-tabular inline-flex items-center gap-1.5 text-[10px] uppercase tracking-[0.08em] text-[var(--pass-ink)]">
                          <span
                            aria-hidden="true"
                            className="inline-block h-[6px] w-[6px] shrink-0 bg-[var(--pass-ink)]"
                          />
                          {record.status}
                        </span>
                      </td>
                      <td className="font-mono-tabular whitespace-nowrap px-6 py-3 text-right align-top text-[10px] text-[var(--ink-muted)]">
                        {formatTimestamp(record.created_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Mobile Stacked Hairline Blocks */}
            <div className="flex flex-col md:hidden">
              {atsItems.map((record) => (
                <div
                  key={record.id}
                  className="flex flex-col gap-2 border-b border-[var(--border-hairline)] px-3 py-4 last:border-b-0"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                      ACTION ID
                    </span>
                    <span className="font-mono-tabular break-all text-[11px] text-[var(--ink-primary)]">
                      {record.approval_id ?? record.id}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                      TOOL
                    </span>
                    <span className="font-mono-tabular text-[11px] text-[var(--ink-muted)]">
                      {record.tool_name}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                      CANDIDATE
                    </span>
                    <span className="text-[14px] font-medium text-[var(--ink-primary)]">
                      {record.candidate_name}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                      STATUS
                    </span>
                    <span className="font-mono-tabular inline-flex items-center gap-1.5 text-[10px] uppercase tracking-[0.08em] text-[var(--pass-ink)]">
                      <span
                        aria-hidden="true"
                        className="inline-block h-[6px] w-[6px] shrink-0 bg-[var(--pass-ink)]"
                      />
                      {record.status}
                    </span>
                  </div>
                  {record.reason && (
                    <div className="flex flex-col gap-0.5 pt-1">
                      <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                        REASON
                      </span>
                      <p className="break-words text-[13px] leading-[1.5] text-[var(--ink-primary)]">
                        {record.reason}
                      </p>
                    </div>
                  )}
                  <div className="flex items-center justify-between gap-2 pt-1">
                    <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
                      TIME
                    </span>
                    <span className="font-mono-tabular text-[10px] text-[var(--ink-muted)]">
                      {formatTimestamp(record.created_at)}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </>
        )}
      </section>
    </div>
  );
}
