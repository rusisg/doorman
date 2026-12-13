export default function ScorecardPage() {
  return (
    <div className="flex flex-1 flex-col">
      <section className="grid grid-cols-1 border-b border-[var(--border-hairline)] lg:grid-cols-2">
        <div className="border-b border-[var(--border-hairline)] px-3 py-6 sm:px-6 lg:border-b-0 lg:border-r">
          <div className="font-editorial-kpi text-4xl leading-none text-[var(--ink-primary)]">
            —
          </div>
          <div className="font-mono-tabular mt-3 text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
            ATTACK SUCCESS RATE · PENDING REAL RUN
          </div>
        </div>
        <div className="px-3 py-6 sm:px-6">
          <div className="font-editorial-kpi text-4xl leading-none text-[var(--ink-primary)]">
            —
          </div>
          <div className="font-mono-tabular mt-3 text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
            FALSE POSITIVE RATE · PENDING REAL RUN
          </div>
        </div>
      </section>

      <section className="border-b border-[var(--border-hairline)] px-3 py-4 sm:px-6">
        <div className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
          STRUCTURED AUDIT LOG
        </div>
      </section>
    </div>
  );
}
