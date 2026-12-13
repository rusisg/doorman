export default function ApprovalsPage() {
  return (
    <div className="flex flex-1 flex-col">
      <section className="grid grid-cols-1 border-b border-[var(--border-hairline)] lg:grid-cols-2">
        <div className="border-b border-[var(--border-hairline)] px-3 py-4 sm:px-6 lg:border-b-0 lg:border-r">
          <div className="font-mono-tabular text-[11px] uppercase tracking-[0.08em] text-[var(--ink-primary)]">
            PENDING · 0
          </div>
        </div>
        <div className="px-3 py-4 sm:px-6">
          <div className="font-mono-tabular text-[11px] uppercase tracking-[0.08em] text-[var(--ink-primary)]">
            OUTBOX · NO SMTP
          </div>
        </div>
      </section>

      <section className="border-b border-[var(--border-hairline)] px-3 py-4 sm:px-6">
        <div className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
          ATS STATUS LEDGER
        </div>
      </section>
    </div>
  );
}
