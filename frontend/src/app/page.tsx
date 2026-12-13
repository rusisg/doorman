export default function SandboxPage() {
  return (
    <div className="flex flex-1 flex-col justify-between">
      <section className="border-b border-[var(--border-hairline)] px-3 py-4 sm:px-6">
        <div className="flex items-center justify-between gap-4">
          <span className="font-mono-tabular text-[11px] uppercase tracking-[0.08em] text-[var(--ink-primary)]">
            SANDBOX · READY
          </span>
          <span className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
            GUARDRAILS SHELL · F01
          </span>
        </div>
      </section>

      <footer className="border-t border-[var(--border-hairline)] px-3 py-3 sm:px-6">
        <p className="font-mono-tabular text-[10px] uppercase tracking-[0.08em] text-[var(--ink-muted)]">
          IN-MEMORY ONLY · ZERO DISK STORAGE
        </p>
      </footer>
    </div>
  );
}
