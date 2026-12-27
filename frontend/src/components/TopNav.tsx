"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";

const API_BASE =
  process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000";

interface ApprovalsCountResponse {
  pending_count?: number;
}

export function TopNav() {
  const pathname = usePathname();
  const [pendingCount, setPendingCount] = useState<number>(0);

  useEffect(() => {
    const controller = new AbortController();

    async function fetchPendingCount() {
      try {
        const res = await fetch(`${API_BASE}/api/approvals?status=PENDING`, {
          signal: controller.signal,
          cache: "no-store",
        });
        if (!res.ok) return;
        const data = (await res.json()) as ApprovalsCountResponse;
        if (typeof data.pending_count === "number") {
          setPendingCount(data.pending_count);
        }
      } catch {
        // Silent fallback on abort or offline backend during shell render.
      }
    }

    fetchPendingCount();
    const handleRefresh = () => {
      fetchPendingCount();
    };
    window.addEventListener("doorman:approvals-updated", handleRefresh);
    return () => {
      controller.abort();
      window.removeEventListener("doorman:approvals-updated", handleRefresh);
    };
  }, [pathname]);

  const navItems = [
    { href: "/", label: "SANDBOX" },
    {
      href: "/approvals",
      label: pendingCount > 0 ? `APPROVALS (${pendingCount})` : "APPROVALS",
    },
    { href: "/scorecard", label: "SCORECARD" },
  ];

  return (
    <header className="w-full border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)]">
      <div className="mx-auto flex h-[56px] w-full max-w-[1280px] items-center justify-between px-3 sm:px-6">
        <Link
          href="/"
          aria-label="DOORMAN home"
          className="flex min-h-[44px] shrink-0 items-center"
        >
          <img
            src="/doorman-logo.png"
            alt="DOORMAN"
            className="block h-[15px] w-auto md:h-[18px]"
          />
        </Link>

        <nav
          aria-label="Primary"
          className="flex h-[56px] items-center gap-3 sm:gap-6"
        >
          {navItems.map((item) => {
            const isActive =
              item.href === "/"
                ? pathname === "/"
                : pathname.startsWith(item.href);

            return (
              <Link
                key={item.href}
                href={item.href}
                className={`font-mono-tabular flex h-[56px] min-h-[44px] items-center whitespace-nowrap border-b-2 text-[10px] uppercase tracking-[0.06em] transition-none sm:text-[11px] sm:tracking-[0.08em] ${
                  isActive
                    ? "border-[var(--border-strong)] text-[var(--ink-primary)]"
                    : "border-transparent text-[var(--ink-muted)] hover:text-[var(--ink-primary)]"
                }`}
              >
                {item.label}
              </Link>
            );
          })}
        </nav>
      </div>
    </header>
  );
}
