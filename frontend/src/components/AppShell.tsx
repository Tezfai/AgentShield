"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import {
  Activity,
  BarChart3,
  Bot,
  ClipboardCheck,
  FileCode2,
  LogIn,
  LogOut,
  Radio,
  ScrollText,
  Settings,
  Shield,
  ShieldAlert,
  Wrench,
} from "lucide-react";
import { controlPlaneApi } from "@/lib/api";
import type { AdminPrincipalRecord } from "@/lib/types";

const NAV_ITEMS = [
  { href: "/", label: "Overview", icon: Activity },
  { href: "/activity", label: "Live Activity", icon: Radio },
  { href: "/approvals", label: "Approval Queue", icon: ClipboardCheck },
  { href: "/incidents", label: "Security Incidents", icon: ShieldAlert },
  { href: "/agents", label: "Agents & Keys", icon: Bot },
  { href: "/tools", label: "Tool Registry", icon: Wrench },
  { href: "/policies", label: "Policies & Simulator", icon: FileCode2 },
  { href: "/audit", label: "Audit History", icon: ScrollText },
  { href: "/benchmarks", label: "Benchmarks", icon: BarChart3 },
  { href: "/settings", label: "System Config", icon: Settings },
] as const;

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const [principal, setPrincipal] = useState<AdminPrincipalRecord | null>(null);

  useEffect(() => {
    let cancelled = false;
    void controlPlaneApi
      .getSession()
      .then((res) => {
        if (!cancelled) {
          setPrincipal(res.authenticated ? res.principal : null);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setPrincipal(null);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [pathname]);

  async function handleLogout() {
    await controlPlaneApi.logout();
    setPrincipal(null);
    router.push("/login");
  }

  return (
    <div className="min-h-screen flex bg-[#f6f7f9] text-slate-900">
      <aside className="w-60 shrink-0 bg-[#0f172a] text-slate-200 border-r border-slate-800 flex flex-col">
        <div className="h-14 px-5 border-b border-slate-800 flex items-center gap-2.5">
          <Shield className="w-5 h-5 text-teal-400 shrink-0" />
          <div className="leading-tight">
            <div className="text-sm font-semibold tracking-tight text-white">AgentShield</div>
            <div className="text-[11px] text-slate-400">Security Control Plane</div>
          </div>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto" aria-label="Primary navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active =
              item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
            return (
              <Link
                key={item.href}
                href={item.href}
                id={`nav-${item.label.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`}
                className={`flex items-center gap-2.5 px-3 py-2 rounded-md text-sm font-medium transition-colors ${
                  active
                    ? "bg-slate-800 text-white"
                    : "text-slate-300 hover:bg-slate-800/60 hover:text-white"
                }`}
              >
                <Icon className={`w-4 h-4 shrink-0 ${active ? "text-teal-400" : "text-slate-400"}`} />
                <span>{item.label}</span>
              </Link>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800 text-xs text-slate-400 space-y-1">
          <div className="flex items-center justify-between">
            <span>Enforcement</span>
            <span className="font-mono text-teal-400">FAIL-CLOSED</span>
          </div>
          <div className="flex items-center justify-between">
            <span>Console</span>
            <span className="font-mono text-slate-300">Phase 6 / Full</span>
          </div>
        </div>
      </aside>

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-14 bg-white border-b border-slate-200 px-6 flex items-center justify-between gap-4">
          <div className="text-xs font-mono text-slate-500 uppercase tracking-wider truncate">
            Deterministic Mediation &bull; Zero-Trust Agent Governance
          </div>
          <div className="flex items-center gap-3 text-xs shrink-0">
            {principal ? (
              <>
                <span className="font-mono text-slate-700 hidden sm:inline">
                  {principal.email}
                </span>
                <span className="px-2 py-0.5 rounded bg-slate-100 border border-slate-200 font-mono text-[11px] uppercase text-slate-700">
                  {principal.role}
                </span>
                {principal.auth_method === "local_jwt" ? (
                  <button
                    type="button"
                    onClick={() => void handleLogout()}
                    className="inline-flex items-center gap-1 text-slate-600 hover:text-slate-900 font-medium"
                  >
                    <LogOut className="w-3.5 h-3.5" />
                    Sign out
                  </button>
                ) : (
                  <Link
                    href="/login"
                    className="inline-flex items-center gap-1 text-teal-700 hover:text-teal-900 font-medium"
                  >
                    <LogIn className="w-3.5 h-3.5" />
                    Operator Login
                  </Link>
                )}
              </>
            ) : (
              <Link
                href="/login"
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-300 text-slate-700 hover:bg-slate-50 font-medium"
              >
                <LogIn className="w-3.5 h-3.5" />
                Sign In
              </Link>
            )}
          </div>
        </header>
        <main className="flex-1 p-6 max-w-[1400px] w-full mx-auto">{children}</main>
      </div>
    </div>
  );
}
