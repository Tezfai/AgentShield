"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  Bot,
  ClipboardCheck,
  FileCode2,
  ScrollText,
  Shield,
  Wrench,
} from "lucide-react";

const NAV_ITEMS = [
  { href: "/", label: "Overview", icon: Activity },
  { href: "/approvals", label: "Approval Queue", icon: ClipboardCheck },
  { href: "/agents", label: "Agents & Keys", icon: Bot },
  { href: "/tools", label: "Tool Registry", icon: Wrench },
  { href: "/policies", label: "Policies & Simulator", icon: FileCode2 },
  { href: "/audit", label: "Audit History", icon: ScrollText },
] as const;

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();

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

        <nav className="flex-1 px-3 py-4 space-y-1" aria-label="Primary navigation">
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
            <span>Phase</span>
            <span className="font-mono text-slate-300">5 / HITL</span>
          </div>
        </div>
      </aside>

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-14 bg-white border-b border-slate-200 px-6 flex items-center justify-between">
          <div className="text-xs font-mono text-slate-500 uppercase tracking-wider">
            Deterministic Mediation &bull; Zero-Trust Agent Governance
          </div>
          <div className="text-xs text-slate-500">
            Control Plane API via Server Proxy
          </div>
        </header>
        <main className="flex-1 p-6 max-w-[1400px] w-full mx-auto">{children}</main>
      </div>
    </div>
  );
}
