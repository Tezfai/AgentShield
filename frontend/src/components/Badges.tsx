import React from "react";

export function DecisionBadge({ value }: { value: string }) {
  const upper = value.toUpperCase();
  let classes = "bg-slate-100 text-slate-700 border-slate-200";
  if (
    upper === "ALLOW" ||
    upper === "OK" ||
    upper === "ACTIVE" ||
    upper === "VALID" ||
    upper === "EXECUTED" ||
    upper === "APPROVED"
  ) {
    classes = "bg-emerald-50 text-emerald-800 border-emerald-200";
  } else if (
    upper === "DENY" ||
    upper === "REVOKED" ||
    upper === "UNAVAILABLE" ||
    upper === "DEGRADED" ||
    upper === "CRITICAL" ||
    upper === "REJECTED" ||
    upper === "FAILED"
  ) {
    classes = "bg-red-50 text-red-800 border-red-200";
  } else if (
    upper === "REQUIRE_APPROVAL" ||
    upper === "PENDING" ||
    upper === "EXECUTING" ||
    upper === "EXPIRED" ||
    upper === "DRAFT" ||
    upper === "HIGH" ||
    upper === "DESTRUCTIVE"
  ) {
    classes = "bg-amber-50 text-amber-800 border-amber-200";
  }

  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono font-medium border ${classes}`}
    >
      {upper}
    </span>
  );
}

export function formatTimestamp(iso: string | null): string {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}
