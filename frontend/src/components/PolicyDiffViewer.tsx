"use client";

import { useMemo } from "react";

interface DiffLine {
  type: "context" | "added" | "removed";
  line: string;
}

function computeLineDiff(leftText: string, rightText: string): DiffLine[] {
  const left = leftText.split("\n");
  const right = rightText.split("\n");
  const m = left.length;
  const n = right.length;

  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      if (left[i] === right[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }
  }

  const output: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (left[i] === right[j]) {
      output.push({ type: "context", line: left[i] });
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      output.push({ type: "removed", line: left[i] });
      i += 1;
    } else {
      output.push({ type: "added", line: right[j] });
      j += 1;
    }
  }
  while (i < m) {
    output.push({ type: "removed", line: left[i] });
    i += 1;
  }
  while (j < n) {
    output.push({ type: "added", line: right[j] });
    j += 1;
  }
  return output;
}

export function PolicyDiffViewer({
  baseLabel,
  baseSource,
  compareLabel,
  compareSource,
}: {
  baseLabel: string;
  baseSource: string;
  compareLabel: string;
  compareSource: string;
}) {
  const diffLines = useMemo(
    () => computeLineDiff(baseSource, compareSource),
    [baseSource, compareSource],
  );
  const addedCount = diffLines.filter((d) => d.type === "added").length;
  const removedCount = diffLines.filter((d) => d.type === "removed").length;

  return (
    <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
      <div className="px-4 py-2.5 bg-slate-50 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
        <span className="text-slate-800 font-semibold">
          Diff: {baseLabel} &rarr; {compareLabel}
        </span>
        <div className="flex items-center gap-3">
          <span className="text-emerald-700">+{addedCount} added</span>
          <span className="text-red-700">-{removedCount} removed</span>
        </div>
      </div>
      <div className="bg-slate-950 text-slate-100 font-mono text-xs overflow-x-auto max-h-80 overflow-y-auto py-2">
        {diffLines.map((entry, idx) => {
          const prefix = entry.type === "added" ? "+" : entry.type === "removed" ? "-" : " ";
          const rowClass =
            entry.type === "added"
              ? "bg-emerald-950/70 text-emerald-200"
              : entry.type === "removed"
                ? "bg-red-950/70 text-red-200"
                : "text-slate-300";
          return (
            <div key={`${idx}-${entry.type}`} className={`px-3 py-0.5 whitespace-pre ${rowClass}`}>
              <span className="inline-block w-4 select-none opacity-70">{prefix}</span>
              {entry.line}
            </div>
          );
        })}
      </div>
    </div>
  );
}
