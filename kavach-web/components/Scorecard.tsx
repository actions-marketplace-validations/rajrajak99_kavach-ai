"use client";

import React from "react";
import { Download, FileText, CheckCircle2, AlertOctagon, ShieldAlert } from "lucide-react";

interface ScorecardProps {
  score?: number;
  grade?: string;
  gradeLabel?: string;
  color?: string;
  cvssMax?: number;
  criticalCount?: number;
  warningCount?: number;
  isEmpty?: boolean;
  onDownloadReport: (type: "soc2" | "json" | "summary") => void;
}

export default function Scorecard({
  score = 100,
  grade = "A",
  gradeLabel = "Deterministic AST Verified",
  color = "#38BDF8",
  cvssMax = 0,
  criticalCount = 0,
  warningCount = 0,
  isEmpty = false,
  onDownloadReport,
}: ScorecardProps) {
  const clampedScore = Math.min(100, Math.max(0, score));
  const isPassed = criticalCount === 0;
  const safeCvss = Number(cvssMax) || 0;

  return (
    <div className="cyber-panel rounded-2xl p-4 mb-4 relative overflow-hidden">
      {/* Top Score Row */}
      <div className="flex items-center justify-between mb-3.5">
        <div className="flex items-center gap-3">
          <div
            className="w-10 h-10 rounded-xl flex items-center justify-center font-bold text-lg font-mono tracking-tight shadow-[0_0_16px_rgba(56,189,248,0.18)]"
            style={{
              backgroundColor: isEmpty ? "rgba(255, 255, 255, 0.05)" : `${color}18`,
              color: isEmpty ? "#94A3B8" : color,
              border: isEmpty ? "1px solid rgba(56, 189, 248, 0.2)" : `1px solid ${color}45`,
            }}
          >
            {isEmpty ? "—" : grade}
          </div>
          <div>
            <div className="text-xs font-semibold text-white flex items-center gap-2">
              <span className="font-mono tabular-nums">
                {isEmpty ? "Security Health: Ready" : `Security Health: ${clampedScore}/100`}
              </span>
              <span
                className="text-[10px] px-2 py-0.5 rounded-full font-mono font-semibold"
                style={{
                  backgroundColor: isEmpty ? "rgba(56, 189, 248, 0.08)" : `${color}18`,
                  color: isEmpty ? "#7DD3FC" : color,
                  border: isEmpty ? "1px solid rgba(56, 189, 248, 0.25)" : `1px solid ${color}35`,
                }}
              >
                {isEmpty ? "STANDBY" : isPassed ? (warningCount > 0 ? "WARNING" : "PASS") : "BLOCKED"}
              </span>
            </div>
            <p className="text-[11px] text-slate-400 mt-0.5">
              {isEmpty ? "No code loaded in editor" : gradeLabel}
            </p>
          </div>
        </div>

        <div className="text-right">
          <span className="text-[10px] text-slate-500 uppercase tracking-wider font-mono block">CVSS v3.1</span>
          <span
            className="text-xs font-mono font-bold tabular-nums"
            style={{ color: isEmpty ? "#64748B" : color }}
          >
            {isEmpty ? "—" : `MAX ${safeCvss.toFixed(1)}`}
          </span>
        </div>
      </div>

      {/* Progress Bar */}
      <div className="w-full h-1.5 rounded-full bg-white/[0.06] overflow-hidden mb-3">
        <div
          className="h-full transition-all duration-500 rounded-full shadow-[0_0_10px_rgba(56,189,248,0.45)]"
          style={{
            width: isEmpty ? "0%" : `${Math.max(4, Math.min(100, clampedScore))}%`,
            backgroundColor: isEmpty ? "rgba(255, 255, 255, 0.2)" : color,
          }}
        />
      </div>

      {/* Status Alert Banner */}
      {isEmpty ? (
        <div className="px-3 py-2 rounded-xl mb-3 flex items-center gap-2 text-xs font-medium bg-sky-500/[0.06] border border-sky-400/20 text-slate-300">
          <CheckCircle2 className="w-4 h-4 text-sky-400 shrink-0" />
          <span>AWAITING CODE — Load a demo or paste code to inspect.</span>
        </div>
      ) : (
        <div
          className={`px-3 py-2 rounded-xl mb-3 flex items-center gap-2 text-xs font-medium ${
            !isPassed
              ? "bg-red-500/10 border border-red-500/30 text-red-300"
              : warningCount > 0
              ? "bg-amber-500/10 border border-amber-500/30 text-amber-300"
              : "bg-sky-500/10 border border-sky-400/30 text-sky-300"
          }`}
        >
          {!isPassed ? (
            <>
              <ShieldAlert className="w-4 h-4 text-red-400 shrink-0" />
              <span>MERGE BLOCKED — {criticalCount} Critical Exploit(s) Detected</span>
            </>
          ) : warningCount > 0 ? (
            <>
              <AlertOctagon className="w-4 h-4 text-amber-400 shrink-0" />
              <span>PASSED WITH ADVISORY — 0 Critical, {warningCount} Non-blocking Issue(s)</span>
            </>
          ) : (
            <>
              <CheckCircle2 className="w-4 h-4 text-sky-400 shrink-0" />
              <span>ALL CHECKS PASSED — 100% Zero-Noise AST Verified</span>
            </>
          )}
        </div>
      )}

      {/* Compact Export Action Bar */}
      <div className="grid grid-cols-3 gap-2">
        <button
          onClick={() => onDownloadReport("soc2")}
          className="flex items-center justify-center gap-1.5 px-2 py-1.5 rounded-lg bg-[#09122D] hover:bg-[#101C42] border border-amber-400/25 text-[11px] font-medium text-amber-200 hover:text-white transition-all"
        >
          <FileText className="w-3 h-3 text-amber-400" />
          <span>SOC 2 Report</span>
        </button>

        <button
          onClick={() => onDownloadReport("json")}
          className="flex items-center justify-center gap-1.5 px-2 py-1.5 rounded-lg bg-[#09122D] hover:bg-[#101C42] border border-sky-400/25 text-[11px] font-medium text-sky-200 hover:text-white transition-all"
        >
          <Download className="w-3 h-3 text-sky-400" />
          <span>JSON Audit</span>
        </button>

        <button
          onClick={() => onDownloadReport("summary")}
          className="flex items-center justify-center gap-1.5 px-2 py-1.5 rounded-lg bg-[#09122D] hover:bg-[#101C42] border border-indigo-400/25 text-[11px] font-medium text-indigo-200 hover:text-white transition-all"
        >
          <FileText className="w-3 h-3 text-indigo-400" />
          <span>Summary (.md)</span>
        </button>
      </div>
    </div>
  );
}
