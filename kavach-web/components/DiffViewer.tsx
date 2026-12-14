"use client";

import React from "react";
import { Zap, Check, ArrowRight } from "lucide-react";

interface DiffViewerProps {
  problemCode: string;
  fixedCode: string;
  lineNumber: number;
  category: string;
  cweId: string;
  onApplyFix: () => void;
  isApplied?: boolean;
}

export default function DiffViewer({
  problemCode,
  fixedCode,
  lineNumber,
  category,
  cweId,
  onApplyFix,
  isApplied = false,
}: DiffViewerProps) {
  const cleanLines = (text: string) => {
    if (!text) return [];
    const normalized = text.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
    const lines = normalized.split("\n");
    while (lines.length > 0 && lines[0].trim() === "") lines.shift();
    while (lines.length > 0 && lines[lines.length - 1].trim() === "") lines.pop();
    return lines.length > 0 ? lines : [normalized];
  };

  const probLines = cleanLines(problemCode);
  const fixLines = cleanLines(fixedCode);

  return (
    <div className="rounded-xl border border-sky-400/20 bg-[#050918] overflow-hidden mb-3.5 transition-colors hover:border-sky-400/40 shadow-[0_8px_24px_rgba(2,6,23,0.55)]">
      {/* Header Bar */}
      <div className="bg-[#09112A] border-b border-sky-400/15 px-3.5 py-2 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md text-[10.5px] font-mono font-medium bg-red-500/15 text-red-300 border border-red-500/30">
            <span className="w-1.5 h-1.5 rounded-full bg-red-500"></span>
            BEFORE (Line {lineNumber})
          </span>
          <ArrowRight className="w-3 h-3 text-slate-500" />
          <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md text-[10.5px] font-mono font-medium bg-sky-500/15 text-sky-300 border border-sky-400/30">
            <span className="w-1.5 h-1.5 rounded-full bg-sky-400"></span>
            AFTER (Auto-Healed)
          </span>
        </div>

        <span className="text-[10.5px] font-mono font-semibold px-2 py-0.5 rounded-md bg-violet-500/15 border border-violet-400/30 text-violet-200">
          {cweId}
        </span>
      </div>

      {/* Code Diff Box */}
      <div className="font-mono text-[12px] leading-relaxed select-text overflow-x-auto divide-y divide-white/[0.03]">
        {probLines.map((line, idx) => (
          <div
            key={`prob-${idx}`}
            className="flex items-start bg-red-500/[0.08] text-red-300 border-l-2 border-red-500 px-3 py-1.5 hover:bg-red-500/[0.12] transition-colors"
          >
            <span className="text-red-400/80 select-none w-5 text-right mr-3 font-semibold">-</span>
            <span className="flex-1 whitespace-pre">{line}</span>
          </div>
        ))}

        {fixLines.map((line, idx) => (
          <div
            key={`fix-${idx}`}
            className="flex items-start bg-sky-500/[0.09] text-sky-200 border-l-2 border-sky-400 px-3 py-1.5 hover:bg-sky-500/[0.14] transition-colors"
          >
            <span className="text-sky-400 select-none w-5 text-right mr-3 font-semibold">+</span>
            <span className="flex-1 whitespace-pre font-medium">{line}</span>
          </div>
        ))}
      </div>

      {/* 1-Click Action Footer */}
      <div className="px-3.5 py-2.5 bg-[#09112A] border-t border-sky-400/15 flex flex-col sm:flex-row items-center justify-between gap-2.5">
        <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
          <Zap className="w-3.5 h-3.5 text-sky-400 shrink-0" />
          <span>Deterministic AST rewrite guarantees zero regression.</span>
        </div>

        <button
          onClick={onApplyFix}
          disabled={isApplied}
          className={`w-full sm:w-auto px-3.5 py-1.5 rounded-lg font-semibold text-xs flex items-center justify-center gap-1.5 transition-all active:scale-[0.98] ${
            isApplied
              ? "bg-sky-500/15 text-sky-300 border border-sky-400/35 cursor-default"
              : "kavach-btn-primary shadow-sm"
          }`}
        >
          {isApplied ? (
            <>
              <Check className="w-3.5 h-3.5 text-sky-300" />
              <span>Patch Applied to Editor</span>
            </>
          ) : (
            <>
              <Zap className="w-3.5 h-3.5" />
              <span>Apply Surgical Fix</span>
            </>
          )}
        </button>
      </div>
    </div>
  );
}
