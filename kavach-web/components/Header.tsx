"use client";

import React from "react";
import { ExternalLink, Zap } from "lucide-react";

interface HeaderProps {
  activeViewTitle?: string;
}

export default function Header({ activeViewTitle = "Code Inspector" }: HeaderProps) {
  return (
    <header className="h-[54px] border-b border-slate-800/80 bg-[#05070E]/85 backdrop-blur-xl px-5 flex items-center justify-between select-none shrink-0 z-20">
      {/* Breadcrumb & Environment Status */}
      <div className="flex items-center gap-3">
        <div className="flex items-center gap-2 text-xs">
          <span className="font-mono text-slate-500 hover:text-slate-300 transition-colors">Kavach AI</span>
          <span className="text-slate-700">/</span>
          <span className="font-semibold text-slate-100 tracking-tight">{activeViewTitle}</span>
        </div>

        <div className="hidden sm:inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-slate-900/90 border border-slate-800 text-[10.5px] text-slate-400 font-mono">
          <span className="w-1.5 h-1.5 rounded-full bg-sky-400 shadow-[0_0_8px_rgba(56,189,248,0.7)]"></span>
          <span>Air-Gapped AST</span>
        </div>
      </div>

      {/* Right Actions */}
      <div className="flex items-center gap-2.5">
        <div className="hidden md:flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-sky-500/10 border border-sky-400/25 text-[11px] text-sky-300 font-mono font-medium">
          <Zap className="w-3 h-3 fill-sky-400 text-sky-400" />
          <span>&lt; 16ms Engine</span>
        </div>

        <a
          href="https://github.com/rajrajak99/kavach-ai"
          target="_blank"
          rel="noopener noreferrer"
          className="flex items-center gap-1.5 text-xs font-medium text-slate-300 hover:text-white px-2.5 py-1.5 rounded-lg bg-slate-900/80 hover:bg-slate-800/90 border border-slate-800 transition-all"
        >
          <span>Star on GitHub</span>
          <ExternalLink className="w-3 h-3 text-slate-500" />
        </a>

        <a
          href="https://github.com/marketplace/actions/kavach-ai-security-inspector"
          target="_blank"
          rel="noopener noreferrer"
          className="kavach-btn-primary text-xs font-semibold px-3.5 py-1.5 rounded-lg transition-all active:scale-[0.98] inline-flex items-center gap-1.5"
        >
          <span>Install GitHub Action</span>
          <ExternalLink className="w-3 h-3" />
        </a>
      </div>
    </header>
  );
}
