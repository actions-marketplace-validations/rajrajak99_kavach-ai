"use client";

import React, { useEffect, useRef, useState } from "react";
import { ExternalLink, Search, Star, Rocket, ShieldCheck, Bell } from "lucide-react";
import { ViewType } from "@/components/Sidebar";

interface HeaderProps {
  activeViewTitle?: string;
  onSelectView?: (view: ViewType) => void;
  onLoadSample?: (key: string) => void;
  licenseTier?: string;
}

export default function Header({
  activeViewTitle = "Code Inspector",
  onSelectView,
  onLoadSample,
  licenseTier = "FREE",
}: HeaderProps) {
  const [query, setQuery] = useState("");
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        inputRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const q = query.trim().toLowerCase();
    if (!q) return;
    if (q.includes("plan") || q.includes("pric") || q.includes("pro") || q.includes("upgrade")) {
      onSelectView?.("pricing");
    } else if (q.includes("posture") || q.includes("soc") || q.includes("audit") || q.includes("comp")) {
      onSelectView?.("posture");
    } else if (q.includes("bench") || q.includes("speed") || q.includes("fpr")) {
      onSelectView?.("benchmark");
    } else if (q.includes("git") || q.includes("ci") || q.includes("cli") || q.includes("action")) {
      onSelectView?.("github");
    } else if (q.includes("secret") || q.includes("token")) {
      onSelectView?.("inspector");
      onLoadSample?.("secrets_leak");
    } else if (q.includes("go")) {
      onSelectView?.("inspector");
      onLoadSample?.("go_sqli");
    } else if (q.includes("ts") || q.includes("tsx") || q.includes("xss") || q.includes("prisma")) {
      onSelectView?.("inspector");
      onLoadSample?.("ts_xss_sqli");
    } else if (q.includes("tf") || q.includes("terra")) {
      onSelectView?.("inspector");
      onLoadSample?.("tf_open_infra");
    } else if (q.includes("cpp") || q.includes("buffer")) {
      onSelectView?.("inspector");
      onLoadSample?.("cpp_buffer");
    } else {
      onSelectView?.("inspector");
    }
    setQuery("");
  };

  const tierInitial = licenseTier.includes("TEAM") ? "T" : licenseTier.includes("PRO") ? "P" : "K";

  return (
    <header className="h-[58px] border-b border-sky-500/15 bg-[#050919]/85 backdrop-blur-xl px-4 lg:px-6 flex items-center justify-between gap-3 select-none shrink-0 z-20">
      {/* Left: Search Command Bar + Breadcrumb */}
      <div className="flex items-center gap-3 flex-1 min-w-0">
        <form onSubmit={handleSearchSubmit} className="relative flex-1 max-w-md hidden sm:block">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search anything... (Ctrl + K) e.g. pricing, posture, sqli"
            className="w-full h-9 pl-9 pr-3 rounded-xl bg-[#091129]/90 border border-sky-400/20 focus:border-sky-400/60 focus:shadow-[0_0_16px_rgba(56,189,248,0.18)] text-xs text-slate-100 placeholder-slate-500 outline-none transition-all"
          />
        </form>

        <div className="flex items-center gap-2 text-xs sm:hidden">
          <span className="font-mono text-slate-500">Kavach AI</span>
          <span className="text-slate-700">/</span>
          <span className="font-semibold text-slate-100 truncate">{activeViewTitle}</span>
        </div>
      </div>

      {/* Right Status Pills & CTAs */}
      <div className="flex items-center gap-2 shrink-0">
        <div className="hidden md:flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-sky-500/10 border border-sky-400/30 text-[11px] text-sky-300 font-medium shadow-[0_0_14px_rgba(56,189,248,0.14)]">
          <span className="w-2 h-2 rounded-full bg-sky-400 shadow-[0_0_8px_#38BDF8] animate-pulse"></span>
          <span>Engine Online</span>
          <span className="text-sky-400/60 font-mono">• &lt;16ms</span>
        </div>

        <a
          href="https://github.com/rajrajak99/kavach-ai"
          target="_blank"
          rel="noopener noreferrer"
          className="hidden sm:flex items-center gap-1.5 text-xs font-medium text-slate-200 hover:text-white px-3 py-1.5 rounded-xl bg-[#0A132C]/90 hover:bg-[#101C3F] border border-indigo-400/25 transition-all"
        >
          <Star className="w-3.5 h-3.5 text-amber-400 fill-amber-400" />
          <span>Star on GitHub</span>
        </a>

        <a
          href="https://github.com/marketplace/actions/kavach-ai-security-inspector"
          target="_blank"
          rel="noopener noreferrer"
          className="kavach-btn-primary text-xs font-semibold px-3.5 py-1.5 rounded-xl transition-all active:scale-[0.98] inline-flex items-center gap-1.5"
        >
          <Rocket className="w-3.5 h-3.5" />
          <span>Install GitHub Action</span>
          <ExternalLink className="w-3 h-3 opacity-80" />
        </a>

        <button
          type="button"
          onClick={() => onSelectView?.("posture")}
          title={`Active View: ${activeViewTitle}`}
          className="hidden lg:inline-flex items-center justify-center w-8 h-8 rounded-xl bg-[#0A132C] border border-sky-400/20 text-slate-300 hover:text-white hover:border-sky-400/50 transition-colors"
        >
          <Bell className="w-3.5 h-3.5" />
        </button>

        <button
          type="button"
          onClick={() => onSelectView?.("pricing")}
          title={`Plan Tier: ${licenseTier}`}
          className="hidden sm:inline-flex items-center gap-1.5 pl-1.5 pr-2.5 py-1 rounded-full bg-[#0A132C] border border-violet-400/30 hover:border-sky-400/50 transition-colors"
        >
          <span className="w-6 h-6 rounded-full bg-gradient-to-br from-sky-400 to-violet-600 text-white font-bold text-[11px] flex items-center justify-center shadow-[0_0_10px_rgba(99,102,241,0.45)]">
            {tierInitial}
          </span>
          <ShieldCheck className="w-3.5 h-3.5 text-sky-400" />
        </button>
      </div>
    </header>
  );
}
