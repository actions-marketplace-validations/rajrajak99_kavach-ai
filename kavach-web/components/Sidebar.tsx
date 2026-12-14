"use client";

import React, { useState, useEffect } from "react";
import {
  Code2,
  Activity,
  BarChart3,
  CreditCard,
  GitBranch,
  Lock,
  User,
  Copy,
  Check,
  Crown,
  Rocket,
  ChevronRight,
  LayoutDashboard,
} from "lucide-react";
import KavachLogo from "@/components/KavachLogo";

export type ViewType = "inspector" | "posture" | "benchmark" | "pricing" | "github";

interface SidebarProps {
  activeView: ViewType;
  onSelectView: (v: ViewType) => void;
  licenseTier?: string;
  onTierChange?: (tier: string) => void;
}

export default function Sidebar({ activeView, onSelectView, licenseTier = "FREE", onTierChange }: SidebarProps) {
  const [authTab, setAuthTab] = useState<"pilot" | "key" | "signin">("pilot");
  const [pilotEmail, setPilotEmail] = useState("");
  const [keyInput, setKeyInput] = useState("");
  const [pilotSuccess, setPilotSuccess] = useState(false);
  const [keySuccess, setKeySuccess] = useState(false);
  const [keyError, setKeyError] = useState("");
  const [tier, setTier] = useState(licenseTier);
  const [copiedCli, setCopiedCli] = useState(false);
  const [isVerifying, setIsVerifying] = useState(false);
  const [showLicenseBox, setShowLicenseBox] = useState(false);

  useEffect(() => {
    setTier(licenseTier);
  }, [licenseTier]);

  useEffect(() => {
    try {
      const savedKey = localStorage.getItem("kavach_license_key");
      const savedTier = localStorage.getItem("kavach_license_tier");
      if (savedKey && savedTier) {
        setTier(savedTier);
        onTierChange?.(savedTier);
      }
    } catch {
      // Storage unavailable or disabled in sandboxed iframe
    }
  }, [onTierChange]);

  const handleClaimPilot = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanEmail = pilotEmail.trim().toLowerCase();
    const emailRegex = /^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$/;
    if (!emailRegex.test(cleanEmail)) {
      setKeyError("Please enter a valid corporate email.");
      return;
    }
    setIsVerifying(true);
    setKeyError("");
    try {
      const res = await fetch("/api/license", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "claim_pilot", email: cleanEmail }),
      });
      const data = await res.json();
      if (res.ok && data.valid) {
        try {
          localStorage.setItem("kavach_license_key", data.key);
          localStorage.setItem("kavach_license_tier", data.tier);
        } catch {}
        setPilotSuccess(true);
        setTier(data.tier);
        onTierChange?.(data.tier);
        setTimeout(() => setPilotSuccess(false), 4000);
      } else {
        setKeyError(data.error || "Failed to provision VIP pilot license.");
      }
    } catch {
      setKeyError("Network error validating pilot license.");
    } finally {
      setIsVerifying(false);
    }
  };

  const handleActivateKey = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanKey = keyInput.trim();
    if (!cleanKey) return;

    setIsVerifying(true);
    setKeyError("");
    try {
      const res = await fetch("/api/license", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "activate", key: cleanKey }),
      });
      const data = await res.json();
      if (res.ok && data.valid) {
        try {
          localStorage.setItem("kavach_license_key", cleanKey);
          localStorage.setItem("kavach_license_tier", data.tier);
        } catch {}
        setKeySuccess(true);
        setTier(data.tier);
        onTierChange?.(data.tier);
        setTimeout(() => setKeySuccess(false), 4000);
      } else {
        setKeyError(data.message || data.error || "Invalid cryptographic signature or expired key.");
      }
    } catch {
      setKeyError("Verification service unavailable.");
    } finally {
      setIsVerifying(false);
    }
  };

  const handleCopyCli = () => {
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      navigator.clipboard.writeText("kavach --login <KEY>");
      setCopiedCli(true);
      setTimeout(() => setCopiedCli(false), 2000);
    }
  };

  const navItems = [
    { id: "inspector" as ViewType, label: "Code Inspector", icon: Code2, badge: "PRO" },
    { id: "posture" as ViewType, label: "Posture Dashboard", icon: Activity, badge: "Live" },
    { id: "benchmark" as ViewType, label: "Live Benchmark", icon: BarChart3, badge: "<16ms" },
    { id: "pricing" as ViewType, label: "Plans & Pricing", icon: CreditCard, badge: "Zero Tax" },
    { id: "github" as ViewType, label: "CI/CD & GitHub", icon: GitBranch, badge: "v1.6" },
  ];

  const isPaid = tier !== "FREE" && !tier.toUpperCase().includes("FREE");

  return (
    <aside className="w-[252px] border-r border-sky-500/15 bg-gradient-to-b from-[#060B1E] via-[#050919] to-[#040713] flex flex-col justify-between shrink-0 h-screen select-none overflow-y-auto">
      <div>
        {/* Brand Header */}
        <div className="h-[58px] px-4 border-b border-sky-500/15 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <KavachLogo size={32} className="shrink-0 drop-shadow-[0_0_14px_rgba(56,189,248,0.45)]" />
            <div className="flex flex-col">
              <div className="flex items-center gap-1.5">
                <span className="font-bold text-[14px] bg-gradient-to-r from-white via-sky-200 to-indigo-200 bg-clip-text text-transparent tracking-tight">
                  Kavach AI
                </span>
                <span className="text-[9.5px] font-mono px-1.5 py-0.2 rounded bg-sky-500/15 text-sky-300 border border-sky-400/30 font-semibold">
                  v1.6.1
                </span>
              </div>
              <span className="text-[10px] text-slate-400 leading-none mt-0.5">Aegis AST Security Engine</span>
            </div>
          </div>
        </div>

        {/* Dashboard Overview Quick Pill + Developer Tools */}
        <div className="p-3 space-y-3">
          <button
            type="button"
            onClick={() => onSelectView("inspector")}
            className={`w-full flex items-center justify-between px-3 py-2 rounded-xl text-xs font-semibold transition-all ${
              activeView === "inspector"
                ? "cyber-active-nav"
                : "bg-white/[0.04] text-slate-300 border border-white/[0.08] hover:border-sky-400/30"
            }`}
          >
            <span className="flex items-center gap-2.5">
              <LayoutDashboard className="w-4 h-4" />
              <span>Dashboard</span>
            </span>
            <ChevronRight className="w-3.5 h-3.5 opacity-80" />
          </button>

          <div>
            <div className="text-[10px] font-mono font-semibold uppercase tracking-widest text-slate-500 px-2 mb-1.5">
              Developer Tools
            </div>
            <nav className="space-y-1">
              {navItems.map((item) => {
                const Icon = item.icon;
                const isActive = activeView === item.id;
                return (
                  <button
                    key={item.id}
                    onClick={() => onSelectView(item.id)}
                    className={`w-full flex items-center justify-between px-2.5 py-2 rounded-xl text-xs transition-all ${
                      isActive
                        ? "bg-gradient-to-r from-sky-500/20 via-indigo-500/15 to-violet-500/10 text-white font-semibold border border-sky-400/35 shadow-[0_0_16px_rgba(56,189,248,0.14)]"
                        : "text-slate-400 hover:text-slate-100 hover:bg-white/[0.04] border border-transparent"
                    }`}
                  >
                    <div className="flex items-center gap-2.5">
                      <Icon className={`w-3.5 h-3.5 ${isActive ? "text-sky-400" : "text-slate-500"}`} />
                      <span>{item.label}</span>
                    </div>
                    {item.badge && (
                      <span
                        className={`text-[9.5px] px-1.5 py-0.5 rounded-md font-mono font-semibold ${
                          isActive
                            ? "bg-violet-500/25 text-sky-200 border border-sky-400/30"
                            : "bg-white/[0.04] text-slate-400 border border-white/[0.06]"
                        }`}
                      >
                        {item.badge}
                      </span>
                    )}
                  </button>
                );
              })}
            </nav>
          </div>
        </div>

        {/* Account & Security Section */}
        <div className="px-3 pb-3 space-y-2.5">
          <div className="text-[10px] font-mono font-semibold uppercase tracking-widest text-slate-500 px-2">
            Account &amp; Security
          </div>

          {/* Toggleable License Activation Box */}
          <div className="rounded-xl cyber-panel p-2.5 space-y-2">
            <button
              type="button"
              onClick={() => setShowLicenseBox((v) => !v)}
              className="w-full flex items-center justify-between text-xs text-slate-200 hover:text-white"
            >
              <span className="flex items-center gap-2 font-medium">
                <Lock className="w-3.5 h-3.5 text-sky-400" />
                <span>Account &amp; License</span>
              </span>
              <span className="text-[9.5px] font-mono px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-300 border border-sky-400/30 font-semibold">
                {tier}
              </span>
            </button>

            {showLicenseBox && (
              <div className="pt-2 border-t border-white/[0.08] space-y-2">
                <div className="flex items-center gap-1 p-0.5 rounded-lg bg-[#050816] border border-white/[0.06] text-[10.5px]">
                  {(["pilot", "key", "signin"] as const).map((tab) => (
                    <button
                      key={tab}
                      type="button"
                      onClick={() => setAuthTab(tab)}
                      className={`flex-1 py-1 rounded-md text-center font-medium transition-colors capitalize ${
                        authTab === tab ? "bg-sky-500/20 text-sky-200 font-semibold" : "text-slate-500 hover:text-slate-300"
                      }`}
                    >
                      {tab === "signin" ? "GitHub" : tab}
                    </button>
                  ))}
                </div>

                {authTab === "pilot" && (
                  <form onSubmit={handleClaimPilot} className="space-y-1.5">
                    <input
                      type="email"
                      required
                      value={pilotEmail}
                      onChange={(e) => setPilotEmail(e.target.value)}
                      placeholder="engineer@company.com"
                      className="w-full bg-[#050816] border border-white/[0.1] rounded-lg px-2.5 py-1.5 text-xs text-white placeholder-slate-500 outline-none focus:border-sky-400/60"
                    />
                    <button
                      type="submit"
                      disabled={isVerifying}
                      className="w-full py-1.5 rounded-lg kavach-btn-primary font-semibold text-xs transition-all active:scale-[0.98]"
                    >
                      {isVerifying ? "Verifying..." : pilotSuccess ? "✓ 30-Day VIP Activated" : "Claim VIP Pilot"}
                    </button>
                  </form>
                )}

                {authTab === "key" && (
                  <form onSubmit={handleActivateKey} className="space-y-1.5">
                    <input
                      type="text"
                      required
                      value={keyInput}
                      onChange={(e) => setKeyInput(e.target.value)}
                      placeholder="KAVACH-PRO-..."
                      className="w-full bg-[#050816] border border-white/[0.1] rounded-lg px-2.5 py-1.5 text-xs text-white font-mono placeholder-slate-500 outline-none focus:border-sky-400/60"
                    />
                    {keyError && <p className="text-[10px] text-red-400 font-medium">{keyError}</p>}
                    <button
                      type="submit"
                      disabled={isVerifying}
                      className="w-full py-1.5 rounded-lg bg-sky-500/15 hover:bg-sky-500/25 text-sky-300 border border-sky-400/30 font-semibold text-xs transition-colors"
                    >
                      {isVerifying ? "Checking..." : keySuccess ? "✓ License Active" : "Activate License"}
                    </button>
                  </form>
                )}

                {authTab === "signin" && (
                  <button
                    type="button"
                    onClick={() => alert("GitHub OAuth Integration active via @rajrajak99/kavach-ai@v1")}
                    className="w-full py-1.5 rounded-lg bg-white/[0.05] hover:bg-white/[0.09] text-slate-200 border border-white/[0.1] font-medium text-xs flex items-center justify-center gap-1.5"
                  >
                    <User className="w-3.5 h-3.5 text-sky-400" />
                    <span>Connect GitHub</span>
                  </button>
                )}
              </div>
            )}
          </div>

          {/* Premium Plan Gold Card (matches screenshot) */}
          <div className="rounded-xl cyber-gold-card p-3 space-y-2">
            <div className="flex items-center justify-between">
              <span className="flex items-center gap-1.5 text-xs font-bold text-amber-300">
                <Crown className="w-3.5 h-3.5 text-amber-400" />
                <span>{isPaid ? "Premium Plan" : "Community Plan"}</span>
              </span>
              <span className="text-[9.5px] font-mono px-1.5 py-0.5 rounded bg-amber-400/15 text-amber-300 border border-amber-400/30">
                {isPaid ? "ACTIVE" : "FREE"}
              </span>
            </div>
            <p className="text-[10.5px] text-slate-400 leading-snug">
              {isPaid
                ? "Unlimited private repos, 1-click AST healing & SOC 2 exports."
                : "Unlimited public repos & sub-16ms local AST scanning."}
            </p>
            <button
              type="button"
              onClick={() => onSelectView("pricing")}
              className="w-full py-1.5 rounded-lg bg-amber-400/15 hover:bg-amber-400/25 text-amber-200 border border-amber-400/35 text-[11px] font-semibold flex items-center justify-center gap-1 transition-all"
            >
              <span>Manage Plan</span>
              <ChevronRight className="w-3 h-3" />
            </button>
          </div>

          {/* Upgrade to Pro Violet Card (matches screenshot) */}
          <div className="rounded-xl cyber-violet-card p-3 space-y-2">
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="text-xs font-bold text-white">Upgrade to Pro</div>
                <p className="text-[10.5px] text-indigo-200/80 leading-snug mt-0.5">
                  Unlock private repo CI gates, auto-patching &amp; compliance packs.
                </p>
              </div>
              <Rocket className="w-4 h-4 text-sky-300 shrink-0 mt-0.5" />
            </div>
            <button
              type="button"
              onClick={() => onSelectView("pricing")}
              className="w-full py-1.5 rounded-lg kavach-btn-primary text-[11px] font-semibold flex items-center justify-center gap-1 transition-all active:scale-[0.98]"
            >
              <span>Go Pro</span>
              <ChevronRight className="w-3 h-3" />
            </button>
          </div>
        </div>
      </div>

      {/* Telemetry Footer */}
      <div className="p-3 border-t border-sky-500/15 bg-[#040714]/90 font-mono text-[10.5px] text-slate-400 space-y-1.5">
        <div className="flex items-center justify-between">
          <span className="flex items-center gap-1.5 text-slate-200 font-medium">
            <span className="w-1.5 h-1.5 rounded-full bg-sky-400 shadow-[0_0_8px_#38BDF8]"></span>
            100% Offline Engine
          </span>
          <span className="text-[9.5px] text-slate-500">© 2026 Kavach</span>
        </div>
        <div className="p-1.5 rounded-lg bg-[#091026] border border-sky-400/20 text-slate-300 flex items-center justify-between text-[10px]">
          <code>kavach --login &lt;KEY&gt;</code>
          <button
            type="button"
            onClick={handleCopyCli}
            className="text-slate-400 hover:text-sky-300 transition-colors"
            title="Copy command"
          >
            {copiedCli ? <Check className="w-3 h-3 text-sky-400" /> : <Copy className="w-3 h-3" />}
          </button>
        </div>
      </div>
    </aside>
  );
}
