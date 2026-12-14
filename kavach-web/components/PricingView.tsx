"use client";

import React, { useState } from "react";
import { Check, Mail, ExternalLink, Crown, Sparkles, ShieldCheck, CreditCard } from "lucide-react";

const FOUNDER_EMAIL = "rajabhaiyarajak2008@gmail.com";

const CHECKOUT_URLS = {
  pro: (process.env.NEXT_PUBLIC_CHECKOUT_PRO_URL || "").trim(),
  team: (
    process.env.NEXT_PUBLIC_CHECKOUT_TEAM_URL ||
    process.env.NEXT_PUBLIC_CHECKOUT_GROWTH_URL ||
    ""
  ).trim(),
  enterprise: (process.env.NEXT_PUBLIC_CHECKOUT_ENTERPRISE_URL || "").trim(),
};

export default function PricingView() {
  const [isAnnual, setIsAnnual] = useState(true);

  const buildPlanEmail = (planName: string, price: string, period?: string, useGmailWeb = true) => {
    const cycle = isAnnual ? "Annual" : "Monthly";
    const subject = `[Kavach AI] Subscribe to ${planName} (${price}${period || ""})`;
    const body =
      `Hi Raja,\n\n` +
      `I want to get the ${planName} plan (${price}${period || ""}, ${cycle} billing) for Kavach AI.\n\n` +
      `My Details:\n` +
      `- Name: \n` +
      `- Company / Team: \n` +
      `- GitHub Username / Org: \n` +
      `- Preferred Payment (UPI / Card / Invoice): \n\n` +
      `Please share the payment link and license key so we can get started.\n\n` +
      `Thanks!`;
    if (useGmailWeb) {
      return `https://mail.google.com/mail/?view=cm&fs=1&to=${encodeURIComponent(FOUNDER_EMAIL)}&su=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
    }
    return `mailto:${FOUNDER_EMAIL}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
  };

  const plans = [
    {
      name: "Free Community",
      price: "$0",
      sub: "Free forever for public open-source repos",
      features: [
        "100% Offline AST scanner",
        "Sub-16ms latency gate",
        "Public GitHub repositories",
        "CLI local integration",
        "Community support",
      ],
      buttonText: "Current Plan",
      featured: false,
      accent: "cyan",
    },
    {
      name: "Pro Indie",
      price: isAnnual ? "$15.80" : "$19",
      period: "/month",
      sub: isAnnual ? "$190 billed annually (2 months free) • Solo devs" : "$19 billed monthly • Solo devs & private repos",
      features: [
        "Unlimited private repos (1 seat)",
        "Automated PR review bot",
        "1-Click surgical code healing",
        "VS Code lightbulb quick-fixes",
        "Standard CI/CD execution queue",
      ],
      buttonText: "Upgrade Pro Indie",
      checkoutUrl: CHECKOUT_URLS.pro,
      featured: false,
      accent: "sky",
    },
    {
      name: "Founding Team",
      price: isAnnual ? "$40.80" : "$49",
      period: "/month",
      sub: isAnnual ? "$490 billed annually (Founding rate, reg. $99/mo)" : "$49 billed monthly • Founding startup rate (reg. $99/mo)",
      badge: "🔥 Founding Offer • Save 50%",
      features: [
        "Up to 15 engineers (Zero per-seat tax)",
        "Unlimited private repositories",
        "Automated PR merge blocker gate",
        "SOC 2 / ISO-27001 Pre-Audit Generator",
        "Pytest self-healing test engine",
        "Priority CI queue & SLA response",
      ],
      buttonText: "Claim Founding Team",
      checkoutUrl: CHECKOUT_URLS.team,
      featured: true,
      accent: "violet",
    },
    {
      name: "Global Enterprise",
      price: isAnnual ? "$415.80" : "$499",
      period: "/month",
      sub: isAnnual ? "$4,990 billed annually (Save $998)" : "$499 billed monthly • Large organizations",
      features: [
        "Unlimited engineers & orgs",
        "100% air-gapped Docker runner",
        "Custom AST rules & proprietary patterns",
        "Signed executive compliance audits",
        "SOC 2, HIPAA, PCI-DSS exports",
        "24/7 Priority SLA & dedicated lead",
      ],
      buttonText: "Contact Enterprise",
      checkoutUrl: CHECKOUT_URLS.enterprise,
      featured: false,
      accent: "gold",
    },
  ];

  return (
    <div className="flex-1 p-5 lg:p-8 overflow-y-auto space-y-7 max-w-6xl mx-auto">
      {/* Cyber Hero Banner for Pricing */}
      <div className="rounded-2xl cyber-panel-violet p-6 lg:p-7 relative overflow-hidden">
        <div className="absolute -right-20 -top-20 w-72 h-72 rounded-full bg-violet-600/20 blur-3xl pointer-events-none" />
        <div className="absolute -left-16 -bottom-20 w-64 h-64 rounded-full bg-sky-500/15 blur-3xl pointer-events-none" />

        <div className="relative z-10 text-center max-w-2xl mx-auto space-y-3">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-sky-500/15 border border-sky-400/30 text-[11px] font-mono text-sky-300 font-semibold">
            <Crown className="w-3.5 h-3.5 text-amber-400" />
            <span>ZERO PER-SEAT DEVELOPER TAX</span>
          </div>
          <h2 className="text-2xl lg:text-3xl font-bold tracking-tight bg-gradient-to-r from-white via-sky-100 to-indigo-200 bg-clip-text text-transparent font-sans">
            Predictable Enterprise Security Pricing
          </h2>
          <p className="text-xs text-slate-300/90 leading-relaxed">
            Legacy security vendors charge $50–$95/seat/month. Kavach AI delivers flat-rate, sub-16ms AST security gates that scale with your code, not your headcount.
          </p>

          {/* Toggle */}
          <div className="inline-flex items-center gap-1 p-1 rounded-full bg-[#050816]/90 border border-sky-400/25 mt-2 shadow-[0_0_20px_rgba(56,189,248,0.12)]">
            <button
              onClick={() => setIsAnnual(false)}
              className={`px-4 py-1.5 rounded-full text-xs font-medium transition-all ${
                !isAnnual ? "cyber-active-nav font-semibold" : "text-slate-400 hover:text-white"
              }`}
            >
              Monthly Billing
            </button>
            <button
              onClick={() => setIsAnnual(true)}
              className={`px-4 py-1.5 rounded-full text-xs font-medium transition-all flex items-center gap-1.5 ${
                isAnnual ? "cyber-active-nav font-semibold" : "text-slate-400 hover:text-white"
              }`}
            >
              <span>Annual (2 Months Free)</span>
              <span className="text-[10px] font-mono px-1.5 py-0.5 rounded-full bg-amber-400/20 text-amber-300 border border-amber-400/35">
                Save up to $998
              </span>
            </button>
          </div>
        </div>
      </div>

      {/* 4 Cards Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        {plans.map((p, idx) => (
          <div
            key={idx}
            className={`rounded-2xl p-5 flex flex-col justify-between relative transition-all ${
              p.featured
                ? "cyber-violet-card border-sky-400/50 shadow-[0_0_32px_rgba(99,102,241,0.28)]"
                : p.accent === "gold"
                ? "cyber-gold-card hover:border-amber-400/60"
                : "cyber-panel hover:border-sky-400/40"
            }`}
          >
            {p.badge && (
              <div className="absolute -top-3 left-1/2 -translate-x-1/2 px-3 py-0.5 rounded-full kavach-btn-primary text-[10px] font-mono font-bold whitespace-nowrap">
                {p.badge}
              </div>
            )}

            <div>
              <div className="flex items-center justify-between mb-1">
                <span className="text-xs font-bold text-white">{p.name}</span>
                {p.accent === "gold" && <ShieldCheck className="w-4 h-4 text-amber-400" />}
                {p.featured && <Sparkles className="w-4 h-4 text-sky-400" />}
              </div>
              <div className="flex items-baseline gap-1 my-3">
                <span className="text-3xl font-bold font-mono tabular-nums bg-gradient-to-r from-white to-sky-200 bg-clip-text text-transparent">
                  {p.price}
                </span>
                {p.period && <span className="text-xs text-slate-400 font-mono">{p.period}</span>}
              </div>
              <p className="text-[11px] text-slate-400 min-h-[32px] leading-relaxed mb-4">{p.sub}</p>

              <div className="space-y-2.5 border-t border-white/[0.08] pt-4 mb-6">
                {p.features.map((f, fi) => (
                  <div key={fi} className="flex items-start gap-2 text-xs text-slate-200">
                    <Check className={`w-3.5 h-3.5 shrink-0 mt-0.5 ${p.accent === "gold" ? "text-amber-400" : "text-sky-400"}`} />
                    <span className="leading-tight text-[11.5px]">{f}</span>
                  </div>
                ))}
              </div>
            </div>

            {p.name.includes("Free") ? (
              <a
                href="https://github.com/marketplace/actions/kavach-ai-security-inspector"
                target="_blank"
                rel="noopener noreferrer"
                className="w-full py-2.5 rounded-xl text-xs font-semibold transition-all active:scale-[0.98] bg-white/[0.05] hover:bg-white/[0.1] text-slate-200 border border-sky-400/25 flex items-center justify-center gap-1.5"
              >
                <span>Install Free on GitHub</span>
                <ExternalLink className="w-3 h-3 text-sky-400" />
              </a>
            ) : p.checkoutUrl ? (
              <div className="space-y-1.5">
                <a
                  href={p.checkoutUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className={`w-full py-2.5 rounded-xl text-xs font-semibold transition-all active:scale-[0.98] flex items-center justify-center gap-1.5 ${
                    p.featured
                      ? "kavach-btn-primary"
                      : p.accent === "gold"
                      ? "bg-amber-400/20 hover:bg-amber-400/30 text-amber-200 border border-amber-400/40"
                      : "bg-sky-500/15 hover:bg-sky-500/25 text-sky-200 border border-sky-400/35"
                  }`}
                >
                  <CreditCard className="w-3.5 h-3.5" />
                  <span>{p.buttonText}</span>
                  <ExternalLink className="w-3 h-3 opacity-80" />
                </a>
                <a
                  href={buildPlanEmail(p.name, p.price, p.period, true)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="block text-center text-[10px] font-mono text-slate-500 hover:text-sky-300 transition-colors"
                >
                  or request direct invoice
                </a>
              </div>
            ) : (
              <div className="space-y-1.5">
                <a
                  href={buildPlanEmail(p.name, p.price, p.period, true)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className={`w-full py-2.5 rounded-xl text-xs font-semibold transition-all active:scale-[0.98] flex items-center justify-center gap-1.5 ${
                    p.featured
                      ? "kavach-btn-primary"
                      : p.accent === "gold"
                      ? "bg-amber-400/20 hover:bg-amber-400/30 text-amber-200 border border-amber-400/40"
                      : "bg-sky-500/15 hover:bg-sky-500/25 text-sky-200 border border-sky-400/35"
                  }`}
                >
                  <Mail className="w-3.5 h-3.5" />
                  <span>{p.buttonText} (1-Click Email)</span>
                </a>
                <a
                  href={buildPlanEmail(p.name, p.price, p.period, false)}
                  className="block text-center text-[10px] font-mono text-slate-500 hover:text-sky-300 transition-colors"
                >
                  or open default mail app (mailto)
                </a>
              </div>
            )}
          </div>
        ))}
      </div>

      {/* ROI Table */}
      <div className="rounded-2xl cyber-panel overflow-hidden">
        <div className="p-4 bg-gradient-to-r from-sky-500/10 via-indigo-500/10 to-violet-500/10 border-b border-sky-400/20 flex items-center justify-between flex-wrap gap-2">
          <span className="text-xs font-bold uppercase tracking-wider text-white">
            Transparent ROI: Kavach AI vs Legacy Security Scanners
          </span>
          <span className="text-[11px] font-mono font-semibold text-sky-300 bg-sky-500/15 px-3 py-1 rounded-full border border-sky-400/30 shadow-[0_0_12px_rgba(56,189,248,0.2)]">
            Save $4,310+ Every Single Year
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs border-collapse">
            <thead>
              <tr className="border-b border-white/[0.08] text-slate-400 uppercase tracking-wider text-[10.5px] font-mono bg-[#060B1D]">
                <th className="py-3 px-4 font-medium">Feature / Metric</th>
                <th className="py-3 px-4 bg-gradient-to-b from-sky-500/15 to-indigo-500/10 text-sky-300 border-x border-sky-400/25 font-bold">
                  Kavach AI (Founding Team)
                </th>
                <th className="py-3 px-4 font-medium">Semgrep Team</th>
                <th className="py-3 px-4 font-medium">Snyk Developer</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06] text-slate-300">
              <tr className="hover:bg-white/[0.03] transition-colors">
                <td className="py-3 px-4 font-medium text-white">Monthly Cost</td>
                <td className="py-3 px-4 bg-sky-500/[0.06] text-sky-300 border-x border-sky-400/20 font-semibold font-mono tabular-nums">$49 / month</td>
                <td className="py-3 px-4 font-mono tabular-nums text-slate-400">$400 / month</td>
                <td className="py-3 px-4 font-mono tabular-nums text-slate-400">$500 / month</td>
              </tr>
              <tr className="hover:bg-white/[0.03] transition-colors">
                <td className="py-3 px-4 font-medium text-white">Annual Subscription</td>
                <td className="py-3 px-4 bg-sky-500/[0.06] text-sky-300 border-x border-sky-400/20 font-semibold font-mono tabular-nums">$490 / year</td>
                <td className="py-3 px-4 font-mono tabular-nums text-slate-400">$4,800 / year</td>
                <td className="py-3 px-4 font-mono tabular-nums text-slate-400">$6,000 / year</td>
              </tr>
              <tr className="hover:bg-white/[0.03] transition-colors">
                <td className="py-3 px-4 font-medium text-white">Per-Seat Developer Tax</td>
                <td className="py-3 px-4 bg-sky-500/[0.06] text-sky-300 border-x border-sky-400/20 font-semibold font-mono tabular-nums">$0 (Zero Per-Seat Fee)</td>
                <td className="py-3 px-4 text-slate-400 font-mono">$40 to $65 / seat / mo</td>
                <td className="py-3 px-4 text-slate-400 font-mono">$50 to $95 / seat / mo</td>
              </tr>
              <tr className="hover:bg-white/[0.03] transition-colors">
                <td className="py-3 px-4 font-medium text-white">CI/CD Scan Latency</td>
                <td className="py-3 px-4 bg-sky-500/[0.06] text-sky-300 border-x border-sky-400/20 font-semibold font-mono tabular-nums">&lt; 16ms (Instant AST)</td>
                <td className="py-3 px-4 text-slate-400 font-mono">2 to 8 seconds</td>
                <td className="py-3 px-4 text-slate-400 font-mono">15 to 45 seconds</td>
              </tr>
              <tr className="hover:bg-white/[0.03] transition-colors">
                <td className="py-3 px-4 font-medium text-white">1-Click Auto-Remediation</td>
                <td className="py-3 px-4 bg-sky-500/[0.06] text-sky-300 border-x border-sky-400/20 font-semibold font-mono">Included (Direct Diffs)</td>
                <td className="py-3 px-4 text-slate-400">Manual developer edits</td>
                <td className="py-3 px-4 text-slate-400">Frequent breakages</td>
              </tr>
              <tr className="bg-gradient-to-r from-sky-500/15 via-indigo-500/15 to-violet-500/10 font-bold">
                <td className="py-3.5 px-4 text-white">Annual Team Cost</td>
                <td className="py-3.5 px-4 text-sky-300 border-x border-sky-400/30 font-mono text-sm tabular-nums">$490 / year</td>
                <td className="py-3.5 px-4 text-red-400 font-mono text-sm tabular-nums">$4,800 / year</td>
                <td className="py-3.5 px-4 text-red-400 font-mono text-sm tabular-nums">$6,000 / year</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
