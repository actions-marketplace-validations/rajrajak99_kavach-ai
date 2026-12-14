"use client";

import React, { useState } from "react";
import { GitPullRequest, Copy, Check, Terminal, Code2, ShieldAlert, GitBranch } from "lucide-react";

export default function GitHubView() {
  const [copiedAction, setCopiedAction] = useState(false);
  const [copiedCLI, setCopiedCLI] = useState(false);
  const [copiedVSCode, setCopiedVSCode] = useState(false);

  const actionYaml = `name: Kavach Security Gate
on: [pull_request, push]
jobs:
  kavach-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: rajrajak99/kavach-ai@v1.6.0
        with:
          github-token: \${{ secrets.GITHUB_TOKEN }}
          fail-on: CRITICAL`;

  const cliSnippet = `# 1. Install Kavach AI via pip
pip install kavach-ai

# 2. Run AST Audit on your current repository
kavach .

# 3. Apply 1-Click Surgical Self-Healing
kavach . --heal`;

  const vscodeSnippet = `# Install the official Kavach AI Extension:
code --install-extension kavach-ai-1.0.0.vsix`;

  const timersRef = React.useRef<NodeJS.Timeout[]>([]);

  React.useEffect(() => {
    return () => {
      timersRef.current.forEach(clearTimeout);
    };
  }, []);

  const handleCopy = async (text: string, setter: (v: boolean) => void) => {
    try {
      if (typeof navigator !== "undefined" && navigator.clipboard) {
        await navigator.clipboard.writeText(text);
        setter(true);
        const t = setTimeout(() => setter(false), 2000);
        timersRef.current.push(t);
      }
    } catch (e) {
      console.warn("Clipboard access denied or unavailable", e);
    }
  };

  return (
    <div className="flex-1 p-5 lg:p-8 overflow-y-auto space-y-6 max-w-5xl mx-auto font-sans">
      {/* Header */}
      <div className="rounded-2xl cyber-panel p-5">
        <div className="inline-flex items-center gap-1.5 text-[10.5px] font-mono uppercase tracking-wider text-sky-300 mb-1">
          <GitBranch className="w-3.5 h-3.5" />
          <span>Pre-Merge DevSecOps Automation</span>
        </div>
        <h2 className="text-xl font-bold bg-gradient-to-r from-white via-sky-100 to-indigo-200 bg-clip-text text-transparent tracking-tight font-sans">
          CI/CD Automation, GitHub Action Gate &amp; Developer Extensions
        </h2>
        <p className="text-xs text-slate-400 mt-1 leading-relaxed">
          Block critical CWE vulnerabilities and credential leaks before they ever merge into production.
        </p>
      </div>

      {/* 3-Line GitHub Action Card */}
      <div className="rounded-2xl cyber-panel overflow-hidden">
        <div className="p-3.5 bg-gradient-to-r from-sky-500/10 via-indigo-500/10 to-violet-500/10 border-b border-sky-400/20 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <GitPullRequest className="w-4 h-4 text-sky-400" />
            <h3 className="text-xs font-semibold uppercase tracking-wider text-white font-mono">
              .github/workflows/kavach.yml
            </h3>
          </div>
          <button
            onClick={() => handleCopy(actionYaml, setCopiedAction)}
            className="flex items-center gap-1.5 px-3 py-1 rounded-lg bg-[#09122D] hover:bg-[#101C42] border border-sky-400/25 text-slate-200 hover:text-white text-xs transition-all active:scale-[0.98]"
          >
            {copiedAction ? (
              <>
                <Check className="w-3.5 h-3.5 text-sky-400" />
                <span className="text-sky-300 font-medium">Copied</span>
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5 text-sky-400" />
                <span>Copy YAML</span>
              </>
            )}
          </button>
        </div>
        <div className="p-4 bg-[#050917] font-mono text-xs text-slate-200 overflow-x-auto leading-relaxed">
          <pre>{actionYaml}</pre>
        </div>
      </div>

      {/* Two Column: VS Code Extension & CLI */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* VS Code Extension */}
        <div className="p-5 rounded-2xl cyber-panel flex flex-col justify-between space-y-4">
          <div>
            <div className="flex items-center justify-between mb-2">
              <span className="text-xs font-bold text-white flex items-center gap-2">
                <Code2 className="w-4 h-4 text-sky-400" />
                <span>VS Code Extension (v1.0.0)</span>
              </span>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-sky-500/15 text-sky-300 border border-sky-400/30 font-medium">
                Lightbulb Quick-Fix
              </span>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed mb-3">
              Get sub-16ms AST diagnostics and 1-click surgical healing directly inside your IDE with <code className="text-sky-200">Ctrl+.</code> lightbulb fixes.
            </p>
            <div className="p-2.5 rounded-xl bg-[#050917] border border-sky-400/20 font-mono text-[11px] text-slate-200">
              <code>code --install-extension kavach-ai-1.0.0.vsix</code>
            </div>
          </div>
          <button
            onClick={() => handleCopy(vscodeSnippet, setCopiedVSCode)}
            className="w-full py-2 rounded-xl kavach-btn-primary text-xs font-semibold flex items-center justify-center gap-1.5 transition-all active:scale-[0.98]"
          >
            {copiedVSCode ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copiedVSCode ? "Copied Command" : "Copy Install Command"}</span>
          </button>
        </div>

        {/* Local CLI */}
        <div className="p-5 rounded-2xl cyber-panel-violet flex flex-col justify-between space-y-4">
          <div>
            <div className="flex items-center justify-between mb-2">
              <span className="text-xs font-bold text-white flex items-center gap-2">
                <Terminal className="w-4 h-4 text-violet-300" />
                <span>Kavach AST CLI</span>
              </span>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-violet-500/20 text-violet-200 border border-violet-400/30 font-medium">
                Zero Cloud Dependency
              </span>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed mb-3">
              Run air-gapped security audits in local pre-commit hooks or local developer shells.
            </p>
            <div className="p-2.5 rounded-xl bg-[#050917] border border-violet-400/25 font-mono text-[11px] text-slate-200">
              <code>pip install kavach-ai &amp;&amp; kavach .</code>
            </div>
          </div>
          <button
            onClick={() => handleCopy(cliSnippet, setCopiedCLI)}
            className="w-full py-2 rounded-xl bg-white/[0.06] hover:bg-white/[0.12] text-white border border-violet-400/30 text-xs font-semibold flex items-center justify-center gap-1.5 transition-all active:scale-[0.98]"
          >
            {copiedCLI ? <Check className="w-3.5 h-3.5 text-sky-400" /> : <Copy className="w-3.5 h-3.5 text-violet-300" />}
            <span>{copiedCLI ? "Copied CLI Guide" : "Copy CLI Commands"}</span>
          </button>
        </div>
      </div>

      {/* GitHub PR Bot Demo Simulation Card */}
      <div className="rounded-2xl cyber-panel p-5 space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-red-500 animate-pulse"></span>
            <span className="text-xs font-bold text-white">PR Bot Simulation: Merge Blocked</span>
          </div>
          <span className="text-xs font-mono text-slate-400">Pull Request #42 • payment_service.py</span>
        </div>
        <div className="p-3.5 rounded-xl bg-[#050917] border border-red-500/30 space-y-2 text-xs">
          <div className="font-semibold text-red-400 flex items-center gap-1.5">
            <ShieldAlert className="w-4 h-4 shrink-0" />
            <span>Kavach AI Security Gate: 1 Critical Vulnerability Detected (CWE-89)</span>
          </div>
          <p className="text-slate-300 leading-relaxed text-[11.5px]">
            Taint propagation found in line 14: User supplied parameter <code className="text-sky-200">merchant_id</code> reaches raw SQL query without parameterization.
          </p>
          <div className="text-[11px] text-sky-300 font-mono bg-sky-500/10 p-2 rounded-lg border border-sky-400/25">
            1-Click Surgical Patch Ready: Parameterized query replacement prepared.
          </div>
        </div>
      </div>
    </div>
  );
}
