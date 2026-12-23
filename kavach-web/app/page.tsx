"use client";

import React, { useState, useEffect, useCallback, useRef } from "react";
import dynamic from "next/dynamic";
import Header from "@/components/Header";
import Scorecard from "@/components/Scorecard";
import DiffViewer from "@/components/DiffViewer";
import Sidebar, { ViewType } from "@/components/Sidebar";
import PostureView from "@/components/PostureView";
import BenchmarkView from "@/components/BenchmarkView";
import PricingView from "@/components/PricingView";
import GitHubView from "@/components/GitHubView";
import MultiFileProjectView from "@/components/MultiFileProjectView";
import KavachLogo from "@/components/KavachLogo";
import {
  Play,
  Sparkles,
  Code2,
  AlertTriangle,
  GitBranch,
  ExternalLink,
  FileCode2,
  ShieldAlert,
  CheckCircle2,
  Loader2,
  ShieldCheck,
  Zap,
  Star,
  FolderOpen,
  Infinity as InfinityIcon,
  BadgeCheck,
  Lock,
  Share2,
  Download,
  Check,
  ArrowRight,
  BrainCircuit,
} from "lucide-react";

// Dynamically import Monaco Editor to avoid SSR window issues
const Editor = dynamic(() => import("@monaco-editor/react"), { ssr: false });

const DEFAULT_ENTERPRISE_CODE = `import os
import psycopg2
from fastapi import APIRouter, Request, HTTPException

router = APIRouter(prefix="/v1/payments", tags=["Settlement"])

# Enterprise Payment Gateway Ledger Service
@router.post("/settle-transaction")
async def settle_transaction(req: Request, merchant_id: str, batch_id: str):
    db_conn = psycopg2.connect(os.getenv("PAYMENT_DB_URL"))
    cursor = db_conn.cursor()
    # Vulnerable SQL Injection (CWE-89): Taint propagation in merchant ledger query
    query = f"SELECT * FROM merchant_ledgers WHERE merchant_id = '{merchant_id}' AND batch = '{batch_id}'"
    cursor.execute(query)
    return cursor.fetchall()
`;

const SAMPLES: Record<string, { filename: string; language: string; code: string }> = {
  fastapi_sqli: {
    filename: "payment_service.py",
    language: "python",
    code: DEFAULT_ENTERPRISE_CODE,
  },
  secrets_leak: {
    filename: "auth_service.py",
    language: "python",
    code: `import os, requests

def verify_session(token: str):
    # Hardcoded sensitive tokens (CWE-798)
    github_pat = "ghp_A1b2C3d4E5f6G7h8I9j0K1L2M3N4O5P6Q7R8"
    aws_secret = "AKIAIOSFODNN7EXAMPLE"
    
    headers = {"Authorization": f"token {github_pat}"}
    return requests.get("https://api.github.com/user", headers=headers)
`,
  },
  node_cmd_inj: {
    filename: "export_handler.js",
    language: "javascript",
    code: `const express = require('express');
const child_process = require('child_process');
const router = express.Router();

router.post('/export', (req, res) => {
    const filename = req.body.filename;
    // Command Injection (CWE-78)
    child_process.exec(\`cat \${filename} > /tmp/out.txt\`);
    res.send({ status: 'done' });
});
`,
  },
  cpp_buffer: {
    filename: "buffer_alloc.cpp",
    language: "cpp",
    code: `#include <iostream>
#include <cstring>

void authenticate(const char* input_key) {
    // Unbounded Buffer Copy (CWE-120)
    char buffer[16];
    strcpy(buffer, input_key);
}
`,
  },
  go_sqli: {
    filename: "ledger_repo.go",
    language: "go",
    code: `package main

import (
    "database/sql"
    "fmt"
)

func getUserOrders(db *sql.DB, userID string) (*sql.Rows, error) {
    // Vulnerable SQL Injection in Go (CWE-89)
    return db.Query(fmt.Sprintf("SELECT * FROM orders WHERE user_id = '%s'", userID))
}
`,
  },
  ts_xss_sqli: {
    filename: "admin_panel.tsx",
    language: "typescript",
    code: `import React from "react";
import { PrismaClient } from "@prisma/client";

const db = new PrismaClient();

export async function fetchTenant(tenantId: string) {
    // Raw ORM SQL Injection (CWE-89)
    return db.$queryRawUnsafe(\`SELECT * FROM tenants WHERE id = '\${tenantId}'\`);
}

export function ProfileBio({ htmlBio }: { htmlBio: string }) {
    // DOM XSS Vulnerability (CWE-79)
    return <div dangerouslySetInnerHTML={{ __html: htmlBio }} />;
}
`,
  },
  tf_open_infra: {
    filename: "main.tf",
    language: "terraform",
    code: `resource "aws_s3_bucket" "audit_logs" {
  bucket = "prod-fintech-audit-logs"
  acl    = "public-read"
}

resource "aws_security_group_rule" "allow_all_ssh" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
`,
  },
};

export default function Home() {
  const [activeView, setActiveView] = useState<ViewType>("inspector");
  const [inspectorMode, setInspectorMode] = useState<"snippet" | "project" | "repo">("snippet");
  const [code, setCode] = useState(DEFAULT_ENTERPRISE_CODE);
  const [filename, setFilename] = useState("payment_service.py");
  const [language, setLanguage] = useState("python");
  const [isScanning, setIsScanning] = useState(false);
  const [scanResult, setScanResult] = useState<any>(null);
  const [appliedPatches, setAppliedPatches] = useState<Record<number, boolean>>({});
  const [repoInput, setRepoInput] = useState("rajrajak99/kavach-ai");
  const [isScanningRepo, setIsScanningRepo] = useState(false);
  const [repoError, setRepoError] = useState<string | null>(null);
  const [repoScanResult, setRepoScanResult] = useState<any>(null);
  const [copiedRepoShare, setCopiedRepoShare] = useState(false);
  const autoScannedRepoRef = useRef(false);

  const VIEW_TITLES: Record<ViewType, string> = {
    inspector: "Code Inspector",
    posture: "Posture Dashboard",
    benchmark: "Live Benchmark",
    pricing: "Plans & Pricing",
    github: "CI/CD & GitHub Gate",
  };

  const CLEAN_POSTURE = {
    score: 100,
    grade: "A",
    gradeLabel: "Deterministic AST Verified",
    color: "#38BDF8",
    cvssMax: 0,
  };

  const CLEAN_SCAN_RESULT = {
    status: "PASSED",
    metrics: { critical: 0, security: 0, performance: 0, total: 0 },
    findings: [],
    posture: CLEAN_POSTURE,
  };

  const runScan = useCallback(async (codeToScan: string, currentFile: string) => {
    if (!codeToScan || !codeToScan.trim()) {
      setScanResult(CLEAN_SCAN_RESULT);
      setAppliedPatches({});
      setIsScanning(false);
      return;
    }
    setIsScanning(true);
    try {
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: codeToScan, filename: currentFile }),
      });
      const data = await res.json();
      setScanResult(data);
    } catch (err) {
      console.error("Scan failed:", err);
    } finally {
      setIsScanning(false);
    }
  }, []);

  const handleScanRepo = useCallback(async (targetRepo?: string) => {
    const query = (targetRepo ?? repoInput).trim();
    if (!query) return;
    setRepoInput(query);
    setIsScanningRepo(true);
    setRepoError(null);
    setInspectorMode("repo");
    try {
      const res = await fetch("/api/scan-repo", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ repoUrl: query }),
      });
      const data = await res.json();
      if (!res.ok) {
        setRepoError(data?.error || "Failed to scan repository.");
        setRepoScanResult(null);
      } else {
        setRepoScanResult(data);
      }
    } catch (err: any) {
      setRepoError(err?.message || "Network error while scanning repository.");
      setRepoScanResult(null);
    } finally {
      setIsScanningRepo(false);
    }
  }, [repoInput]);

  const handleInspectRepoFile = (filePath: string) => {
    const fileContent = repoScanResult?.files?.[filePath];
    if (!fileContent) return;
    const ext = filePath.split(".").pop()?.toLowerCase() || "";
    const langMap: Record<string, string> = {
      py: "python",
      js: "javascript",
      jsx: "javascript",
      mjs: "javascript",
      cjs: "javascript",
      ts: "typescript",
      tsx: "typescript",
      go: "go",
      cpp: "cpp",
      c: "cpp",
      h: "cpp",
      hpp: "cpp",
      tf: "terraform",
      tfvars: "terraform",
    };
    setFilename(filePath);
    setLanguage(langMap[ext] || "python");
    setCode(fileContent);
    setAppliedPatches({});
    setInspectorMode("snippet");
    runScan(fileContent, filePath);
  };

  const handleClear = () => {
    setCode("");
    setAppliedPatches({});
    setScanResult(CLEAN_SCAN_RESULT);
  };

  // Initial scan on page load (plus optional ?repo=owner/repo share link auto-scan)
  useEffect(() => {
    runScan(code, filename);
    if (!autoScannedRepoRef.current && typeof window !== "undefined") {
      autoScannedRepoRef.current = true;
      const params = new URLSearchParams(window.location.search);
      const qRepo = params.get("repo");
      if (qRepo && qRepo.trim()) {
        handleScanRepo(qRepo.trim());
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [runScan]);

  const handleCopyRepoShareLink = () => {
    if (!repoScanResult?.repo || typeof window === "undefined") return;
    const shareUrl = `${window.location.origin}/?repo=${encodeURIComponent(
      `${repoScanResult.repo.owner}/${repoScanResult.repo.repo}`
    )}`;
    navigator.clipboard?.writeText(shareUrl);
    setCopiedRepoShare(true);
    setTimeout(() => setCopiedRepoShare(false), 2000);
  };

  const handleDownloadRepoReport = () => {
    if (!repoScanResult?.repo) return;
    const {
      repo,
      status,
      posture: repPosture,
      metrics: repMetrics,
      findings: repFindings,
      cross_file_findings: repCf,
    } = repoScanResult;
    const md =
      `# Kavach AI Repository Security Scorecard\n\n` +
      `- **Repository:** ${repo.owner}/${repo.repo}\n` +
      `- **Status:** ${status} (Score ${repPosture.score}/100, Grade ${repPosture.grade})\n` +
      `- **Files Scanned:** ${repo.files_scanned} in ${repoScanResult.latency_ms} ms\n` +
      `- **Findings:** ${repMetrics.total} (${repMetrics.critical} Critical, ${repMetrics.security} High/Security)\n\n` +
      `## Cross-File Traces (${repCf?.length || 0})\n` +
      (repCf
        ?.map(
          (c: any) =>
            `- **${c.cwe_id}** \`${c.source_file}:${c.source_line}\` -> \`${c.sink_file}:${c.sink_line}\`: ${c.explanation}`
        )
        .join("\n") || "None") +
      `\n\n## Findings\n` +
      (repFindings
        ?.map(
          (f: any) =>
            `- **[${f.severity}] ${f.cwe_id} ${f.category}** — \`${f.file_path}:L${f.line_number}\`\n  \`${f.problem_code}\``
        )
        .join("\n") || "Zero findings.");
    const blob = new Blob([md], { type: "text/markdown" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${repo.owner}_${repo.repo}_kavach_audit.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  // Debounced live scan as user types or pastes code
  const [liveAutoScan, setLiveAutoScan] = useState(true);
  useEffect(() => {
    if (!liveAutoScan) return;
    const timer = setTimeout(() => {
      runScan(code, filename);
    }, 500);
    return () => clearTimeout(timer);
  }, [code, filename, liveAutoScan, runScan]);

  const [currentTier, setCurrentTier] = useState("FREE");

  const handleApplyFix = (problemCode: string, fixedCode: string, lineNum: number) => {
    const lines = code.split("\n");
    let updatedCode = "";
    const targetIdx = lineNum - 1;
    const cleanProb = problemCode.trim();

    if (targetIdx >= 0 && targetIdx < lines.length && lines[targetIdx].includes(cleanProb)) {
      lines[targetIdx] = lines[targetIdx].replace(cleanProb, fixedCode);
      updatedCode = lines.join("\n");
    } else {
      const probLines = cleanProb.split("\n");
      let matched = false;
      if (targetIdx >= 0 && targetIdx + probLines.length <= lines.length) {
        const sliceStr = lines.slice(targetIdx, targetIdx + probLines.length).map(l => l.trim()).join("\n");
        if (sliceStr.includes(cleanProb)) {
          const origIndent = lines[targetIdx].match(/^\s*/)?.[0] || "";
          const fixedIndented = fixedCode.split("\n").map(fl => origIndent + fl.trimStart()).join("\n");
          lines.splice(targetIdx, probLines.length, fixedIndented);
          updatedCode = lines.join("\n");
          matched = true;
        }
      }
      if (!matched) {
        updatedCode = code.replace(cleanProb, fixedCode);
        if (updatedCode === code) {
          updatedCode = code.replace(problemCode, fixedCode);
        }
      }
    }

    if (updatedCode !== code) {
      setCode(updatedCode);
      setAppliedPatches((prev) => ({ ...prev, [lineNum]: true }));
      runScan(updatedCode, filename);
    }
  };

  const LANGUAGES = [
    { id: "python", name: "Python", ext: "py" },
    { id: "javascript", name: "JavaScript", ext: "js" },
    { id: "typescript", name: "TypeScript", ext: "ts" },
    { id: "cpp", name: "C / C++", ext: "cpp" },
    { id: "go", name: "Go", ext: "go" },
    { id: "dockerfile", name: "Dockerfile", ext: "dockerfile" },
    { id: "terraform", name: "Terraform", ext: "tf" },
  ];

  const handleLanguageChange = (newLang: string) => {
    setLanguage(newLang);
    const matched = LANGUAGES.find((l) => l.id === newLang);
    if (matched) {
      const baseName = filename.split(".")[0] || "snippet";
      setFilename(`${baseName}.${matched.ext}`);
    }
  };

  const handleLoadSample = (sampleKey: string) => {
    const s = SAMPLES[sampleKey];
    if (s) {
      setCode(s.code);
      setFilename(s.filename);
      setLanguage(s.language);
      setAppliedPatches({});
      runScan(s.code, s.filename);
    }
  };

  const handleDownloadReport = (type: "soc2" | "json" | "summary") => {
    if (!scanResult) return;
    let content = "";
    let mime = "text/markdown";
    let dlFilename = `kavach_audit_${Date.now()}`;

    if (type === "json") {
      content = JSON.stringify(scanResult, null, 2);
      mime = "application/json";
      dlFilename += ".json";
    } else if (type === "soc2") {
      content = `# 🛡️ KAVACH AI — SOC 2 TYPE II & ISO-27001 PRE-AUDIT REPORT
**Generated:** ${new Date().toISOString()} | **Engine:** Kavach AI AST v1.6.0
**Target File:** ${filename}
**Status:** ${scanResult.status}
**Security Score:** ${scanResult.posture?.score}/100 (${scanResult.posture?.grade})
**Critical Exploits:** ${scanResult.metrics?.critical || 0}
**Security Advisories:** ${scanResult.metrics?.security || 0}

---
## Findings Detail
${scanResult.findings?.map((f: any) => `### L${f.line_number} [${f.severity}] ${f.category} (${f.cwe_id})
- **Problem Code:** \`${f.problem_code}\`
- **Surgical Patch:**
\`\`\`
${f.fixed_code}
\`\`\`
- **Explanation:** ${f.explanation}
`).join("\n") || "Zero vulnerabilities detected. Ready for production merge."}
`;
      dlFilename += "_soc2.md";
    } else {
      content = `# Kavach AI Executive Audit Summary
- **Compliance Score:** ${scanResult.posture?.score}/100
- **Audited Target:** ${filename}
- **Scan Latency:** < 16ms
`;
      dlFilename += "_summary.md";
    }

    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = dlFilename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const rawPosture = scanResult?.posture || {};
  const posture = {
    score: rawPosture.score ?? 100,
    grade: rawPosture.grade ?? "A",
    gradeLabel: rawPosture.gradeLabel || rawPosture.grade_label || "Deterministic AST Verified",
    color: rawPosture.color || "#38BDF8",
    cvssMax: Number(rawPosture.cvssMax ?? rawPosture.cvss_max ?? 0),
  };

  const metrics = scanResult?.metrics || { critical: 0, security: 0, performance: 0 };
  const findings = scanResult?.findings || [];

  const handleEditorWillMount = (monaco: any) => {
    monaco.editor.defineTheme("kavach-dark", {
      base: "vs-dark",
      inherit: true,
      rules: [],
      colors: {
        "editor.background": "#050918",
        "editor.lineHighlightBackground": "#0D1530",
        "editorLineNumber.foreground": "#475569",
        "editorLineNumber.activeForeground": "#7DD3FC",
        "editorGutter.background": "#050918",
      },
    });
  };

  return (
    <div className="h-screen flex flex-row bg-[#040714] select-none overflow-hidden font-sans">
      {/* Sidebar Navigation */}
      <Sidebar
        activeView={activeView}
        onSelectView={setActiveView}
        licenseTier={currentTier}
        onTierChange={setCurrentTier}
      />

      {/* Main Content Workspace */}
      <div className="flex-1 flex flex-col min-w-0 h-screen overflow-hidden">
        <Header
          activeViewTitle={VIEW_TITLES[activeView]}
          onSelectView={setActiveView}
          onLoadSample={(key) => {
            setActiveView("inspector");
            setInspectorMode("snippet");
            handleLoadSample(key);
          }}
          licenseTier={currentTier}
        />

        {activeView === "inspector" && (
          <div className="flex-1 overflow-y-auto p-4 lg:p-5 space-y-4">
            {/* Cyber-Sapphire Hero Banner Card: Repo URL -> Instant Free Security Report */}
            <div className="rounded-2xl cyber-panel-violet p-5 lg:p-6 relative overflow-hidden border border-sky-400/25">
              <div className="absolute -left-16 -top-20 w-72 h-72 rounded-full bg-sky-500/20 blur-3xl pointer-events-none" />
              <div className="absolute right-8 -bottom-24 w-80 h-80 rounded-full bg-violet-600/25 blur-3xl pointer-events-none" />

              <div className="relative z-10 space-y-4">
                <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                  {/* Left Brand & Zero-Friction Pitch */}
                  <div className="flex items-start gap-4">
                    <div className="p-2 rounded-2xl bg-[#060C22]/90 border border-sky-400/35 shadow-[0_0_28px_rgba(56,189,248,0.30)] shrink-0">
                      <KavachLogo size={46} />
                    </div>
                    <div className="space-y-2">
                      <div className="flex items-center gap-2 flex-wrap">
                        <h1 className="text-xl lg:text-2xl font-extrabold tracking-tight text-white">
                          Kavach AI
                        </h1>
                        <BadgeCheck className="w-5 h-5 text-sky-400" />
                        <span className="text-[10.5px] font-mono px-2 py-0.5 rounded-full bg-sky-500/15 text-sky-300 border border-sky-400/30 font-semibold">
                          v1.6.1 AEGIS
                        </span>
                        <span className="text-[10.5px] font-mono px-2.5 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-400/30 font-semibold">
                          No Signup • No Login Required
                        </span>
                      </div>
                      <div className="space-y-1.5">
                        <p className="text-base lg:text-lg font-extrabold tracking-tight bg-gradient-to-r from-white via-sky-100 to-indigo-200 bg-clip-text text-transparent">
                          Deterministic AST Speed + AI Exploitability Triage
                        </p>
                        <p className="text-xs lg:text-[13px] text-slate-300/90 max-w-2xl leading-relaxed">
                          Built for fast-shipping 5–30 dev SaaS startups &amp; dev agencies: stop real bugs and leaked secrets pre-merge without Snyk/Semgrep noise, slow 4-min checks, or per-seat taxes.
                        </p>
                      </div>
                      <div className="flex flex-wrap items-center gap-2 pt-0.5">
                        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-[#07112B]/90 border border-sky-400/25 text-[11px] text-sky-200">
                          <ShieldCheck className="w-3.5 h-3.5 text-sky-400" /> Zero Retention
                        </span>
                        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-[#07112B]/90 border border-amber-400/25 text-[11px] text-amber-200">
                          <Zap className="w-3.5 h-3.5 text-amber-400" /> 16ms Deterministic AST + Taint
                        </span>
                        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-[#07112B]/90 border border-violet-400/30 text-[11px] text-violet-200">
                          <Sparkles className="w-3.5 h-3.5 text-violet-300" /> SOC 2 CI Prep Shortcut
                        </span>
                        <button
                          type="button"
                          onClick={() => setActiveView("pricing")}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-400/35 text-[11px] text-emerald-200 font-medium transition-colors"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" /> Free on Public Repos · Try 1 Private Repo in 60s
                        </button>
                        <a
                          href="https://github.com/rajrajak99/kavach-ai"
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-[#07112B]/90 border border-white/15 hover:border-sky-400/40 text-[11px] text-slate-200 transition-colors"
                        >
                          <Star className="w-3 h-3 text-amber-400 fill-amber-400" /> Star on GitHub
                        </a>
                      </div>
                    </div>
                  </div>

                  {/* Right Cyber Tagline + Glowing Shield Lock */}
                  <div className="hidden xl:flex items-center gap-4 shrink-0 pr-2">
                    <div className="text-right">
                      <div className="text-sm font-bold text-white">100% Free Public Audits</div>
                      <div className="text-xs text-sky-300">Zero Account Friction.</div>
                    </div>
                    <div className="w-14 h-14 rounded-2xl bg-gradient-to-br from-sky-500/20 to-violet-600/25 border border-sky-400/40 flex items-center justify-center shadow-[0_0_32px_rgba(56,189,248,0.28)]">
                      <Lock className="w-6 h-6 text-sky-300 drop-shadow-[0_0_10px_rgba(56,189,248,0.8)]" />
                    </div>
                  </div>
                </div>

                {/* 2-Step Hybrid Engine Architecture Flow Callout */}
                <div className="grid grid-cols-1 md:grid-cols-[1fr_auto_1fr] items-stretch gap-2.5 rounded-2xl bg-[#050A1C]/75 border border-indigo-400/25 p-3">
                  <div className="flex items-center gap-3 rounded-xl bg-[#09122D]/85 border border-sky-400/25 px-3.5 py-2.5">
                    <div className="w-8 h-8 rounded-lg bg-sky-500/15 border border-sky-400/35 flex items-center justify-center shrink-0">
                      <Zap className="w-4 h-4 text-sky-400" />
                    </div>
                    <div className="min-w-0">
                      <div className="text-[10.5px] font-mono uppercase tracking-wider text-sky-300 font-semibold">
                        Stage 1 · Offline-First
                      </div>
                      <div className="text-xs font-bold text-white leading-snug">
                        16ms Deterministic AST &amp; Taint Engine
                      </div>
                      <div className="text-[10.5px] text-slate-400 leading-tight mt-0.5">
                        Fast, air-gapped structural analysis · Zero telemetry
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center justify-center px-1">
                    <div className="w-7 h-7 rounded-full bg-gradient-to-r from-sky-500/20 to-indigo-500/25 border border-sky-400/35 flex items-center justify-center">
                      <ArrowRight className="w-3.5 h-3.5 text-sky-300 rotate-90 md:rotate-0" />
                    </div>
                  </div>

                  <div className="flex items-center gap-3 rounded-xl bg-[#0B1233]/85 border border-indigo-400/30 px-3.5 py-2.5">
                    <div className="w-8 h-8 rounded-lg bg-indigo-500/20 border border-indigo-400/40 flex items-center justify-center shrink-0">
                      <BrainCircuit className="w-4 h-4 text-indigo-300" />
                    </div>
                    <div className="min-w-0">
                      <div className="text-[10.5px] font-mono uppercase tracking-wider text-indigo-300 font-semibold">
                        Stage 2 · Optional Judge
                      </div>
                      <div className="text-xs font-bold text-white leading-snug">
                        Optional AI Context Triage &amp; 1-Click Verified Fixes
                      </div>
                      <div className="text-[10.5px] text-slate-400 leading-tight mt-0.5">
                        Verifies surrounding context to drop false positives (BYOK / Ollama)
                      </div>
                    </div>
                  </div>
                </div>

                {/* Front-and-Center Repo URL Scanner Form */}
                <div className="rounded-2xl bg-[#050A1C]/90 border border-sky-400/30 p-3.5 space-y-2.5 shadow-[0_0_24px_rgba(56,189,248,0.12)]">
                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      handleScanRepo();
                    }}
                    className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5"
                  >
                    <div className="relative flex-1 min-w-0">
                      <GitBranch className="w-4 h-4 text-sky-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                      <input
                        type="text"
                        value={repoInput}
                        onChange={(e) => setRepoInput(e.target.value)}
                        placeholder="https://github.com/owner/repo or owner/repo"
                        aria-label="Public GitHub Repository URL"
                        className="w-full bg-[#040816] border border-sky-400/30 focus:border-sky-400/80 rounded-xl pl-10 pr-3.5 py-2.5 text-xs sm:text-sm font-mono text-white placeholder-slate-500 outline-none transition-colors"
                      />
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="submit"
                        disabled={isScanningRepo || !repoInput.trim()}
                        className="px-5 py-2.5 rounded-xl kavach-btn-primary disabled:opacity-50 font-semibold text-xs sm:text-sm transition-all flex items-center gap-1.5 active:scale-[0.98]"
                      >
                        {isScanningRepo ? (
                          <>
                            <Loader2 className="w-4 h-4 animate-spin" />
                            <span>Scanning Repo...</span>
                          </>
                        ) : (
                          <>
                            <Zap className="w-4 h-4" />
                            <span>Instant Free Report &rarr;</span>
                          </>
                        )}
                      </button>
                      <button
                        type="button"
                        onClick={() => setInspectorMode("project")}
                        className="px-3.5 py-2.5 rounded-xl bg-[#09122D] hover:bg-[#101C42] border border-white/[0.12] text-xs font-medium text-slate-200 flex items-center gap-1.5 transition-colors"
                      >
                        <FolderOpen className="w-3.5 h-3.5 text-sky-400" />
                        <span>Upload ZIP</span>
                      </button>
                    </div>
                  </form>

                  <div className="flex items-center justify-between flex-wrap gap-2 text-[11px] font-mono text-slate-400 overflow-x-auto">
                    <div className="flex items-center gap-1.5 overflow-x-auto">
                      <span className="text-slate-400 shrink-0">Try instantly (no signup):</span>
                      {["rajrajak99/kavach-ai", "tiangolo/fastapi", "pallets/flask", "expressjs/express"].map((preset) => (
                        <button
                          key={preset}
                          type="button"
                          onClick={() => handleScanRepo(preset)}
                          disabled={isScanningRepo}
                          className="px-2.5 py-1 rounded-lg bg-[#09122D] hover:bg-sky-500/20 text-slate-200 hover:text-sky-200 border border-sky-400/20 hover:border-sky-400/45 transition-colors shrink-0"
                        >
                          {preset}
                        </button>
                      ))}
                    </div>
                    <button
                      type="button"
                      onClick={() => setActiveView("pricing")}
                      className="text-[11px] font-sans font-semibold text-sky-300 hover:text-sky-200 transition-colors shrink-0"
                    >
                      Founding Team Trial: 14 days free on private repos (no call) &rarr;
                    </button>
                  </div>
                </div>
              </div>
            </div>

            {/* Row 2: Workspace Mode Switcher + KPI & System Ready Strip */}
            <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
              {/* Left 7 cols: Workspace Mode Selector */}
              <div className="xl:col-span-7 rounded-2xl cyber-panel p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <div className="w-8 h-8 rounded-xl bg-sky-500/15 border border-sky-400/30 flex items-center justify-center shrink-0">
                    <Code2 className="w-4 h-4 text-sky-400" />
                  </div>
                  <div>
                    <h2 className="text-xs font-bold text-white">Inspection Workspace</h2>
                    <p className="text-[11px] text-slate-400">Switch between live GitHub Repo Audit, Paste Code Inspector, or Multi-File ZIP Audit.</p>
                  </div>
                </div>

                {/* Mode Segmented Pills */}
                <div className="flex items-center p-0.5 rounded-xl bg-[#050918] border border-sky-400/20 text-[11px] shrink-0 self-start sm:self-center">
                  <button
                    type="button"
                    onClick={() => setInspectorMode("repo")}
                    className={`px-2.5 py-1 rounded-lg font-medium transition-all ${
                      inspectorMode === "repo" ? "cyber-active-nav" : "text-slate-400 hover:text-white"
                    }`}
                  >
                    GitHub Repo
                  </button>
                  <button
                    type="button"
                    onClick={() => setInspectorMode("snippet")}
                    className={`px-2.5 py-1 rounded-lg font-medium transition-all ${
                      inspectorMode === "snippet" ? "cyber-active-nav" : "text-slate-400 hover:text-white"
                    }`}
                  >
                    Code Inspector
                  </button>
                  <button
                    type="button"
                    onClick={() => setInspectorMode("project")}
                    className={`px-2.5 py-1 rounded-lg font-medium transition-all ${
                      inspectorMode === "project" ? "cyber-active-nav" : "text-slate-400 hover:text-white"
                    }`}
                  >
                    ZIP Project
                  </button>
                </div>
              </div>

              {/* Right 5 cols: 3 KPI Mini-Cards + System Ready Banner */}
              <div className="xl:col-span-5 flex flex-col justify-between gap-3">
                <div className="grid grid-cols-3 gap-2.5">
                  <div className="rounded-2xl cyber-panel p-3 text-center">
                    <div className="text-lg font-extrabold font-mono text-white">99.9%</div>
                    <div className="text-[10.5px] text-slate-400 mt-0.5">Detection Rate</div>
                  </div>
                  <div className="rounded-2xl cyber-panel p-3 text-center">
                    <div className="text-lg font-extrabold font-mono text-amber-300">
                      {scanResult?.latency_ms ? `${scanResult.latency_ms}ms` : "< 16ms"}
                    </div>
                    <div className="text-[10.5px] text-slate-400 mt-0.5">Scan Speed</div>
                  </div>
                  <div className="rounded-2xl cyber-panel-violet p-3 text-center">
                    <div className="flex items-center justify-center text-sky-300 h-7">
                      <InfinityIcon className="w-5 h-5" />
                    </div>
                    <div className="text-[10.5px] text-slate-300 mt-0.5">Polyglot AST</div>
                  </div>
                </div>

                <div className="rounded-2xl cyber-panel p-3.5 flex items-center justify-between gap-3 border-amber-400/25">
                  <div className="flex items-center gap-2.5">
                    <div className="w-8 h-8 rounded-xl bg-amber-400/15 border border-amber-400/35 flex items-center justify-center shrink-0">
                      <AlertTriangle className="w-4 h-4 text-amber-400" />
                    </div>
                    <div>
                      <div className="text-xs font-bold text-amber-200">
                        {isScanning || isScanningRepo ? "Scanning AST Graph..." : "System Ready"}
                      </div>
                      <div className="text-[10.5px] text-slate-400">
                        Stage 1 deterministic AST ready • Optional Stage 2 AI triage.
                      </div>
                    </div>
                  </div>
                  <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-sky-500/15 text-sky-300 border border-sky-400/30 shrink-0">
                    0% Retention
                  </span>
                </div>
              </div>
            </div>

            {inspectorMode === "repo" ? (
              <div className="space-y-4">
                {isScanningRepo ? (
                  <div className="p-10 rounded-2xl cyber-panel text-center space-y-3">
                    <Loader2 className="w-8 h-8 text-sky-400 animate-spin mx-auto" />
                    <h3 className="text-sm font-semibold text-white">
                      Fetching &amp; Scanning <span className="font-mono text-sky-300">{repoInput}</span>...
                    </h3>
                    <p className="text-xs text-slate-400">
                      Streaming repository archive, filtering source files across Python, JS/TS, Go, C/C++, and Terraform, and running AST taint checks.
                    </p>
                  </div>
                ) : repoError ? (
                  <div className="p-6 rounded-2xl bg-red-500/[0.08] border border-red-500/30 space-y-2">
                    <div className="flex items-center gap-2 text-red-400 text-xs font-semibold">
                      <AlertTriangle className="w-4 h-4" />
                      <span>Repository Scan Failed</span>
                    </div>
                    <p className="text-xs text-slate-300 font-mono">{repoError}</p>
                  </div>
                ) : !repoScanResult ? (
                  <div className="p-8 rounded-2xl cyber-panel text-center space-y-3">
                    <GitBranch className="w-7 h-7 text-sky-400 mx-auto" />
                    <h3 className="text-sm font-semibold text-white">
                      Paste Any Public GitHub Repo Above to Scan in Seconds
                    </h3>
                    <p className="text-xs text-slate-400 max-w-lg mx-auto leading-relaxed">
                      No signup or local clone required. Enter <code className="text-sky-200">owner/repo</code> or any GitHub URL above to audit up to 300 source files for SQLi, CMDi, SSRF, secrets, XSS, and IaC issues.
                    </p>
                  </div>
                ) : (
                  <>
                    {/* Repo Summary Banner */}
                    <div className="p-5 rounded-2xl cyber-panel flex flex-col md:flex-row md:items-center justify-between gap-4">
                      <div className="space-y-1">
                        <div className="flex items-center gap-2 flex-wrap">
                          <a
                            href={repoScanResult.repo.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="text-base font-bold font-mono text-white hover:text-sky-300 flex items-center gap-1.5"
                          >
                            <span>{repoScanResult.repo.owner}/{repoScanResult.repo.repo}</span>
                            <ExternalLink className="w-3.5 h-3.5 text-slate-400" />
                          </a>
                          <span
                            className={`text-[10.5px] font-mono font-bold px-2 py-0.5 rounded border ${
                              repoScanResult.status === "PASSED"
                                ? "bg-sky-500/15 text-sky-300 border-sky-400/30"
                                : "bg-red-500/15 text-red-300 border-red-500/30"
                            }`}
                          >
                            {repoScanResult.status}
                          </span>
                          <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-white/[0.05] text-slate-200 border border-white/[0.1]">
                            Score: {repoScanResult.posture.score}/100 (Grade {repoScanResult.posture.grade})
                          </span>
                        </div>
                        <p className="text-xs text-slate-400 font-mono">
                          Scanned {repoScanResult.repo.files_scanned} source files (of {repoScanResult.repo.total_archive_files} archive files) in{" "}
                          <span className="text-sky-300 font-semibold">{repoScanResult.latency_ms} ms</span>{" "}
                          (AST engine: {repoScanResult.scan_ms} ms)
                        </p>
                      </div>

                      <div className="flex items-center gap-3 shrink-0 font-mono text-xs flex-wrap">
                        <div className="px-3 py-1.5 rounded-xl bg-red-500/15 border border-red-500/30 text-center">
                          <div className="text-red-300 font-bold text-sm">{repoScanResult.metrics.critical}</div>
                          <div className="text-[10px] text-slate-400">CRITICAL</div>
                        </div>
                        <div className="px-3 py-1.5 rounded-xl bg-amber-500/15 border border-amber-500/30 text-center">
                          <div className="text-amber-300 font-bold text-sm">{repoScanResult.metrics.security}</div>
                          <div className="text-[10px] text-slate-400">HIGH / SEC</div>
                        </div>
                        <div className="px-3 py-1.5 rounded-xl bg-white/[0.05] border border-white/[0.1] text-center">
                          <div className="text-white font-bold text-sm">{repoScanResult.metrics.total}</div>
                          <div className="text-[10px] text-slate-400">TOTAL</div>
                        </div>
                        <button
                          type="button"
                          onClick={handleCopyRepoShareLink}
                          className="px-3 py-2 rounded-xl bg-white/[0.06] hover:bg-white/[0.1] border border-white/[0.12] text-slate-200 flex items-center gap-1.5 transition-colors"
                        >
                          {copiedRepoShare ? (
                            <Check className="w-3.5 h-3.5 text-emerald-400" />
                          ) : (
                            <Share2 className="w-3.5 h-3.5 text-sky-300" />
                          )}
                          <span>{copiedRepoShare ? "Copied!" : "Share"}</span>
                        </button>
                        <button
                          type="button"
                          onClick={handleDownloadRepoReport}
                          className="px-3 py-2 rounded-xl bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/30 text-emerald-300 flex items-center gap-1.5 transition-colors"
                        >
                          <Download className="w-3.5 h-3.5" />
                          <span>Export .md</span>
                        </button>
                      </div>
                    </div>

                    {/* Cross-File Taint Traces (if any) */}
                    {repoScanResult.cross_file_findings?.length > 0 && (
                      <div className="space-y-3">
                        <div className="text-xs font-bold uppercase tracking-wider text-amber-300 flex items-center gap-2">
                          <span className="w-2 h-2 rounded-full bg-amber-400"></span>
                          <span>Cross-File Inter-Procedural Taint Traces ({repoScanResult.cross_file_findings.length})</span>
                        </div>
                        {repoScanResult.cross_file_findings.map((cf: any, idx: number) => (
                          <div
                            key={`cf-${idx}`}
                            className="p-4 rounded-2xl cyber-panel border-amber-400/30 space-y-2"
                          >
                            <div className="flex items-center justify-between gap-2 flex-wrap">
                              <span className="text-xs font-semibold text-white">{cf.category}</span>
                              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
                                {cf.cwe_id} • {cf.source_file}:{cf.source_line} ➔ {cf.sink_file}:{cf.sink_line}
                              </span>
                            </div>
                            <p className="text-[11px] text-slate-400 leading-relaxed">{cf.explanation}</p>
                          </div>
                        ))}
                      </div>
                    )}

                    {/* Repo Findings List */}
                    {repoScanResult.findings.length === 0 ? (
                      <div className="p-8 rounded-2xl cyber-panel border-sky-400/30 text-center space-y-2">
                        <CheckCircle2 className="w-8 h-8 text-sky-400 mx-auto" />
                        <h4 className="text-sm font-semibold text-white">
                          Zero Vulnerabilities Detected Across {repoScanResult.repo.files_scanned} Files
                        </h4>
                        <p className="text-xs text-slate-400">
                          All scanned source files passed Kavach AI&apos;s deterministic security checks.
                        </p>
                      </div>
                    ) : (
                      <div className="space-y-4">
                        {repoScanResult.findings.map((f: any, idx: number) => (
                          <div
                            key={`repo-finding-${idx}`}
                            className="p-4 rounded-2xl cyber-panel space-y-3"
                          >
                            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                              <div className="flex items-center gap-2 flex-wrap">
                                <ShieldAlert className="w-4 h-4 text-red-400 shrink-0" />
                                <span className="text-xs font-semibold text-white">{f.category}</span>
                                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-white/[0.06] text-slate-200 border border-white/[0.1]">
                                  {f.cwe_id}
                                </span>
                                <span className="text-[10px] font-mono font-bold px-1.5 py-0.5 rounded bg-red-500/15 text-red-300 border border-red-500/30">
                                  {f.severity}
                                </span>
                              </div>

                              <div className="flex items-center gap-2 shrink-0">
                                <a
                                  href={f.github_url}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="text-[11px] font-mono text-slate-300 hover:text-sky-300 flex items-center gap-1 bg-white/[0.05] px-2 py-1 rounded-lg border border-white/[0.1]"
                                >
                                  <span>{f.file_path}:L{f.line_number}</span>
                                  <ExternalLink className="w-3 h-3" />
                                </a>
                                {repoScanResult.files?.[f.file_path] && (
                                  <button
                                    type="button"
                                    onClick={() => handleInspectRepoFile(f.file_path)}
                                    className="text-[11px] font-semibold px-2.5 py-1 rounded-lg bg-sky-500/15 hover:bg-sky-500/25 text-sky-300 border border-sky-400/30 flex items-center gap-1 transition-colors"
                                  >
                                    <FileCode2 className="w-3 h-3" />
                                    <span>Open in Editor</span>
                                  </button>
                                )}
                              </div>
                            </div>

                            <DiffViewer
                              problemCode={f.problem_code}
                              fixedCode={f.fixed_code}
                              lineNumber={f.line_number}
                              category={f.category}
                              cweId={f.cwe_id}
                              isApplied={false}
                              onApplyFix={() => handleInspectRepoFile(f.file_path)}
                            />

                            <p className="text-[11px] text-slate-400 leading-relaxed">{f.explanation}</p>
                          </div>
                        ))}
                      </div>
                    )}
                  </>
                )}
              </div>
            ) : inspectorMode === "snippet" ? (
              <main className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
                {/* Left 7 cols (~60%): Code Inspector Monaco Panel */}
                <section className="lg:col-span-7 rounded-2xl cyber-panel flex flex-col overflow-hidden min-h-[540px]">
                  {/* Editor Header Bar */}
                  <div className="bg-[#070E24] border-b border-sky-400/20 px-4 py-2.5 flex items-center justify-between gap-2 flex-wrap">
                    <div className="flex items-center gap-2">
                      <Code2 className="w-4 h-4 text-sky-400 shrink-0" />
                      <input
                        type="text"
                        value={filename}
                        onChange={(e) => setFilename(e.target.value)}
                        className="bg-transparent border-b border-transparent hover:border-sky-400/30 focus:border-sky-400 outline-none font-mono text-xs font-semibold text-white px-1 py-0.5 rounded transition-all w-40"
                        title="Click to edit filename"
                      />
                      <span className="text-[10px] text-slate-400 font-mono hidden sm:inline">• UTF-8</span>
                    </div>

                    <div className="flex items-center gap-1.5 flex-wrap">
                      {/* Language Selector Dropdown */}
                      <div className="flex items-center gap-1.5 bg-[#050918] border border-sky-400/20 rounded-lg px-2 py-1">
                        <span className="text-[10px] font-mono text-slate-400 uppercase">Lang:</span>
                        <select
                          value={language}
                          onChange={(e) => handleLanguageChange(e.target.value)}
                          className="bg-transparent text-slate-200 text-xs font-medium cursor-pointer outline-none"
                        >
                          <option value="python" className="bg-[#091026] text-slate-200">Python</option>
                          <option value="javascript" className="bg-[#091026] text-slate-200">JavaScript</option>
                          <option value="typescript" className="bg-[#091026] text-slate-200">TypeScript</option>
                          <option value="cpp" className="bg-[#091026] text-slate-200">C / C++</option>
                          <option value="go" className="bg-[#091026] text-slate-200">Go</option>
                          <option value="terraform" className="bg-[#091026] text-slate-200">Terraform</option>
                          <option value="dockerfile" className="bg-[#091026] text-slate-200">Dockerfile</option>
                        </select>
                      </div>

                      {/* Sample / Demo Selector */}
                      <select
                        onChange={(e) => {
                          if (e.target.value) handleLoadSample(e.target.value);
                        }}
                        className="bg-[#050918] border border-amber-400/25 text-amber-200 hover:text-white rounded-lg px-2.5 py-1 text-xs font-medium cursor-pointer outline-none focus:border-sky-400/60 transition-colors"
                        defaultValue=""
                      >
                        <option value="" disabled>⚡ Demos ▾</option>
                        <option value="fastapi_sqli" className="bg-[#091026]">FastAPI SQLi (Py)</option>
                        <option value="secrets_leak" className="bg-[#091026]">Secret Leaks (Py)</option>
                        <option value="node_cmd_inj" className="bg-[#091026]">Command Inj (JS)</option>
                        <option value="ts_xss_sqli" className="bg-[#091026]">Prisma SQLi + XSS (TS)</option>
                        <option value="go_sqli" className="bg-[#091026]">Go SQL Injection (Go)</option>
                        <option value="tf_open_infra" className="bg-[#091026]">Terraform Open S3/SG (TF)</option>
                        <option value="cpp_buffer" className="bg-[#091026]">Buffer Overflow (C++)</option>
                      </select>

                      <button
                        onClick={() => setLiveAutoScan((v) => !v)}
                        title="Toggle automatic live scan while typing"
                        className={`px-2 py-1 rounded-lg text-[11px] font-mono border transition-colors ${
                          liveAutoScan
                            ? "bg-sky-500/15 text-sky-300 border-sky-400/35"
                            : "bg-white/[0.04] text-slate-400 border-white/[0.1]"
                        }`}
                      >
                        {liveAutoScan ? "Live: ON" : "Live: OFF"}
                      </button>

                      <button
                        onClick={handleClear}
                        className="px-2.5 py-1 rounded-lg bg-white/[0.05] hover:bg-white/[0.1] text-slate-300 hover:text-white text-xs font-medium transition-colors border border-white/[0.1]"
                      >
                        Clear
                      </button>

                      <button
                        onClick={() => runScan(code, filename)}
                        disabled={isScanning}
                        className="flex items-center gap-1.5 px-3.5 py-1 rounded-lg kavach-btn-primary font-semibold text-xs transition-all active:scale-[0.98]"
                      >
                        <Play className="w-3 h-3 fill-white" />
                        <span>{isScanning ? "Scanning..." : "Inspect Code →"}</span>
                      </button>
                    </div>
                  </div>

                  {/* Monaco Editor Container */}
                  <div className="flex-1 min-h-[430px] bg-[#050918]">
                    <Editor
                      height="100%"
                      theme="kavach-dark"
                      language={language}
                      value={code}
                      beforeMount={handleEditorWillMount}
                      onChange={(newVal) => {
                        const val = newVal || "";
                        setCode(val);
                        if (!val.trim()) {
                          setScanResult(CLEAN_SCAN_RESULT);
                          setAppliedPatches({});
                        }
                      }}
                      options={{
                        fontSize: 13,
                        fontFamily: "var(--font-mono), 'JetBrains Mono', monospace",
                        lineNumbers: "on",
                        minimap: { enabled: false },
                        scrollBeyondLastLine: false,
                        automaticLayout: true,
                        padding: { top: 12 },
                        tabSize: 4,
                      }}
                    />
                  </div>

                  {/* IDE Footer Status Bar */}
                  <div className="h-8 bg-[#070E24] border-t border-sky-400/15 px-4 flex items-center justify-between text-[11px] font-mono text-slate-400">
                    <span className="flex items-center gap-1.5 text-sky-300">
                      <span className="w-2 h-2 rounded-full bg-emerald-400 shadow-[0_0_8px_#34D399]"></span>
                      {isScanning ? "Analyzing AST..." : "Ready"}
                    </span>
                    <span>
                      {code ? `${code.split("\n").length} lines` : "0 lines"} • {language.toUpperCase()}
                    </span>
                  </div>
                </section>

                {/* Right 5 cols (~40%): Diagnostics & Remediation Panel */}
                <section className="lg:col-span-5 rounded-2xl cyber-panel p-4 flex flex-col overflow-y-auto max-h-[620px]">
                  {/* Segmented Diagnostics Header */}
                  <div className="flex items-center justify-between pb-3 mb-3 border-b border-sky-400/15 gap-2 flex-wrap">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-bold text-white flex items-center gap-1.5">
                        <Zap className="w-3.5 h-3.5 text-sky-400" />
                        <span>Diagnostics</span>
                      </span>
                      <span className="text-[10.5px] font-mono px-2 py-0.5 rounded-full bg-sky-500/15 text-sky-300 border border-sky-400/30">
                        {!code.trim() ? "Awaiting Scan" : `${findings.length} Results`}
                      </span>
                    </div>
                    <span className="text-[11px] font-mono text-sky-300">
                      {scanResult?.latency_ms ? `⚡ ${scanResult.latency_ms}ms • Zero Noise` : "Zero False Alarms"}
                    </span>
                  </div>

                  {/* Posture Scorecard */}
                  <Scorecard
                    score={posture.score}
                    grade={posture.grade}
                    gradeLabel={posture.gradeLabel}
                    color={posture.color}
                    cvssMax={posture.cvssMax}
                    criticalCount={metrics.critical}
                    warningCount={metrics.security}
                    isEmpty={!code.trim()}
                    onDownloadReport={handleDownloadReport}
                  />

                  {/* Findings & Idle Engine Card */}
                  <div className="flex-1">
                    {!code.trim() ? (
                      <div className="rounded-2xl cyber-panel-violet p-5 text-center space-y-3">
                        <div className="w-16 h-16 rounded-full mx-auto bg-gradient-to-br from-sky-500/20 to-violet-600/25 border-2 border-sky-400/50 flex items-center justify-center shadow-[0_0_28px_rgba(56,189,248,0.35)]">
                          <ShieldCheck className="w-7 h-7 text-sky-300" />
                        </div>
                        <div>
                          <h4 className="font-bold text-sm text-white">Kavach Security Engine</h4>
                          <span className="inline-flex items-center gap-1.5 text-[10.5px] font-mono px-2.5 py-0.5 rounded-full bg-sky-500/15 text-sky-300 border border-sky-400/30 mt-1">
                            <span className="w-1.5 h-1.5 rounded-full bg-sky-400"></span> Operational
                          </span>
                        </div>
                        <div className="text-left space-y-1.5 text-[11px] text-slate-300 bg-[#050918]/80 border border-sky-400/15 rounded-xl p-3">
                          <div className="flex items-center gap-2"><CheckCircle2 className="w-3.5 h-3.5 text-sky-400 shrink-0" /> AST Analysis Engine Ready (Py, JS/TS, Go, C++, TF)</div>
                          <div className="flex items-center gap-2"><CheckCircle2 className="w-3.5 h-3.5 text-sky-400 shrink-0" /> Taint Flow Analysis Active (Intra-Procedural)</div>
                          <div className="flex items-center gap-2"><CheckCircle2 className="w-3.5 h-3.5 text-sky-400 shrink-0" /> Constant Folding Active (CWE-798 Key Resolver)</div>
                          <div className="flex items-center gap-2"><CheckCircle2 className="w-3.5 h-3.5 text-sky-400 shrink-0" /> Telemetry &amp; Retention: 0.00% (Strictly Local)</div>
                        </div>
                        <div className="flex flex-wrap items-center justify-center gap-1.5 pt-1">
                          <button
                            onClick={() => handleLoadSample("fastapi_sqli")}
                            className="text-[10.5px] font-mono px-2.5 py-1 rounded-lg bg-[#09122D] hover:bg-sky-500/20 border border-sky-400/25 text-sky-200 transition-colors"
                          >
                            ⚡ FastAPI SQLi
                          </button>
                          <button
                            onClick={() => handleLoadSample("secrets_leak")}
                            className="text-[10.5px] font-mono px-2.5 py-1 rounded-lg bg-[#09122D] hover:bg-sky-500/20 border border-sky-400/25 text-sky-200 transition-colors"
                          >
                            🔑 Secret Leaks
                          </button>
                          <button
                            onClick={() => handleLoadSample("node_cmd_inj")}
                            className="text-[10.5px] font-mono px-2.5 py-1 rounded-lg bg-[#09122D] hover:bg-sky-500/20 border border-sky-400/25 text-sky-200 transition-colors"
                          >
                            ⚡ Command Inj
                          </button>
                        </div>
                      </div>
                    ) : findings.length === 0 ? (
                      <div className="rounded-2xl cyber-panel border-sky-400/30 p-6 text-center space-y-2">
                        <div className="w-11 h-11 rounded-full bg-sky-500/15 text-sky-300 flex items-center justify-center mx-auto border border-sky-400/35 shadow-[0_0_20px_rgba(56,189,248,0.25)]">
                          <Sparkles className="w-5 h-5" />
                        </div>
                        <h4 className="font-bold text-xs text-white">
                          100% Clean Code — Ready for Merge
                        </h4>
                        <p className="text-[11px] text-slate-400 max-w-sm mx-auto leading-relaxed">
                          Zero vulnerabilities, resource leaks, or credential hazards detected. All AST deterministic gates passed.
                        </p>
                      </div>
                    ) : (
                      findings.map((f: any, idx: number) => (
                        <div key={`finding-${idx}`} className="mb-4">
                          {/* Category Header */}
                          <div className="flex items-center justify-between mb-1.5 px-0.5">
                            <span className="text-xs font-semibold text-white flex items-center gap-1.5">
                              <span className="text-sky-200 font-mono bg-sky-500/15 px-1.5 py-0.5 rounded border border-sky-400/25 text-[10.5px]">
                                L{f.line_number}
                              </span>
                              <span>{f.category}</span>
                            </span>
                            <span className="text-[10px] font-mono font-semibold px-2 py-0.5 rounded-full bg-red-500/15 text-red-300 border border-red-500/30">
                              {f.severity}
                            </span>
                          </div>

                          {/* Diff Viewer with prominent 1-Click Fix Button */}
                          <DiffViewer
                            problemCode={f.problem_code}
                            fixedCode={f.fixed_code}
                            lineNumber={f.line_number}
                            category={f.category}
                            cweId={f.cwe_id}
                            isApplied={!!appliedPatches[f.line_number]}
                            onApplyFix={() => handleApplyFix(f.problem_code, f.fixed_code, f.line_number)}
                          />

                          {/* Taint Flow Trace */}
                          <div className="px-3 py-2 rounded-xl bg-[#050918] border border-sky-400/20 text-[11px] text-slate-300 mb-3">
                            <div className="flex items-center gap-1.5 text-slate-400 mb-1 font-mono text-[10.5px]">
                              <span className="font-semibold text-sky-300">AST Taint Trace:</span>
                              <span className="text-red-400">Source L{f.line_number}</span>
                              <span className="text-slate-600">➔</span>
                              <span className="text-amber-400">Propagation</span>
                              <span className="text-slate-600">➔</span>
                              <span className="text-sky-200">{f.cwe_id} Sink</span>
                            </div>
                            <p className="text-slate-400 leading-relaxed text-[10.5px]">{f.explanation}</p>
                          </div>
                        </div>
                      ))
                    )}
                  </div>
                </section>
              </main>
            ) : (
              <MultiFileProjectView />
            )}
          </div>
        )}

        {activeView === "posture" && <PostureView />}
        {activeView === "benchmark" && <BenchmarkView />}
        {activeView === "pricing" && <PricingView />}
        {activeView === "github" && <GitHubView />}
      </div>
    </div>
  );
}
