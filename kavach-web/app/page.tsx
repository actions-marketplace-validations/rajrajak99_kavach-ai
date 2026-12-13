"use client";

import React, { useState, useEffect, useCallback } from "react";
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
import { Play, RotateCcw, Sparkles, Code2, AlertTriangle, ChevronDown, GitBranch, ExternalLink, FileCode2, ShieldAlert, CheckCircle2, Loader2 } from "lucide-react";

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
    color: "#10B981",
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

  // Initial scan on page load
  useEffect(() => {
    runScan(code, filename);
  }, [runScan]);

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
    color: rawPosture.color || "#22C58B",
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
        "editor.background": "#09090B",
        "editor.lineHighlightBackground": "#111114",
        "editorLineNumber.foreground": "#52525B",
        "editorLineNumber.activeForeground": "#FAFAFA",
        "editorGutter.background": "#09090B",
      },
    });
  };

  return (
    <div className="h-screen flex flex-row bg-[#06080F] select-none overflow-hidden font-sans">
      {/* Sidebar Navigation */}
      <Sidebar
        activeView={activeView}
        onSelectView={setActiveView}
        licenseTier={currentTier}
        onTierChange={setCurrentTier}
      />

      {/* Main Content Workspace */}
      <div className="flex-1 flex flex-col min-w-0 h-screen overflow-hidden">
        <Header activeViewTitle={VIEW_TITLES[activeView]} />

        {activeView === "inspector" && (
          <div className="flex-1 flex flex-col overflow-hidden">
            {/* Scan Any Public GitHub Repo URL Hero Bar */}
            <div className="bg-[#0B0D11] border-b border-emerald-500/20 px-4 sm:px-6 py-2.5 flex flex-col xl:flex-row xl:items-center justify-between gap-2.5 shrink-0">
              <div className="flex items-center gap-2.5 flex-1 min-w-0">
                <div className="flex items-center gap-1.5 text-emerald-400 shrink-0">
                  <GitBranch className="w-4 h-4" />
                  <span className="text-[11px] font-semibold uppercase tracking-wider hidden sm:inline">
                    Scan Public GitHub Repo:
                  </span>
                </div>
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    handleScanRepo();
                  }}
                  className="flex items-center gap-2 flex-1 max-w-2xl"
                >
                  <input
                    type="text"
                    value={repoInput}
                    onChange={(e) => setRepoInput(e.target.value)}
                    placeholder="Enter any public GitHub repo (e.g. owner/repo or https://github.com/owner/repo)"
                    className="flex-1 min-w-0 bg-[#0B0F19] border border-white/[0.12] focus:border-emerald-500/60 rounded-lg px-3 py-1.5 text-xs font-mono text-white placeholder-zinc-500 outline-none transition-colors"
                  />
                  <button
                    type="submit"
                    disabled={isScanningRepo || !repoInput.trim()}
                    className="px-3.5 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-zinc-950 font-semibold text-xs shadow-sm transition-all flex items-center gap-1.5 shrink-0 active:scale-[0.98]"
                  >
                    {isScanningRepo ? (
                      <>
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        <span>Scanning...</span>
                      </>
                    ) : (
                      <>
                        <Play className="w-3.5 h-3.5 fill-zinc-950" />
                        <span>Scan Repo in 5s</span>
                      </>
                    )}
                  </button>
                </form>
              </div>

              <div className="flex items-center gap-1.5 text-[10.5px] font-mono text-zinc-400 overflow-x-auto">
                <span className="text-zinc-500 shrink-0">Try:</span>
                {["rajrajak99/kavach-ai", "tiangolo/fastapi", "pallets/flask", "expressjs/express"].map((preset) => (
                  <button
                    key={preset}
                    type="button"
                    onClick={() => handleScanRepo(preset)}
                    disabled={isScanningRepo}
                    className="px-2 py-0.5 rounded bg-white/[0.04] hover:bg-emerald-500/15 hover:text-emerald-400 border border-white/[0.08] hover:border-emerald-500/30 transition-colors shrink-0"
                  >
                    {preset}
                  </button>
                ))}
              </div>
            </div>

            {/* Mode Switcher Bar */}
            <div className="h-10 bg-[#0B0F19] border-b border-white/[0.08] px-4 sm:px-6 flex items-center justify-between shrink-0">
              <div className="flex items-center gap-2 text-xs">
                <span className="font-mono text-zinc-500 uppercase tracking-wider text-[10px]">Workspace Mode:</span>
                <span className="font-medium text-[#FAFAFA] font-mono text-xs">
                  {inspectorMode === "repo"
                    ? "Live GitHub Repository Scanner"
                    : inspectorMode === "snippet"
                    ? "Single File / Monaco Editor"
                    : "Multi-File Project & SCA Matrix"}
                </span>
              </div>

              {/* Segmented Control */}
              <div className="flex items-center p-0.5 rounded-lg bg-white/[0.04] border border-white/[0.08] text-xs">
                <button
                  onClick={() => setInspectorMode("repo")}
                  className={`px-3 py-1 rounded-md text-xs font-medium transition-all ${
                    inspectorMode === "repo"
                      ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/30 shadow-sm font-semibold"
                      : "text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  GitHub Repo URL
                </button>
                <button
                  onClick={() => setInspectorMode("snippet")}
                  className={`px-3 py-1 rounded-md text-xs font-medium transition-all ${
                    inspectorMode === "snippet"
                      ? "bg-white/[0.08] text-white shadow-sm font-semibold"
                      : "text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  Single File / Snippet
                </button>
                <button
                  onClick={() => setInspectorMode("project")}
                  className={`px-3 py-1 rounded-md text-xs font-medium transition-all ${
                    inspectorMode === "project"
                      ? "bg-white/[0.08] text-white shadow-sm font-semibold"
                      : "text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  Project / Multi-File (.zip)
                </button>
              </div>
            </div>

            {inspectorMode === "repo" ? (
              <div className="flex-1 overflow-y-auto p-5 lg:p-6 bg-[#06080F]">
                <div className="max-w-6xl mx-auto space-y-5">
                  {isScanningRepo ? (
                    <div className="p-10 rounded-xl bg-[#0B0F19] border border-white/[0.08] text-center space-y-3 card-top-shine">
                      <Loader2 className="w-8 h-8 text-emerald-400 animate-spin mx-auto" />
                      <h3 className="text-sm font-semibold text-white">
                        Fetching &amp; Scanning <span className="font-mono text-emerald-400">{repoInput}</span>...
                      </h3>
                      <p className="text-xs text-zinc-400">
                        Streaming repository archive, filtering source files across Python, JS/TS, Go, C/C++, and Terraform, and running AST taint checks.
                      </p>
                    </div>
                  ) : repoError ? (
                    <div className="p-6 rounded-xl bg-red-500/[0.06] border border-red-500/30 space-y-2">
                      <div className="flex items-center gap-2 text-red-400 text-xs font-semibold">
                        <AlertTriangle className="w-4 h-4" />
                        <span>Repository Scan Failed</span>
                      </div>
                      <p className="text-xs text-zinc-300 font-mono">{repoError}</p>
                    </div>
                  ) : !repoScanResult ? (
                    <div className="p-8 rounded-xl bg-[#0B0F19] border border-white/[0.08] text-center space-y-3 card-top-shine">
                      <GitBranch className="w-7 h-7 text-emerald-400 mx-auto" />
                      <h3 className="text-sm font-semibold text-white">
                        Paste Any Public GitHub Repo Above to Scan in Seconds
                      </h3>
                      <p className="text-xs text-zinc-400 max-w-lg mx-auto leading-relaxed">
                        No signup or local clone required. Enter <code className="text-zinc-200">owner/repo</code> or any GitHub URL above to audit up to 300 source files for SQLi, CMDi, SSRF, secrets, XSS, and IaC issues.
                      </p>
                    </div>
                  ) : (
                    <>
                      {/* Repo Summary Banner */}
                      <div className="p-5 rounded-xl bg-[#0B0F19] border border-white/[0.08] flex flex-col md:flex-row md:items-center justify-between gap-4 card-top-shine">
                        <div className="space-y-1">
                          <div className="flex items-center gap-2 flex-wrap">
                            <a
                              href={repoScanResult.repo.url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="text-base font-bold font-mono text-white hover:text-emerald-400 flex items-center gap-1.5"
                            >
                              <span>{repoScanResult.repo.owner}/{repoScanResult.repo.repo}</span>
                              <ExternalLink className="w-3.5 h-3.5 text-zinc-400" />
                            </a>
                            <span
                              className={`text-[10.5px] font-mono font-bold px-2 py-0.5 rounded border ${
                                repoScanResult.status === "PASSED"
                                  ? "bg-emerald-500/15 text-emerald-400 border-emerald-500/30"
                                  : "bg-red-500/15 text-red-400 border-red-500/30"
                              }`}
                            >
                              {repoScanResult.status}
                            </span>
                            <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-white/[0.05] text-zinc-300 border border-white/[0.08]">
                              Score: {repoScanResult.posture.score}/100 (Grade {repoScanResult.posture.grade})
                            </span>
                          </div>
                          <p className="text-xs text-zinc-400 font-mono">
                            Scanned {repoScanResult.repo.files_scanned} source files (of {repoScanResult.repo.total_archive_files} archive files) in{" "}
                            <span className="text-emerald-400 font-semibold">{repoScanResult.latency_ms} ms</span>{" "}
                            (AST engine: {repoScanResult.scan_ms} ms)
                          </p>
                        </div>

                        <div className="flex items-center gap-3 shrink-0 font-mono text-xs">
                          <div className="px-3 py-1.5 rounded-lg bg-red-500/10 border border-red-500/20 text-center">
                            <div className="text-red-400 font-bold text-sm">{repoScanResult.metrics.critical}</div>
                            <div className="text-[10px] text-zinc-400">CRITICAL</div>
                          </div>
                          <div className="px-3 py-1.5 rounded-lg bg-amber-500/10 border border-amber-500/20 text-center">
                            <div className="text-amber-400 font-bold text-sm">{repoScanResult.metrics.security}</div>
                            <div className="text-[10px] text-zinc-400">HIGH / SEC</div>
                          </div>
                          <div className="px-3 py-1.5 rounded-lg bg-white/[0.04] border border-white/[0.08] text-center">
                            <div className="text-white font-bold text-sm">{repoScanResult.metrics.total}</div>
                            <div className="text-[10px] text-zinc-400">TOTAL</div>
                          </div>
                        </div>
                      </div>

                      {/* Cross-File Taint Traces (if any) */}
                      {repoScanResult.cross_file_findings?.length > 0 && (
                        <div className="space-y-3">
                          <div className="text-xs font-semibold uppercase tracking-wider text-amber-400 flex items-center gap-2">
                            <span className="w-2 h-2 rounded-full bg-amber-400"></span>
                            <span>Cross-File Inter-Procedural Taint Traces ({repoScanResult.cross_file_findings.length})</span>
                          </div>
                          {repoScanResult.cross_file_findings.map((cf: any, idx: number) => (
                            <div
                              key={`cf-${idx}`}
                              className="p-4 rounded-xl bg-[#111114] border border-amber-500/25 space-y-2 card-top-shine"
                            >
                              <div className="flex items-center justify-between gap-2 flex-wrap">
                                <span className="text-xs font-semibold text-white">{cf.category}</span>
                                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
                                  {cf.cwe_id} • {cf.source_file}:{cf.source_line} ➔ {cf.sink_file}:{cf.sink_line}
                                </span>
                              </div>
                              <p className="text-[11px] text-zinc-400 leading-relaxed">{cf.explanation}</p>
                            </div>
                          ))}
                        </div>
                      )}

                      {/* Repo Findings List */}
                      {repoScanResult.findings.length === 0 ? (
                        <div className="p-8 rounded-xl bg-emerald-500/[0.04] border border-emerald-500/20 text-center space-y-2">
                          <CheckCircle2 className="w-8 h-8 text-emerald-400 mx-auto" />
                          <h4 className="text-sm font-semibold text-white">
                            Zero Vulnerabilities Detected Across {repoScanResult.repo.files_scanned} Files
                          </h4>
                          <p className="text-xs text-zinc-400">
                            All scanned source files passed Kavach AI&apos;s deterministic security checks.
                          </p>
                        </div>
                      ) : (
                        <div className="space-y-4">
                          {repoScanResult.findings.map((f: any, idx: number) => (
                            <div
                              key={`repo-finding-${idx}`}
                              className="p-4 rounded-xl bg-[#0B0F19] border border-white/[0.08] space-y-3 card-top-shine"
                            >
                              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                                <div className="flex items-center gap-2 flex-wrap">
                                  <ShieldAlert className="w-4 h-4 text-red-400 shrink-0" />
                                  <span className="text-xs font-semibold text-white">{f.category}</span>
                                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-white/[0.06] text-zinc-300 border border-white/[0.08]">
                                    {f.cwe_id}
                                  </span>
                                  <span className="text-[10px] font-mono font-bold px-1.5 py-0.5 rounded bg-red-500/15 text-red-400 border border-red-500/25">
                                    {f.severity}
                                  </span>
                                </div>

                                <div className="flex items-center gap-2 shrink-0">
                                  <a
                                    href={f.github_url}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="text-[11px] font-mono text-zinc-300 hover:text-emerald-400 flex items-center gap-1 bg-white/[0.04] px-2 py-1 rounded border border-white/[0.08]"
                                  >
                                    <span>{f.file_path}:L{f.line_number}</span>
                                    <ExternalLink className="w-3 h-3" />
                                  </a>
                                  {repoScanResult.files?.[f.file_path] && (
                                    <button
                                      type="button"
                                      onClick={() => handleInspectRepoFile(f.file_path)}
                                      className="text-[11px] font-semibold px-2.5 py-1 rounded bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-400 border border-emerald-500/30 flex items-center gap-1 transition-colors"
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

                              <p className="text-[11px] text-zinc-400 leading-relaxed">{f.explanation}</p>
                            </div>
                          ))}
                        </div>
                      )}
                    </>
                  )}
                </div>
              </div>
            ) : inspectorMode === "snippet" ? (
              <main className="flex-1 flex flex-col lg:flex-row overflow-hidden">
                {/* Left 60%: Monaco Editor Panel */}
                <section className="w-full lg:w-[60%] border-r border-white/[0.08] flex flex-col bg-[#06080F]">
                  {/* Editor Header Bar */}
                  <div className="h-10 bg-[#0B0F19] border-b border-white/[0.08] px-4 flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <span className="w-2 h-2 rounded-full bg-emerald-500"></span>
                      <input
                        type="text"
                        value={filename}
                        onChange={(e) => setFilename(e.target.value)}
                        className="bg-transparent border-b border-transparent hover:border-white/[0.15] focus:border-emerald-500/60 outline-none font-mono text-xs font-medium text-white px-1 py-0.5 rounded transition-all w-44"
                        title="Click to edit filename"
                      />
                      <span className="text-[10px] text-zinc-500 font-mono">• UTF-8</span>
                    </div>

                    <div className="flex items-center gap-2">
                      {/* Language Selector Dropdown */}
                      <div className="flex items-center gap-1.5 bg-[#06080F] border border-white/[0.08] rounded px-2 py-0.5">
                        <span className="text-[10px] font-mono text-zinc-500 uppercase">Lang:</span>
                        <select
                          value={language}
                          onChange={(e) => handleLanguageChange(e.target.value)}
                          className="bg-transparent text-zinc-300 text-xs font-medium cursor-pointer outline-none"
                        >
                          <option value="python" className="bg-[#0B0F19] text-zinc-200">Python</option>
                          <option value="javascript" className="bg-[#0B0F19] text-zinc-200">JavaScript</option>
                          <option value="typescript" className="bg-[#0B0F19] text-zinc-200">TypeScript</option>
                          <option value="cpp" className="bg-[#0B0F19] text-zinc-200">C / C++</option>
                          <option value="go" className="bg-[#0B0F19] text-zinc-200">Go</option>
                          <option value="terraform" className="bg-[#0B0F19] text-zinc-200">Terraform</option>
                          <option value="dockerfile" className="bg-[#0B0F19] text-zinc-200">Dockerfile</option>
                        </select>
                      </div>

                      {/* Sample / Demo Selector */}
                      <select
                        onChange={(e) => {
                          if (e.target.value) handleLoadSample(e.target.value);
                        }}
                        className="bg-[#06080F] border border-white/[0.08] text-zinc-300 hover:text-white rounded px-2 py-0.5 text-xs font-medium cursor-pointer outline-none focus:border-emerald-500/50 transition-colors"
                        defaultValue=""
                      >
                        <option value="" disabled>Live Demos ▾</option>
                        <option value="fastapi_sqli" className="bg-[#0B0F19]">FastAPI SQLi (Py)</option>
                        <option value="secrets_leak" className="bg-[#0B0F19]">Secret Leaks (Py)</option>
                        <option value="node_cmd_inj" className="bg-[#0B0F19]">Command Inj (JS)</option>
                        <option value="ts_xss_sqli" className="bg-[#0B0F19]">Prisma SQLi + XSS (TS)</option>
                        <option value="go_sqli" className="bg-[#0B0F19]">Go SQL Injection (Go)</option>
                        <option value="tf_open_infra" className="bg-[#0B0F19]">Terraform Open S3/SG (TF)</option>
                        <option value="cpp_buffer" className="bg-[#0B0F19]">Buffer Overflow (C++)</option>
                      </select>

                      <button
                        onClick={() => setLiveAutoScan((v) => !v)}
                        title="Toggle automatic live scan while typing"
                        className={`px-2 py-0.5 rounded text-[11px] font-mono border transition-colors ${
                          liveAutoScan
                            ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/30"
                            : "bg-white/[0.04] text-zinc-400 border-white/[0.08]"
                        }`}
                      >
                        {liveAutoScan ? "Live: ON" : "Live: OFF"}
                      </button>

                      <button
                        onClick={handleClear}
                        className="px-2 py-0.5 rounded bg-white/[0.04] hover:bg-white/[0.08] text-zinc-400 hover:text-zinc-200 text-xs font-medium transition-colors border border-white/[0.08]"
                      >
                        Clear
                      </button>

                      <button
                        onClick={() => runScan(code, filename)}
                        disabled={isScanning}
                        className="flex items-center gap-1.5 px-3 py-1 rounded bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-xs shadow-sm transition-all active:scale-[0.98]"
                      >
                        <Play className="w-3 h-3 fill-zinc-950" />
                        <span>{isScanning ? "Scanning..." : "Inspect Code"}</span>
                      </button>
                    </div>
                  </div>

                  {/* Monaco Editor Container */}
                  <div className="flex-1 min-h-[480px] lg:min-h-0 bg-[#06080F]">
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
                </section>

                {/* Right 40%: Audit & Remediation Panel */}
                <section className="w-full lg:w-[40%] bg-[#06080F] p-4 lg:p-5 flex flex-col overflow-y-auto">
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

                  {/* Findings & 1-Click Remediation Hero List */}
                  <div className="flex-1">
                    <div className="flex items-center justify-between mb-2.5">
                      <span className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                        Surgical Findings & 1-Click Auto-Fixes ({findings.length})
                      </span>
                      <span className="text-[11px] font-mono text-emerald-400">
                        {scanResult?.latency_ms ? `⚡ ${scanResult.latency_ms}ms • Zero False Alarms` : "Zero False Alarms"}
                      </span>
                    </div>

                    {!code.trim() ? (
                      <div className="rounded-xl border border-white/[0.08] bg-[#0B0F19] p-6 text-center card-top-shine">
                        <div className="w-9 h-9 rounded-full bg-white/[0.04] text-zinc-400 flex items-center justify-center mx-auto mb-2 border border-white/[0.08]">
                          <Code2 className="w-4 h-4" />
                        </div>
                        <h4 className="font-semibold text-xs text-white mb-1">
                          Editor is Empty
                        </h4>
                        <p className="text-[11px] text-zinc-400 max-w-sm mx-auto leading-relaxed mb-3">
                          Paste your source code or select a demo sample from above to run instant AST inspection.
                        </p>
                        <div className="flex flex-wrap items-center justify-center gap-1.5">
                          <button
                            onClick={() => handleLoadSample("fastapi_sqli")}
                            className="text-[10.5px] font-mono px-2.5 py-1 rounded bg-white/[0.04] hover:bg-white/[0.08] border border-white/[0.08] text-zinc-300 transition-colors"
                          >
                            ⚡ FastAPI SQLi
                          </button>
                          <button
                            onClick={() => handleLoadSample("secrets_leak")}
                            className="text-[10.5px] font-mono px-2.5 py-1 rounded bg-white/[0.04] hover:bg-white/[0.08] border border-white/[0.08] text-zinc-300 transition-colors"
                          >
                            🔑 Secret Leaks
                          </button>
                          <button
                            onClick={() => handleLoadSample("node_cmd_inj")}
                            className="text-[10.5px] font-mono px-2.5 py-1 rounded bg-white/[0.04] hover:bg-white/[0.08] border border-white/[0.08] text-zinc-300 transition-colors"
                          >
                            ⚡ Command Inj
                          </button>
                        </div>
                      </div>
                    ) : findings.length === 0 ? (
                      <div className="rounded-xl border border-emerald-500/20 bg-emerald-500/[0.04] p-6 text-center card-top-shine">
                        <div className="w-9 h-9 rounded-full bg-emerald-500/10 text-emerald-400 flex items-center justify-center mx-auto mb-2 border border-emerald-500/20">
                          <Sparkles className="w-4 h-4" />
                        </div>
                        <h4 className="font-semibold text-xs text-white mb-1">
                          100% Clean Code — Ready for Merge
                        </h4>
                        <p className="text-[11px] text-zinc-400 max-w-sm mx-auto leading-relaxed">
                          Zero vulnerabilities, resource leaks, or credential hazards detected. All AST deterministic gates passed.
                        </p>
                      </div>
                    ) : (
                      findings.map((f: any, idx: number) => (
                        <div key={`finding-${idx}`} className="mb-4">
                          {/* Category Header */}
                          <div className="flex items-center justify-between mb-1.5 px-0.5">
                            <span className="text-xs font-medium text-white flex items-center gap-1.5">
                              <span className="text-zinc-400 font-mono bg-white/[0.04] px-1.5 py-0.2 rounded border border-white/[0.06] text-[10.5px]">
                                L{f.line_number}
                              </span>
                              <span>{f.category}</span>
                            </span>
                            <span className="text-[10px] font-mono font-semibold px-1.5 py-0.2 rounded bg-red-500/10 text-red-400 border border-red-500/20">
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
                          <div className="px-3 py-2 rounded-lg bg-[#0B0F19] border border-white/[0.08] text-[11px] text-zinc-300 mb-3">
                            <div className="flex items-center gap-1.5 text-zinc-400 mb-1 font-mono text-[10.5px]">
                              <span className="font-medium text-zinc-300">AST Taint Trace:</span>
                              <span className="text-red-400">Source L{f.line_number}</span>
                              <span className="text-zinc-600">➔</span>
                              <span className="text-amber-400">Propagation</span>
                              <span className="text-zinc-600">➔</span>
                              <span className="text-zinc-200">{f.cwe_id} Sink</span>
                            </div>
                            <p className="text-zinc-400 leading-relaxed text-[10.5px]">{f.explanation}</p>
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
