import { NextRequest, NextResponse } from "next/server";
import zlib from "zlib";
import { isSupportedScanFile, scanCodeWithFallback, traceCrossFileTaint, ScanFinding } from "@/lib/scanner";

export const maxDuration = 30;

const MAX_TARBALL_BYTES = 30 * 1024 * 1024; // 30 MB compressed limit
const MAX_SOURCE_FILES = 300;
const MAX_FILE_BYTES = 200 * 1024; // 200 KB per file

const NOISE_DIR_SEGMENTS = new Set([
  ".git",
  "node_modules",
  ".next",
  "dist",
  "build",
  "out",
  "venv",
  ".venv",
  "env",
  "__pycache__",
  ".pytest_cache",
  "vendor",
  "target",
  "coverage",
  ".idea",
  ".vscode",
  "tests",
  "test",
  "__tests__",
]);

function isNoisePath(relPath: string): boolean {
  const lower = relPath.toLowerCase();
  if (lower.endsWith(".min.js") || lower.endsWith(".min.css") || lower.endsWith(".d.ts")) {
    return true;
  }
  const base = lower.split("/").pop() || "";
  if (base.startsWith("test_") || base.endsWith("_test.py") || base.endsWith("_test.go") || /\.(?:test|spec)\.[jt]sx?$/.test(base)) {
    return true;
  }
  const segments = lower.split("/");
  return segments.some((seg) => NOISE_DIR_SEGMENTS.has(seg));
}

function parseGitHubRepoInput(rawInput: string): { owner: string; repo: string; branch?: string } | null {
  const trimmed = (rawInput || "").trim();
  if (!trimmed) return null;

  // Strip protocol & domain if URL provided
  let cleaned = trimmed
    .replace(/^https?:\/\//i, "")
    .replace(/^www\./i, "")
    .replace(/^github\.com\//i, "")
    .replace(/\.git$/i, "")
    .replace(/\/+$/, "");

  const parts = cleaned.split("/").filter(Boolean);
  if (parts.length < 2) return null;

  const owner = parts[0];
  const repo = parts[1];
  const validSeg = /^[A-Za-z0-9_.-]+$/;
  if (!validSeg.test(owner) || !validSeg.test(repo)) return null;

  let branch: string | undefined;
  if (parts[2] === "tree" && parts[3]) {
    branch = parts.slice(3).join("/");
  }
  return { owner, repo, branch };
}

interface TarEntry {
  path: string;
  content: string;
}

function parseTarBuffer(tarBuf: Buffer): { entries: TarEntry[]; totalArchiveFiles: number } {
  const entries: TarEntry[] = [];
  let totalArchiveFiles = 0;
  let offset = 0;
  let longNameOverride: string | null = null;

  while (offset + 512 <= tarBuf.length) {
    const header = tarBuf.subarray(offset, offset + 512);
    // Two consecutive zero blocks signal end of tar archive
    if (header.every((b) => b === 0)) break;

    const rawName = header.subarray(0, 100).toString("utf8").replace(/\0.*$/, "");
    const rawPrefix = header.subarray(345, 500).toString("utf8").replace(/\0.*$/, "");
    const sizeOctal = header.subarray(124, 136).toString("utf8").replace(/\0.*$/, "").trim();
    const size = parseInt(sizeOctal || "0", 8) || 0;
    const typeFlag = String.fromCharCode(header[156] || 48);

    offset += 512;
    const paddedSize = Math.ceil(size / 512) * 512;
    const dataSlice = tarBuf.subarray(offset, offset + size);
    offset += paddedSize;

    // GNU long name record ('L')
    if (typeFlag === "L") {
      longNameOverride = dataSlice.toString("utf8").replace(/\0.*$/, "");
      continue;
    }

    // PAX extended header ('x' / 'g')
    if (typeFlag === "x" || typeFlag === "g") {
      const paxText = dataSlice.toString("utf8");
      const m = paxText.match(/\d+ path=([^\n]+)\n/);
      if (m) longNameOverride = m[1];
      continue;
    }

    const fullTarPath = longNameOverride ?? (rawPrefix ? `${rawPrefix}/${rawName}` : rawName);
    longNameOverride = null;

    // Regular file ('0' or '\0')
    if (typeFlag === "0" || typeFlag === "\0") {
      totalArchiveFiles++;
      const slashIdx = fullTarPath.indexOf("/");
      const relPath = slashIdx >= 0 ? fullTarPath.slice(slashIdx + 1) : fullTarPath;
      if (
        relPath &&
        entries.length < MAX_SOURCE_FILES &&
        size > 0 &&
        size <= MAX_FILE_BYTES &&
        isSupportedScanFile(relPath) &&
        !isNoisePath(relPath)
      ) {
        entries.push({
          path: relPath,
          content: dataSlice.toString("utf8"),
        });
      }
    }
  }

  return { entries, totalArchiveFiles };
}

async function fetchRepoTarball(
  owner: string,
  repo: string,
  explicitBranch?: string
): Promise<{ buffer: Buffer; resolvedBranch: string }> {
  const candidates = explicitBranch ? [explicitBranch] : ["HEAD", "main", "master"];
  let lastStatus = 404;

  for (const ref of candidates) {
    const url =
      ref === "HEAD"
        ? `https://codeload.github.com/${owner}/${repo}/tar.gz/HEAD`
        : `https://codeload.github.com/${owner}/${repo}/tar.gz/refs/heads/${encodeURIComponent(ref)}`;

    const res = await fetch(url, {
      headers: { "User-Agent": "Kavach-AI-Scanner/1.6.0" },
      signal: AbortSignal.timeout(12000),
    });

    if (res.ok) {
      const lenHdr = Number(res.headers.get("content-length") || "0");
      if (lenHdr > MAX_TARBALL_BYTES) {
        throw new Error(`Repository archive (${Math.round(lenHdr / 1024 / 1024)}MB) exceeds 30MB limit.`);
      }
      const ab = await res.arrayBuffer();
      if (ab.byteLength > MAX_TARBALL_BYTES) {
        throw new Error("Repository archive exceeds 30MB limit.");
      }
      return {
        buffer: Buffer.from(ab),
        resolvedBranch: ref === "HEAD" ? "HEAD" : ref,
      };
    }
    lastStatus = res.status;
  }

  if (lastStatus === 404) {
    throw new Error(`Public repository "${owner}/${repo}" was not found (404). Make sure it is public.`);
  }
  throw new Error(`Failed to fetch repository archive from GitHub (HTTP ${lastStatus}).`);
}

export async function POST(req: NextRequest) {
  const startTime = performance.now();
  try {
    const body = await req.json();
    const parsed = parseGitHubRepoInput(body.repoUrl || "");
    if (!parsed) {
      return NextResponse.json(
        { error: "Invalid GitHub repository format. Use owner/repo or https://github.com/owner/repo." },
        { status: 400 }
      );
    }

    const { owner, repo, branch } = parsed;
    const { buffer, resolvedBranch } = await fetchRepoTarball(owner, repo, branch);

    const gunzipped = zlib.gunzipSync(buffer, { maxOutputLength: 100 * 1024 * 1024 });
    const { entries, totalArchiveFiles } = parseTarBuffer(gunzipped);

    const scanStart = performance.now();
    const allFindings: (ScanFinding & { github_url: string })[] = [];
    const filesWithFindings: Record<string, string> = {};
    const languageCounts: Record<string, number> = {};

    for (const entry of entries) {
      const res = scanCodeWithFallback(entry.content, entry.path);
      const lang = entry.path.split(".").pop()?.toLowerCase() || "other";
      languageCounts[lang] = (languageCounts[lang] || 0) + 1;

      if (res.findings.length > 0) {
        if (Object.keys(filesWithFindings).length < 25 && entry.content.length <= 40000) {
          filesWithFindings[entry.path] = entry.content;
        }
        for (const f of res.findings) {
          allFindings.push({
            ...f,
            file_path: entry.path,
            github_url: `https://github.com/${owner}/${repo}/blob/${resolvedBranch}/${entry.path}#L${f.line_number}`,
          });
        }
      }
    }

    const crossFileFindings = traceCrossFileTaint(entries);

    // Sort CRITICAL first, then HIGH/SECURITY, then by file_path and line_number
    const sevRank = (s: string) => (s === "CRITICAL" ? 0 : s === "HIGH" || s === "SECURITY" ? 1 : 2);
    allFindings.sort((a, b) => {
      const dr = sevRank(a.severity) - sevRank(b.severity);
      if (dr !== 0) return dr;
      const df = (a.file_path || "").localeCompare(b.file_path || "");
      return df !== 0 ? df : a.line_number - b.line_number;
    });

    const critical = allFindings.filter((f) => f.severity === "CRITICAL").length + crossFileFindings.length;
    const security = allFindings.filter((f) => f.severity !== "CRITICAL").length;
    const totalIssues = allFindings.length + crossFileFindings.length;
    const score = Math.max(0, 100 - Math.min(100, critical * 18 + security * 8));

    const scanMs = Number((performance.now() - scanStart).toFixed(2));
    const totalMs = Number((performance.now() - startTime).toFixed(2));

    return NextResponse.json({
      repo: {
        owner,
        repo,
        branch: resolvedBranch,
        url: `https://github.com/${owner}/${repo}`,
        files_scanned: entries.length,
        total_archive_files: totalArchiveFiles,
        languages: languageCounts,
      },
      status: totalIssues === 0 ? "PASSED" : "BLOCKED",
      latency_ms: totalMs,
      scan_ms: scanMs,
      metrics: {
        critical,
        security,
        performance: 0,
        cross_file: crossFileFindings.length,
        total: totalIssues,
      },
      posture: {
        score,
        grade: score >= 90 ? "A" : score >= 70 ? "B" : score >= 50 ? "C" : "F",
        grade_label:
          totalIssues === 0
            ? "Zero Hazards Detected • Ready for Merge"
            : `${totalIssues} Security Finding(s) Detected Across ${Object.keys(filesWithFindings).length || 1} File(s)`,
        color: score >= 90 ? "#38BDF8" : score >= 70 ? "#F59E0B" : "#F05252",
        cvss_max: critical > 0 ? 9.8 : security > 0 ? 7.5 : 0.0,
      },
      findings: allFindings.slice(0, 120),
      cross_file_findings: crossFileFindings.slice(0, 40),
      files: filesWithFindings,
    });
  } catch (error: any) {
    return NextResponse.json(
      { error: error?.message || "Failed to scan GitHub repository." },
      { status: 400 }
    );
  }
}
