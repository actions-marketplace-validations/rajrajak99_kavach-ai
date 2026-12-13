import { NextRequest, NextResponse } from "next/server";
import zlib from "zlib";
import {
  isSupportedScanFile,
  scanCodeWithFallback,
  traceCrossFileTaint,
  analyzeManifests,
  ScanFinding,
} from "@/lib/scanner";

export const maxDuration = 30;

const MAX_ZIP_BYTES = 30 * 1024 * 1024;
const MAX_FILES = 300;
const MAX_ENTRY_BYTES = 250 * 1024;

const NOISE_SEGMENTS = new Set([
  ".git",
  "node_modules",
  ".next",
  "dist",
  "build",
  "out",
  "venv",
  ".venv",
  "__pycache__",
  ".pytest_cache",
  "vendor",
  "tests",
  "test",
  "__tests__",
]);

function isRelevantZipEntry(relPath: string): boolean {
  const lower = relPath.toLowerCase();
  const base = lower.split("/").pop() || "";
  if (lower.split("/").some((s) => NOISE_SEGMENTS.has(s))) return false;
  if (lower.endsWith(".min.js") || lower.endsWith(".d.ts")) return false;
  if (base === "requirements.txt" || base === "package.json") return true;
  if (base.startsWith("test_") || base.endsWith("_test.py") || base.endsWith("_test.go")) return false;
  return isSupportedScanFile(lower);
}

function extractZipEntries(zipBuf: Buffer): { path: string; content: string }[] {
  // Locate End of Central Directory (0x06054b50)
  let eocdOffset = -1;
  const minOffset = Math.max(0, zipBuf.length - 65557);
  for (let i = zipBuf.length - 22; i >= minOffset; i--) {
    if (zipBuf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) {
    throw new Error("Invalid ZIP archive: End of Central Directory signature not found.");
  }

  const totalEntries = zipBuf.readUInt16LE(eocdOffset + 10);
  const cdOffset = zipBuf.readUInt32LE(eocdOffset + 16);
  let ptr = cdOffset;
  const extracted: { path: string; content: string }[] = [];

  for (let idx = 0; idx < totalEntries && ptr + 46 <= zipBuf.length; idx++) {
    if (zipBuf.readUInt32LE(ptr) !== 0x02014b50) break;
    const method = zipBuf.readUInt16LE(ptr + 10);
    const compSize = zipBuf.readUInt32LE(ptr + 20);
    const uncompSize = zipBuf.readUInt32LE(ptr + 24);
    const nameLen = zipBuf.readUInt16LE(ptr + 28);
    const extraLen = zipBuf.readUInt16LE(ptr + 30);
    const commentLen = zipBuf.readUInt16LE(ptr + 32);
    const localHeaderOffset = zipBuf.readUInt32LE(ptr + 42);
    const rawPath = zipBuf.subarray(ptr + 46, ptr + 46 + nameLen).toString("utf8").replace(/\\/g, "/");
    ptr += 46 + nameLen + extraLen + commentLen;

    if (rawPath.endsWith("/") || uncompSize === 0 || uncompSize > MAX_ENTRY_BYTES) continue;
    if (!isRelevantZipEntry(rawPath)) continue;
    if (extracted.length >= MAX_FILES) break;
    if (localHeaderOffset + 30 > zipBuf.length || zipBuf.readUInt32LE(localHeaderOffset) !== 0x04034b50) continue;

    const lNameLen = zipBuf.readUInt16LE(localHeaderOffset + 26);
    const lExtraLen = zipBuf.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + lNameLen + lExtraLen;
    if (dataStart + compSize > zipBuf.length) continue;

    const compressed = zipBuf.subarray(dataStart, dataStart + compSize);
    let contentBuf: Buffer;
    if (method === 0) {
      contentBuf = compressed;
    } else if (method === 8) {
      contentBuf = zlib.inflateRawSync(compressed);
    } else {
      continue;
    }

    extracted.push({
      path: rawPath,
      content: contentBuf.toString("utf8"),
    });
  }

  return extracted;
}

export async function POST(req: NextRequest) {
  try {
    const formData = await req.formData();
    const file = formData.get("file");
    if (!file || !(file instanceof Blob)) {
      return NextResponse.json({ error: "Please attach a .zip project archive." }, { status: 400 });
    }
    if (file.size > MAX_ZIP_BYTES) {
      return NextResponse.json({ error: "ZIP archive exceeds 30MB limit." }, { status: 400 });
    }

    const buffer = Buffer.from(await file.arrayBuffer());
    const entries = extractZipEntries(buffer);

    const fileFindings: ScanFinding[] = [];
    for (const entry of entries) {
      if (!isSupportedScanFile(entry.path)) continue;
      const res = scanCodeWithFallback(entry.content, entry.path);
      fileFindings.push(...res.findings);
    }

    const crossFileFindings = traceCrossFileTaint(entries);
    const scaFindings = analyzeManifests(entries);

    return NextResponse.json({
      files_analyzed: entries.length,
      cross_file_findings: crossFileFindings,
      file_findings: fileFindings.slice(0, 100),
      sca_findings: scaFindings,
      verdict: crossFileFindings.length > 0 || fileFindings.some((f) => f.severity === "CRITICAL") || scaFindings.some((s) => s.is_reachable)
        ? "BLOCKED"
        : "PASSED",
    });
  } catch (error: any) {
    return NextResponse.json(
      { error: error?.message || "Failed to analyze ZIP archive." },
      { status: 400 }
    );
  }
}
