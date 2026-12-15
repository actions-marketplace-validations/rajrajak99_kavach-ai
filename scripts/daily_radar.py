#!/usr/bin/env python3
"""
Kavach AI — Daily Public Repo Security Radar
Safely queries active public GitHub repositories (20+ stars), downloads their
source tarballs into a temporary directory, runs Kavach AI's deterministic
AST & polyglot analyzers, and outputs a Markdown triage report for human review.

Note: Strictly read-only. Never submits automated PRs or emails.
"""

import argparse
import io
import os
import sys
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.diff_parser import DiffParser
from core.surgical_analyzer import SurgicalAnalyzer

SUPPORTED_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".go"}
SKIP_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "venv",
    ".venv",
    "dist",
    "build",
    "__pycache__",
    "tests",
    "test",
    "__tests__",
    "__mocks__",
    "mocks",
    "e2e",
    "cypress",
    "playwright",
    "samples",
    "fixtures",
}
TEST_FILE_SUFFIXES = (
    "_test.py",
    "_test.go",
    ".test.ts",
    ".test.tsx",
    ".test.js",
    ".test.jsx",
    ".spec.ts",
    ".spec.tsx",
    ".spec.js",
    ".spec.jsx",
)
HIGH_SIGNAL_CWES = {"CWE-89", "CWE-78", "CWE-502", "CWE-95", "CWE-918", "CWE-798"}


def is_scannable_member(rel_path: str, size: int) -> bool:
    if size <= 0 or size > 150_000:
        return False
    lower = rel_path.lower()
    if not any(lower.endswith(ext) for ext in SUPPORTED_EXTS):
        return False
    if lower.endswith((".min.js", ".bundle.js", ".chunk.js", ".d.ts")):
        return False
    parts = lower.split("/")
    if any(p in SKIP_DIRS for p in parts):
        return False
    base = parts[-1]
    if base.startswith("test_") or base.endswith(TEST_FILE_SUFFIXES):
        return False
    return True


def fetch_active_repos(language: str, min_stars: int, per_lang: int, token: str) -> List[Dict[str, Any]]:
    since = (datetime.now(timezone.utc) - timedelta(days=14)).strftime("%Y-%m-%d")
    query = f"language:{language} stars:>={min_stars} size:<50000 pushed:>={since} archived:false fork:false"
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "Kavach-AI-Radar/1.6.1"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    resp = requests.get(
        "https://api.github.com/search/repositories",
        params={"q": query, "sort": "updated", "order": "desc", "per_page": per_lang},
        headers=headers,
        timeout=15,
    )
    if not resp.ok:
        return []
    return resp.json().get("items", [])


def _download_bounded_tarball(url: str, max_bytes: int = 20 * 1024 * 1024) -> Optional[bytes]:
    try:
        with requests.get(
            url,
            headers={"User-Agent": "Kavach-AI-Radar/1.6.1"},
            timeout=(10, 20),
            stream=True,
        ) as r:
            if not r.ok:
                return None
            declared = r.headers.get("Content-Length")
            if declared and declared.isdigit() and int(declared) > max_bytes:
                return None
            chunks: List[bytes] = []
            total = 0
            for chunk in r.iter_content(chunk_size=65_536):
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    return None
                chunks.append(chunk)
            return b"".join(chunks)
    except Exception:
        return None


def scan_repo_tarball(full_name: str, default_branch: str, max_files: int = 80) -> List[Dict[str, Any]]:
    urls = [
        f"https://codeload.github.com/{full_name}/tar.gz/refs/heads/{default_branch}",
        f"https://codeload.github.com/{full_name}/tar.gz/HEAD",
    ]
    tar_bytes = None
    for url in urls:
        tar_bytes = _download_bounded_tarball(url)
        if tar_bytes:
            break
    if not tar_bytes:
        return []

    parser = DiffParser()
    analyzer = SurgicalAnalyzer()
    candidates: List[Dict[str, Any]] = []
    scanned = 0

    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                parts = member.name.split("/", 1)
                rel_path = parts[1] if len(parts) == 2 else member.name
                if not is_scannable_member(rel_path, member.size):
                    continue
                fobj = tf.extractfile(member)
                if not fobj:
                    continue
                code = fobj.read().decode("utf-8", errors="ignore")
                if rel_path.lower().endswith(".js") and len(code) > 5_000 and code.count("\n") <= 5:
                    continue
                diff = parser.parse_raw_snippet(rel_path, code)
                res = analyzer.generate_pull_request_review([diff])
                for f in res.get("findings", []):
                    cwe = str(getattr(f, "cwe_id", "") or "")
                    sev = str(getattr(f, "severity", "") or "")
                    if cwe in HIGH_SIGNAL_CWES and sev in ("CRITICAL", "HIGH", "SECURITY"):
                        candidates.append({
                            "file": rel_path,
                            "line": f.line_number,
                            "cwe": cwe,
                            "severity": sev,
                            "category": f.category,
                            "snippet": (f.problem_code or "")[:140],
                            "url": f"https://github.com/{full_name}/blob/{default_branch}/{rel_path}#L{f.line_number}",
                        })
                scanned += 1
                if scanned >= max_files or len(candidates) >= 10:
                    break
    except Exception:
        return []

    return candidates


def build_report(hits: List[Dict[str, Any]], scanned_count: int) -> str:
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    lines = [
        f"# 🛡️ Kavach AI Daily Security Radar — {today}",
        "",
        f"Scanned **{scanned_count}** active public repositories (20+ stars, pushed within 14 days). "
        "**Human verification required** before opening any upstream PR or outreach.",
        "",
    ]
    if not hits:
        lines.append("_No high-signal candidate findings surfaced in today's batch._")
        return "\n".join(lines)

    for item in hits:
        repo = item["repo"]
        lines.append(
            f"### [{repo['full_name']}]({repo['html_url']}) "
            f"(⭐ {repo['stargazers_count']} · `{repo.get('language') or 'mixed'}`)"
        )
        for c in item["findings"][:3]:
            lines.append(
                f"- **[{c['severity']}] {c['cwe']} ({c['category']})** — "
                f"[`{c['file']}:L{c['line']}`]({c['url']})"
            )
            lines.append(f"  ```text\n  {c['snippet']}\n  ```")
        lines.append("")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Kavach AI Daily Public Repo Radar")
    ap.add_argument("--min-stars", type=int, default=20)
    ap.add_argument("--per-lang", type=int, default=4)
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    token = os.getenv("GITHUB_TOKEN", "")
    repos: List[Dict[str, Any]] = []
    seen = set()
    for lang in ("python", "typescript", "go"):
        for r in fetch_active_repos(lang, args.min_stars, args.per_lang, token):
            fn = r.get("full_name")
            if fn and fn not in seen and "kavach" not in fn.lower():
                seen.add(fn)
                repos.append(r)

    hits: List[Dict[str, Any]] = []
    for r in repos:
        cands = scan_repo_tarball(r["full_name"], r.get("default_branch", "main"))
        if cands:
            hits.append({"repo": r, "findings": cands})

    report = build_report(hits, len(repos))
    if args.out:
        Path(args.out).write_text(report, encoding="utf-8")
    else:
        print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
