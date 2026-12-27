#!/usr/bin/env python3
"""
Kavach AI — Daily Public Repo Security Radar
Safely queries active public GitHub repositories, downloads their source
tarballs into memory (bounded), runs Kavach AI's deterministic AST & polyglot
analyzers, selects the Top-K highest-signal candidates, fetches SECURITY.md /
owner contact metadata, and outputs a phone-ready Markdown triage report with
PR summaries and outreach email drafts.

Note: Strictly read-only. Never submits automated PRs or emails.
"""

import argparse
import base64
import concurrent.futures
import io
import json
import math
import os
import re
import statistics
import sys
import tarfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import quote

import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.ai_reasoner import extract_triage_context, triage_finding
from core.diff_parser import DiffParser
from core.fp_filters import is_non_prod_path
from core.surgical_analyzer import SurgicalAnalyzer

SUPPORTED_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".go"}
SKIP_DIRS = {
    ".git",
    ".github",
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
    "script",
    "scripts",
    "examples",
    "example",
    "bench",
    "benchmarks",
    "docs",
    "doc",
    "storybook",
    ".storybook",
    "tools",
    "hack",
    "ci",
    "migrations",
}
TEST_FILE_SUFFIXES = (
    "_test.py",
    "_test.go",
    "_test.ts",
    "_test.js",
    ".test.ts",
    ".test.tsx",
    ".test.js",
    ".test.jsx",
    ".spec.ts",
    ".spec.tsx",
    ".spec.js",
    ".spec.jsx",
    ".stories.ts",
    ".stories.tsx",
    ".stories.js",
    ".stories.jsx",
    ".config.js",
    ".config.ts",
    ".config.mjs",
    ".config.cjs",
)
SKIP_EXACT_FILENAMES = {
    "conftest.py",
    "setup.py",
    "gulpfile.js",
    "webpack.config.js",
    "rollup.config.js",
}
HIGH_SIGNAL_CWES = {"CWE-89", "CWE-78", "CWE-502", "CWE-95", "CWE-918", "CWE-798"}
_SEVERITY_WEIGHTS = {"CRITICAL": 40.0, "HIGH": 25.0, "SECURITY": 15.0}
_CWE_WEIGHTS = {
    "CWE-89": 25.0,
    "CWE-78": 25.0,
    "CWE-502": 20.0,
    "CWE-95": 20.0,
    "CWE-798": 15.0,
    "CWE-918": 10.0,
}
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_IGNORED_EMAIL_DOMAINS = (
    "example.com",
    "example.org",
    "example.net",
    "users.noreply.github.com",
    "noreply.github.com",
    "localhost",
)
_FREE_PERSONAL_EMAIL_DOMAINS = {
    "gmail.com",
    "googlemail.com",
    "yahoo.com",
    "yahoo.co.in",
    "ymail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "proton.me",
    "protonmail.com",
    "pm.me",
    "icloud.com",
    "me.com",
    "mac.com",
    "aol.com",
    "gmx.com",
    "zoho.com",
    "yandex.com",
    "qq.com",
    "163.com",
    "126.com",
    "foxmail.com",
    "sina.com",
    "yeah.net",
    "rediffmail.com",
    "users.noreply.github.com",
    "noreply.github.com",
}
_GENERIC_EMAIL_LOCAL_PARTS = frozenset({
    "info",
    "support",
    "contact",
    "github",
    "jobs",
    "careers",
    "hr",
    "hello",
    "hi",
    "sales",
    "admin",
    "team",
    "opensource",
    "press",
    "media",
    "legal",
    "billing",
    "office",
})
_GENERIC_EMAIL_SUBSTRINGS = (
    "noreply",
    "no-reply",
    "users.noreply.github.com",
)
_ACADEMIC_EMAIL_SUFFIXES = (
    ".edu",
    ".edu.cn",
    ".ac.uk",
    ".ac.in",
    ".edu.au",
)
_FOUNDER_BIO_RE = re.compile(
    r"\b(?:co-founder|founder|ceo|cto|creator|building)\b",
    re.IGNORECASE,
)
_MAINTAINER_BIO_RE = re.compile(
    r"\b(?:maintainer|author)\b",
    re.IGNORECASE,
)
_BUSINESS_EMAIL_BOOST = 30.0
_USER_AGENT = "Kavach-AI-Radar/1.6.1"
_INTERNAL_TOOL_PREFIXES = (
    "src/cli/",
    "cli/",
    "cmd/",
    "harness/",
    "harnesses/",
    "tools/",
    "scripts/",
    "bench/",
)
_UNTRUSTED_WEB_INPUT_MARKERS = (
    "req.query",
    "req.body",
    "req.params",
    "request.args",
    "request.json",
    "request.form",
    "request.query_params",
    "r.url.query",
    "c.query",
    "@app.get",
    "@app.post",
    "@app.put",
    "@app.delete",
    "@router.get",
    "@router.post",
    "router.",
)
_STATIC_RELATIVE_ASSET_URL_RE = re.compile(
    r"""new\s+URL\s*\(\s*["']\.\.?/[^"'`\n]+["']\s*,\s*(?:import\.meta\.url|(?:window\.|self\.|globalThis\.)?location(?:\.href|\.origin)?)\s*\)""",
    re.IGNORECASE,
)
_GO_STATIC_EXEC_RE = re.compile(
    r"""exec\.Command(?:Context)?\s*\(\s*["'`][^"'`]+["'`]\s*(?:,\s*(?:"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`[^`]*`)\s*)*\)""",
    re.DOTALL,
)
_PY_SUBPROCESS_STATIC_STR_RE = re.compile(
    r"""\bsubprocess\.(?:run|call|Popen|check_output|check_call)\s*\(\s*(?<![fFrRbB])("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')\s*(?:,|\))"""
)
_PY_SUBPROCESS_STATIC_LIST_RE = re.compile(
    r"""\bsubprocess\.(?:run|call|Popen|check_output|check_call)\s*\(\s*\[\s*(?:(?<![fFrRbB])(?:"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')\s*(?:,\s*(?=\S)|(?=\])))+\]\s*(?:,|\))"""
)
_ASSIGN_STR_RE = re.compile(
    r"""\b([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*[A-Za-z0-9_<>\[\]|&\s.]+)?\s*(?::=|=|:)\s*["']([^"'\n]+)["']"""
)
_SECRET_VALUE_PREFIXES = ("AKIA", "ASIA", "AIZA", "SK_", "GH_", "XOX")
_ADVISORY_ONLY_SIGNALS = (
    "advisories/new",
    "private vulnerability reporting",
    "github security advisory",
    "github security advisories",
    "use the security tab",
    "via the security tab",
    "do not email",
    "don't email",
    "no email",
    "advisory only",
    "advisories only",
)
_LANG_BY_EXT = {
    ".py": "python",
    ".js": "js",
    ".jsx": "jsx",
    ".ts": "ts",
    ".tsx": "tsx",
    ".go": "go",
}


def _github_headers(token: str = "") -> Dict[str, str]:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": _USER_AGENT}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _compute_backoff_seconds(resp: Optional[requests.Response], attempt: int, base_delay: float = 2.0, max_wait: float = 60.0) -> float:
    """Computes capped exponential backoff honoring Retry-After and X-RateLimit-Reset."""
    if resp is not None:
        retry_after = resp.headers.get("Retry-After")
        if retry_after:
            try:
                return max(0.5, min(float(retry_after), max_wait))
            except ValueError:
                pass
        if resp.headers.get("X-RateLimit-Remaining") == "0":
            reset_raw = resp.headers.get("X-RateLimit-Reset")
            if reset_raw:
                try:
                    delta = float(reset_raw) - time.time() + 1.0
                    if delta > 0:
                        return max(1.0, min(delta, max_wait))
                except ValueError:
                    pass
    return min(max_wait, base_delay * (2 ** attempt))


def _github_get_with_backoff(
    url: str,
    *,
    params: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 15,
    max_retries: int = 4,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Optional[requests.Response]:
    """Performs a GET request with exponential backoff on HTTP 403/429 rate limits."""
    for attempt in range(max_retries + 1):
        try:
            req_kwargs: Dict[str, Any] = {"headers": headers, "timeout": timeout}
            if params is not None:
                req_kwargs["params"] = params
            resp = requests.get(url, **req_kwargs)
        except Exception:
            if attempt >= max_retries:
                return None
            sleep_fn(min(30.0, 1.5 * (2 ** attempt)))
            continue

        if resp.status_code not in (403, 429):
            return resp
        if attempt >= max_retries:
            return resp
        wait_s = _compute_backoff_seconds(resp, attempt)
        sleep_fn(wait_s)
    return None


def is_scannable_member(rel_path: str, size: int) -> bool:
    if size <= 0 or size > 150_000:
        return False
    lower = rel_path.replace("\\", "/").lower()
    if not any(lower.endswith(ext) for ext in SUPPORTED_EXTS):
        return False
    if lower.endswith((".min.js", ".bundle.js", ".chunk.js", ".d.ts")):
        return False
    parts = [p for p in lower.split("/") if p]
    if any(p in SKIP_DIRS for p in parts):
        return False
    base = parts[-1] if parts else lower
    if base in SKIP_EXACT_FILENAMES:
        return False
    if base.startswith("test_") or base.endswith(TEST_FILE_SUFFIXES):
        return False
    return True


def fetch_active_repos(
    language: str,
    min_stars: int,
    per_lang: int,
    token: str,
    *,
    exclude_names: Optional[Any] = None,
    stats_out: Optional[Dict[str, int]] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> List[Dict[str, Any]]:
    if per_lang <= 0:
        return []
    since = (datetime.now(timezone.utc) - timedelta(days=14)).strftime("%Y-%m-%d")
    query = f"language:{language} stars:>={min_stars} size:<50000 pushed:>={since} archived:false fork:false"
    headers = _github_headers(token)
    items_out: List[Dict[str, Any]] = []
    seen_names: set = set()
    page = 1
    max_pages = 10  # GitHub Search API caps results at 1,000 (10 x 100)
    fetched_raw = 0
    skipped_cached = 0
    skipped_filtered = 0

    while len(items_out) < per_lang and page <= max_pages:
        page_size = 100 if exclude_names else min(100, per_lang - len(items_out))
        resp = _github_get_with_backoff(
            "https://api.github.com/search/repositories",
            params={
                "q": query,
                "sort": "updated",
                "order": "desc",
                "per_page": page_size,
                "page": page,
            },
            headers=headers,
            timeout=15,
            sleep_fn=sleep_fn,
        )
        if resp is None or not resp.ok:
            break
        batch = resp.json().get("items", [])
        if not batch:
            break
        fetched_raw += len(batch)
        for repo in batch:
            fn = repo.get("full_name")
            if not fn or fn in seen_names or "kavach" in fn.lower():
                skipped_filtered += 1
                continue
            seen_names.add(fn)
            if exclude_names and fn in exclude_names:
                skipped_cached += 1
                continue
            items_out.append(repo)
            if len(items_out) >= per_lang:
                break
        if len(batch) < page_size:
            break
        page += 1
        if len(items_out) < per_lang:
            sleep_fn(0.25)

    if stats_out is not None:
        stats_out["fetched_raw"] = fetched_raw
        stats_out["skipped_cached"] = skipped_cached
        stats_out["skipped_filtered"] = skipped_filtered
    return items_out


def load_seen_cache(
    cache_path: Optional[Path],
    max_age_days: int = 7,
    now: Optional[datetime] = None,
) -> Dict[str, str]:
    """Loads 7-day repo scan cache and prunes entries older than max_age_days."""
    if not cache_path:
        return {}
    path = Path(cache_path)
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return {}
    except Exception:
        return {}

    ref_now = now or datetime.now(timezone.utc)
    cutoff = ref_now - timedelta(days=max_age_days)
    pruned: Dict[str, str] = {}
    for repo_name, ts_str in raw.items():
        if not isinstance(repo_name, str) or not isinstance(ts_str, str):
            continue
        try:
            ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            if ts >= cutoff:
                pruned[repo_name] = ts.isoformat()
        except Exception:
            continue
    return pruned


def save_seen_cache(cache_path: Optional[Path], seen_map: Dict[str, str]) -> None:
    if not cache_path:
        return
    path = Path(cache_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(seen_map, indent=2, sort_keys=True), encoding="utf-8")


def _download_bounded_tarball(
    url: str,
    max_bytes: int = 20 * 1024 * 1024,
    deadline: Optional[float] = None,
    token: str = "",
) -> Optional[bytes]:
    if deadline is not None and time.monotonic() >= deadline:
        return None
    headers = {"User-Agent": _USER_AGENT}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        rem = max(1.0, deadline - time.monotonic()) if deadline is not None else 20.0
        with requests.get(
            url,
            headers=headers,
            timeout=(min(10.0, rem), min(20.0, rem)),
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
                if deadline is not None and time.monotonic() >= deadline:
                    return None
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    return None
                chunks.append(chunk)
            return b"".join(chunks)
    except Exception:
        return None


def _is_internal_tool_path(rel_path: str) -> bool:
    lower = (rel_path or "").replace("\\", "/").lstrip("./").lower()
    if lower.startswith(_INTERNAL_TOOL_PREFIXES):
        return True
    return any(f"/{prefix}" in lower for prefix in _INTERNAL_TOOL_PREFIXES)


def _has_untrusted_web_input(file_code: str) -> bool:
    lower = (file_code or "").lower()
    return any(marker in lower for marker in _UNTRUSTED_WEB_INPUT_MARKERS)


def _is_hardcoded_shell_command(snippet: str) -> bool:
    snip = (snippet or "").strip()
    if not snip:
        return False
    m_go = _GO_STATIC_EXEC_RE.search(snip)
    if m_go:
        matched = m_go.group(0)
        if "${" not in matched and "fmt.Sprintf" not in matched:
            return True
    m_py = _PY_SUBPROCESS_STATIC_STR_RE.search(snip)
    if m_py:
        if not any(tok in snip for tok in (".format(", " % ", "+")):
            return True
    if _PY_SUBPROCESS_STATIC_LIST_RE.search(snip):
        return True
    return False


def _is_env_var_name_constant(snippet: str) -> bool:
    """Returns True when a CWE-798 snippet only assigns an env-var name string constant."""
    m = _ASSIGN_STR_RE.search(snippet or "")
    if not m:
        return False
    lhs, val = m.group(1), m.group(2).strip()
    if not re.fullmatch(r"[A-Z][A-Z0-9]*_[A-Z0-9_]+", val):
        return False
    if any(val.startswith(prefix) for prefix in _SECRET_VALUE_PREFIXES):
        return False
    lhs_lower = lhs.lower()
    if any(tag in lhs_lower for tag in ("env", "_var", "_name")):
        return True
    lhs_norm = re.sub(r"^(?:ENV_)+", "", lhs.upper())
    lhs_norm = re.sub(r"(?:_ENV|_VAR|_NAME)+$", "", lhs_norm)
    return lhs_norm == val


def _is_known_noise_finding(cwe: str, category: str, snippet: str) -> bool:
    """Filters known benign snippets observed during live radar triage."""
    lower_snip = (snippet or "").lower()
    if cwe == "CWE-89" and ("ax.text(" in lower_snip or ".set_text(" in lower_snip):
        return True
    if cwe == "CWE-798" and any(marker in lower_snip for marker in ("template_key", "overview-template", "placeholder")):
        return True
    return False


def passes_strict_exploitability_gate(
    rel_path: str,
    cwe: str,
    snippet: str,
    file_code: str = "",
) -> bool:
    """Strict reachability & exploitability gate to keep outreach noise near zero."""
    if is_non_prod_path(rel_path):
        return False
    if _is_known_noise_finding(cwe, "", snippet):
        return False
    if cwe == "CWE-918":
        if _STATIC_RELATIVE_ASSET_URL_RE.search(snippet or ""):
            return False
        if _is_internal_tool_path(rel_path) and not _has_untrusted_web_input(file_code):
            return False
    if cwe == "CWE-78" and _is_hardcoded_shell_command(snippet):
        return False
    if cwe == "CWE-798" and _is_env_var_name_constant(snippet):
        return False
    return True


def _extract_context_snippet(code: str, line_number: int, radius: int = 2) -> str:
    """Extracts a compact snippet (radius lines before + flagged line + radius lines after)."""
    lines = (code or "").splitlines()
    if not lines:
        return ""
    idx = max(0, min(len(lines) - 1, line_number - 1))
    start = max(0, idx - radius)
    end = min(len(lines), idx + radius + 1)
    width = len(str(end))
    out: List[str] = []
    for ln in range(start + 1, end + 1):
        marker = ">" if ln == line_number else " "
        out.append(f"{marker} {ln:>{width}} | {lines[ln - 1]}")
    return "\n".join(out)


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = int(math.floor(rank))
    high = int(math.ceil(rank))
    if low == high:
        return ordered[low]
    return ordered[low] + (ordered[high] - ordered[low]) * (rank - low)


def compute_noise_metrics(repo_stats: List[Dict[str, int]]) -> Dict[str, Any]:
    """Computes total scanned LOC plus median and p95 findings per 1,000 LOC."""
    total_loc = sum(max(0, int(s.get("loc") or 0)) for s in repo_stats)
    densities: List[float] = []
    for s in repo_stats:
        loc = int(s.get("loc") or 0)
        if loc <= 0:
            continue
        count = max(0, int(s.get("findings") or 0))
        densities.append((count / loc) * 1000.0)
    median_density = round(float(statistics.median(densities)), 2) if densities else 0.0
    p95_density = round(_percentile(densities, 95.0), 2) if densities else 0.0
    return {
        "total_loc": total_loc,
        "median_per_kloc": median_density,
        "p95_per_kloc": p95_density,
    }


def scan_repo_tarball(
    full_name: str,
    default_branch: str,
    max_files: int = 80,
    stats_out: Optional[Dict[str, int]] = None,
    timeout_s: float = 30.0,
    token: str = "",
) -> List[Dict[str, Any]]:
    deadline = time.monotonic() + max(1.0, float(timeout_s))
    urls = [
        f"https://codeload.github.com/{full_name}/tar.gz/refs/heads/{default_branch}",
        f"https://codeload.github.com/{full_name}/tar.gz/HEAD",
    ]
    tar_bytes = None
    for url in urls:
        if time.monotonic() >= deadline:
            break
        tar_bytes = _download_bounded_tarball(url, deadline=deadline, token=token)
        if tar_bytes:
            break
    if not tar_bytes:
        return []

    parser = DiffParser()
    analyzer = SurgicalAnalyzer()
    candidates: List[Dict[str, Any]] = []
    scanned = 0
    total_loc = 0

    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
            for member in tf.getmembers():
                if time.monotonic() >= deadline:
                    break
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
                total_loc += len(code.splitlines())
                diff = parser.parse_raw_snippet(rel_path, code)
                res = analyzer.generate_pull_request_review([diff])
                for f in res.get("findings", []):
                    cwe = str(getattr(f, "cwe_id", "") or "")
                    sev = str(getattr(f, "severity", "") or "")
                    snippet = (getattr(f, "problem_code", "") or "")[:140]
                    if cwe in HIGH_SIGNAL_CWES and sev in ("CRITICAL", "HIGH", "SECURITY"):
                        if not passes_strict_exploitability_gate(rel_path, cwe, snippet, code):
                            continue
                        candidates.append({
                            "file": rel_path,
                            "line": f.line_number,
                            "cwe": cwe,
                            "severity": sev,
                            "category": f.category,
                            "snippet": snippet,
                            "context": _extract_context_snippet(code, f.line_number, radius=2),
                            "triage_context": extract_triage_context(code, f.line_number, radius=35),
                            "fix": (getattr(f, "fixed_code", "") or "")[:180],
                            "url": f"https://github.com/{full_name}/blob/{default_branch}/{rel_path}#L{f.line_number}",
                        })
                scanned += 1
                if scanned >= max_files or len(candidates) >= 10 or time.monotonic() >= deadline:
                    break
    except Exception:
        return []

    if stats_out is not None:
        stats_out["loc"] = total_loc
        stats_out["files"] = scanned
        stats_out["findings"] = len(candidates)
    return candidates


def is_generic_email(email: str) -> bool:
    """Returns True for role-based, generic, hiring, or noreply email addresses."""
    cleaned = (email or "").strip().lower().rstrip(".")
    if not cleaned or "@" not in cleaned:
        return False
    if any(token in cleaned for token in _GENERIC_EMAIL_SUBSTRINGS):
        return True
    local_part = cleaned.split("@", 1)[0]
    base_local = local_part.split("+", 1)[0]
    if local_part in _GENERIC_EMAIL_LOCAL_PARTS or base_local in _GENERIC_EMAIL_LOCAL_PARTS:
        return True
    return False


def _is_jobs_email(email: str) -> bool:
    """Returns True for hiring/jobs mailboxes that must never be used for outreach."""
    cleaned = (email or "").strip().lower().rstrip(".")
    if not cleaned or "@" not in cleaned:
        return False
    local_part = cleaned.split("@", 1)[0]
    return local_part == "jobs" or local_part.split("+", 1)[0] == "jobs"


def is_academic_email(email: str) -> bool:
    """Returns True for academic/university email domains (.edu, .edu.cn, .ac.uk, .ac.in, .edu.au)."""
    cleaned = (email or "").strip().lower().rstrip(".")
    if not cleaned or "@" not in cleaned:
        return False
    domain = cleaned.split("@", 1)[-1]
    return any(domain.endswith(suffix) or domain == suffix.lstrip(".") for suffix in _ACADEMIC_EMAIL_SUFFIXES)


def is_business_domain_email(email: str) -> bool:
    """Returns True if email uses a valid custom business domain (not free/personal)."""
    cleaned = (email or "").strip().lower().rstrip(".")
    if not cleaned or not _EMAIL_RE.fullmatch(cleaned):
        return False
    domain = cleaned.split("@", 1)[-1]
    if any(domain == d or domain.endswith("." + d) for d in _IGNORED_EMAIL_DOMAINS):
        return False
    if any(domain == d or domain.endswith("." + d) for d in _FREE_PERSONAL_EMAIL_DOMAINS):
        return False
    return True


def _is_bot_contributor(contrib: Dict[str, Any]) -> bool:
    if not isinstance(contrib, dict):
        return True
    login = str(contrib.get("login") or "").strip().lower()
    if not login:
        return True
    if str(contrib.get("type") or "").strip().lower() == "bot":
        return True
    if login.endswith("[bot]"):
        return True
    if login == "cursoragent":
        return True
    return False


def resolve_founder_contact(
    owner: str,
    repo: str,
    org_email: str = "",
    *,
    token: str = "",
    security_emails: Optional[List[str]] = None,
    prefers_private_advisory: bool = False,
    security_md_found: bool = False,
    owner_name: str = "",
) -> Dict[str, Any]:
    """
    Resolves the best direct founder/maintainer contact from top GitHub contributors.
    Strictly skips bots and jobs@ addresses, and preserves SECURITY.md disclosure precedence.
    """
    headers = _github_headers(token)
    owner_clean = (owner or "").strip()
    repo_clean = (repo or "").strip()
    if "/" in repo_clean:
        repo_clean = repo_clean.split("/", 1)[1]

    safe_sec_emails = [
        e for e in _extract_valid_emails(" ".join(security_emails or []))
        if not _is_jobs_email(e)
    ]
    valid_org_emails = [
        e for e in _extract_valid_emails(org_email or "")
        if not _is_jobs_email(e)
    ]
    safe_org_email = valid_org_emails[0] if valid_org_emails else ""

    ranked_candidates: List[Tuple[Tuple[int, int, int, int], Dict[str, Any]]] = []
    if owner_clean and repo_clean:
        try:
            c_resp = _github_get_with_backoff(
                f"https://api.github.com/repos/{owner_clean}/{repo_clean}/contributors?per_page=5",
                headers=headers,
                timeout=10,
                max_retries=2,
            )
            contributors = c_resp.json() if (c_resp is not None and c_resp.ok) else []
        except Exception:
            contributors = []

        if isinstance(contributors, list):
            for contrib in contributors:
                if _is_bot_contributor(contrib):
                    continue
                login = str(contrib.get("login") or "").strip()
                contributions = int(contrib.get("contributions") or 0)
                udata: Dict[str, Any] = {}
                try:
                    u_resp = _github_get_with_backoff(
                        f"https://api.github.com/users/{login}",
                        headers=headers,
                        timeout=10,
                        max_retries=2,
                    )
                    if u_resp is not None and u_resp.ok:
                        raw_u = u_resp.json()
                        if isinstance(raw_u, dict):
                            udata = raw_u
                except Exception:
                    udata = {}

                name = str(udata.get("name") or "").strip()
                raw_email = str(udata.get("email") or "").strip()
                valid_c_emails = [
                    e for e in _extract_valid_emails(raw_email)
                    if not _is_jobs_email(e)
                ]
                direct_email = next((e for e in valid_c_emails if not is_generic_email(e)), "")
                twitter = str(udata.get("twitter_username") or "").strip().lstrip("@")
                blog = str(udata.get("blog") or "").strip()
                bio = str(udata.get("bio") or "").strip()

                is_founder_bio = bool(_FOUNDER_BIO_RE.search(bio))
                is_maintainer_bio = bool(_MAINTAINER_BIO_RE.search(bio))
                bio_rank = 2 if is_founder_bio else (1 if is_maintainer_bio else 0)
                presence_rank = int(bool(twitter)) + int(bool(blog))
                rank_key = (
                    1 if direct_email else 0,
                    bio_rank,
                    presence_rank,
                    contributions,
                )
                ranked_candidates.append((
                    rank_key,
                    {
                        "login": login,
                        "name": name,
                        "email": direct_email,
                        "twitter": twitter,
                        "blog": blog,
                        "bio": bio,
                        "is_founder_bio": is_founder_bio,
                        "is_maintainer_bio": is_maintainer_bio,
                        "contributions": contributions,
                    },
                ))

    ranked_candidates.sort(key=lambda pair: pair[0], reverse=True)
    best = ranked_candidates[0][1] if ranked_candidates else None

    target_email = ""
    target_type = "org_generic"
    target_name = (owner_name or owner_clean).strip()
    github_login = ""
    twitter = ""
    blog = ""

    if best is not None:
        github_login = best["login"]
        target_name = best["name"] or best["login"] or target_name
        twitter = best["twitter"]
        blog = best["blog"]
        if best["email"]:
            target_email = best["email"]
            target_type = "founder_direct" if best["is_founder_bio"] else "maintainer_direct"

    if not target_email:
        if safe_org_email and not is_generic_email(safe_org_email):
            target_email = safe_org_email
            target_type = "org_direct"
        elif safe_org_email:
            target_email = safe_org_email
            target_type = "org_generic"
        else:
            target_email = ""
            target_type = "org_generic"

    if prefers_private_advisory:
        recommended_channel = "security_advisory"
    elif security_md_found and safe_sec_emails:
        recommended_channel = "security_md_email"
    elif target_type in ("founder_direct", "maintainer_direct") and target_email:
        recommended_channel = "direct_founder_email"
    elif target_type == "org_direct" and target_email:
        recommended_channel = "direct_org_email"
    else:
        recommended_channel = "direct_pr"

    return {
        "target_email": target_email,
        "target_type": target_type,
        "target_name": target_name,
        "github_login": github_login,
        "twitter": twitter,
        "blog": blog,
        "recommended_channel": recommended_channel,
    }


def compute_b2b_startup_boost(
    stars: int,
    contact: Optional[Dict[str, Any]],
    has_website: bool,
) -> float:
    """Computes B2B startup sweet-spot boost/penalties from stars, contact type, domain, and website."""
    boost = 0.0
    stars_val = int(stars or 0)
    if 100 <= stars_val <= 5000:
        boost += 40.0
    elif (50 <= stars_val < 100) or (5001 <= stars_val <= 15000):
        boost += 15.0
    elif stars_val > 15000:
        boost -= 25.0

    contact_dict = contact or {}
    target_type = str(contact_dict.get("target_type") or "").strip().lower()
    target_email = str(contact_dict.get("target_email") or "").strip()

    if target_type == "founder_direct":
        boost += 45.0
    elif target_type == "maintainer_direct":
        boost += 30.0
    elif target_type == "org_generic":
        boost -= 20.0

    if target_email and is_academic_email(target_email):
        boost -= 30.0

    if has_website:
        boost += 10.0

    return boost


def _derive_contact_for_scoring(meta: Dict[str, Any]) -> Dict[str, Any]:
    """Returns founder_contact dict, or synthesizes a minimal fallback for legacy metadata."""
    founder = meta.get("founder_contact")
    if isinstance(founder, dict) and founder.get("target_type"):
        return founder
    rec_to = str(meta.get("recommended_to") or "").strip()
    owner_email = str(meta.get("owner_email") or "").strip()
    email = ""
    if rec_to and _EMAIL_RE.fullmatch(rec_to) and not _is_jobs_email(rec_to):
        email = rec_to
    elif owner_email and _EMAIL_RE.fullmatch(owner_email) and not _is_jobs_email(owner_email):
        email = owner_email
    if email and not is_generic_email(email):
        return {"target_email": email, "target_type": "org_direct"}
    return {"target_email": email, "target_type": "org_generic"}


def _compute_commercial_boost(item: Dict[str, Any]) -> Tuple[float, bool, bool, bool]:
    """Returns (boost_points, is_org, has_website, has_business_email)."""
    repo = item.get("repo") or {}
    meta = item.get("outreach_meta") or {}

    owner_type = str(meta.get("owner_type") or (repo.get("owner") or {}).get("type") or "").strip()
    is_org = bool(meta.get("is_organization")) or owner_type.lower() == "organization"

    website = str(meta.get("website_url") or repo.get("homepage") or "").strip()
    has_website = bool(meta.get("has_website")) or bool(website)

    contact = _derive_contact_for_scoring(meta)
    candidate_emails: List[str] = []
    for key in ("business_emails", "security_emails"):
        val = meta.get(key)
        if isinstance(val, list):
            candidate_emails.extend(str(e) for e in val)
    for key in ("owner_email", "recommended_to"):
        val = meta.get(key)
        if isinstance(val, str) and "@" in val:
            candidate_emails.append(val)
    if contact.get("target_email"):
        candidate_emails.append(str(contact["target_email"]))

    has_business_email = bool(meta.get("has_business_email")) or any(
        is_business_domain_email(e) and not is_generic_email(e) and not is_academic_email(e)
        for e in candidate_emails
    )
    has_direct_business_email = any(
        is_business_domain_email(e) and not is_generic_email(e) and not is_academic_email(e) and not _is_jobs_email(e)
        for e in candidate_emails
    )

    stars = int(repo.get("stargazers_count") or 0)
    boost = compute_b2b_startup_boost(stars, contact, has_website)
    if has_direct_business_email:
        boost += _BUSINESS_EMAIL_BOOST
    return boost, is_org, has_website, has_business_email


def score_candidate_repo(item: Dict[str, Any]) -> float:
    """Scores a candidate repo hit by severity, CWE precision, count, stars, and B2B signals."""
    findings = item.get("findings") or []
    if not findings:
        return 0.0
    best_finding_score = max(
        _SEVERITY_WEIGHTS.get(str(f.get("severity", "")), 0.0)
        + _CWE_WEIGHTS.get(str(f.get("cwe", "")), 0.0)
        for f in findings
    )
    stars = int((item.get("repo") or {}).get("stargazers_count") or 0)
    count_bonus = min(len(findings), 3) * 5.0
    star_bonus = min(stars, 50_000) / 1000.0
    commercial_boost, _, _, _ = _compute_commercial_boost(item)
    return round(best_finding_score + count_bonus + star_bonus + commercial_boost, 3)


def rank_and_select_top_k(hits: List[Dict[str, Any]], top_k: int = 6) -> List[Dict[str, Any]]:
    """Sorts candidate repos by signal score descending and keeps at most top_k."""
    if top_k <= 0:
        return []
    filtered_hits: List[Dict[str, Any]] = []
    for item in hits:
        prod_findings = [
            f for f in (item.get("findings") or [])
            if not is_non_prod_path(str(f.get("file") or ""))
        ]
        if not prod_findings:
            continue
        if len(prod_findings) == len(item.get("findings") or []):
            filtered_hits.append(item)
        else:
            copied = dict(item)
            copied["findings"] = prod_findings
            filtered_hits.append(copied)
    ranked = sorted(
        filtered_hits,
        key=lambda item: (
            score_candidate_repo(item),
            int((item.get("repo") or {}).get("stargazers_count") or 0),
            str((item.get("repo") or {}).get("full_name") or ""),
        ),
        reverse=True,
    )
    return ranked[:top_k]


def _extract_valid_emails(text: str) -> List[str]:
    emails: List[str] = []
    seen = set()
    for match in _EMAIL_RE.findall(text or ""):
        lowered = match.lower().rstrip(".")
        domain = lowered.split("@", 1)[-1]
        if any(domain == d or domain.endswith("." + d) for d in _IGNORED_EMAIL_DOMAINS):
            continue
        if lowered not in seen:
            seen.add(lowered)
            emails.append(match.rstrip("."))
    return emails


def _extract_private_reporting_note(security_md: str) -> str:
    """Extracts a concise private-reporting summary from SECURITY.md content."""
    lower = (security_md or "").lower()
    notes: List[str] = []
    if "advisories/new" in lower or "private vulnerability reporting" in lower or "security tab" in lower:
        notes.append("Prefers GitHub Private Vulnerability Reporting (Security Advisories)")
    elif "security advisory" in lower or "do not open a public issue" in lower or "don't open a public issue" in lower:
        notes.append("Requests private disclosure (avoid opening public issues)")
    if "pgp" in lower or "gpg" in lower:
        notes.append("Mentions PGP/GPG encryption")
    if "huntr" in lower or "hackerone" in lower or "bugcrowd" in lower:
        notes.append("Uses external vulnerability disclosure portal")
    if not notes:
        for raw_line in (security_md or "").splitlines():
            clean = raw_line.strip().lstrip("#>-* ").strip()
            if len(clean) >= 20 and any(k in clean.lower() for k in ("report", "security", "email", "contact", "disclos")):
                notes.append(clean[:140])
                break
    return "; ".join(notes) if notes else "SECURITY.md present (review policy before outreach)"


def _decode_github_content_text(payload: Dict[str, Any]) -> str:
    raw_content = payload.get("content") or ""
    encoding = (payload.get("encoding") or "").lower()
    if raw_content and encoding == "base64":
        try:
            return base64.b64decode(raw_content).decode("utf-8", errors="replace")
        except Exception:
            return ""
    return raw_content if isinstance(raw_content, str) else ""


def _security_md_prefers_advisory_only(security_md: str) -> bool:
    """Returns True when SECURITY.md prefers GitHub Advisories or forbids email."""
    lower = (security_md or "").lower()
    if not lower:
        return False
    return any(sig in lower for sig in _ADVISORY_ONLY_SIGNALS)


def _meta_prefers_advisory_only(meta: Dict[str, Any]) -> bool:
    if meta.get("prefers_private_advisory") or meta.get("forbids_email"):
        return True
    note = str(meta.get("private_reporting_note") or "").lower()
    return any(sig in note for sig in _ADVISORY_ONLY_SIGNALS)


def _resolve_channel_key(meta: Dict[str, Any]) -> str:
    if _meta_prefers_advisory_only(meta):
        return "security_advisory"
    if meta.get("security_md_found") and meta.get("security_emails"):
        return "security_md_email"
    explicit = str(meta.get("recommended_channel") or "").strip().lower()
    if explicit:
        return explicit
    founder = meta.get("founder_contact") or {}
    founder_channel = str(founder.get("recommended_channel") or "").strip().lower()
    if founder_channel:
        return founder_channel
    target_type = str(founder.get("target_type") or "").strip().lower()
    target_email = str(founder.get("target_email") or "").strip()
    if (
        target_type in ("founder_direct", "maintainer_direct")
        and target_email
        and not is_generic_email(target_email)
        and not _is_jobs_email(target_email)
    ):
        return "direct_founder_email"
    if target_type == "org_generic":
        return "direct_pr"
    rec_to = str(meta.get("recommended_to") or "").strip()
    if rec_to and _EMAIL_RE.fullmatch(rec_to) and not _is_jobs_email(rec_to):
        return "direct_pr" if is_generic_email(rec_to) else "direct_org_email"
    return "direct_pr"


def _format_recommended_channel(channel_key: str) -> str:
    mapping = {
        "direct_founder_email": "Direct Founder Email",
        "direct_org_email": "Direct Org Email",
        "direct_pr": "Direct GitHub PR",
        "security_advisory": "GitHub Security Advisory / SECURITY.md",
        "security_md_email": "GitHub Security Advisory / SECURITY.md",
    }
    return mapping.get(channel_key, "Direct GitHub PR")


def _format_founder_contact_line(meta: Dict[str, Any]) -> str:
    founder = meta.get("founder_contact") or {}
    if not founder:
        owner_name = str(meta.get("owner_name") or "Unknown").strip()
        owner_email = str(meta.get("owner_email") or "").strip()
        if owner_email and not is_generic_email(owner_email) and not _is_jobs_email(owner_email):
            return f"{owner_name} · `{owner_email}`"
        return owner_name

    parts: List[str] = []
    name = str(founder.get("target_name") or meta.get("owner_name") or "").strip()
    login = str(founder.get("github_login") or "").strip()
    if name and login and name.lower() != login.lower():
        parts.append(f"{name} (`@{login}`)")
    elif login:
        parts.append(f"`@{login}`")
    elif name:
        parts.append(name)

    target_email = str(founder.get("target_email") or "").strip()
    target_type = str(founder.get("target_type") or "").strip().lower()
    if target_email and not _is_jobs_email(target_email) and not is_generic_email(target_email):
        parts.append(f"`{target_email}` (`{target_type}`)")
    elif target_email and not _is_jobs_email(target_email):
        parts.append(f"no direct email (generic inbox: `{target_email}`)")

    twitter = str(founder.get("twitter") or "").strip().lstrip("@")
    if twitter and re.fullmatch(r"[A-Za-z0-9_]{1,30}", twitter):
        parts.append(f"X: [@{twitter}](https://x.com/{twitter})")

    blog = str(founder.get("blog") or "").strip()
    if blog:
        blog_url = blog
        if not re.match(r"^https?://", blog_url, re.IGNORECASE):
            if ":" not in blog_url and "." in blog_url:
                blog_url = f"https://{blog_url}"
            else:
                blog_url = ""
        if blog_url:
            parts.append(f"Blog: [{blog}]({blog_url})")

    return " · ".join(parts) if parts else "None resolved"


def _extract_first_name(full_name: str, fallback: str) -> str:
    cleaned = (full_name or "").strip()
    if not cleaned:
        return fallback
    first = cleaned.split()[0].strip(",.:;()[]")
    return first or fallback


def _build_outreach_action_link(full_name: str, meta: Dict[str, Any], email_draft: Dict[str, str]) -> str:
    """Builds a 1-tap mailto: Markdown link, Direct PR link, or GitHub Advisory fallback link."""
    advisory_url = f"https://github.com/{full_name}/security/advisories/new"
    repo_url = f"https://github.com/{full_name}"
    if _meta_prefers_advisory_only(meta):
        return f"[Open GitHub Security Advisory]({advisory_url})"
    channel = _resolve_channel_key(meta)
    if channel == "direct_pr":
        return f"[Open Direct GitHub PR]({repo_url})"
    to_addr = str(email_draft.get("to") or "").strip()
    if not to_addr or not _EMAIL_RE.fullmatch(to_addr) or _is_jobs_email(to_addr):
        return f"[Open GitHub Security Advisory]({advisory_url})"
    encoded_subject = quote(str(email_draft.get("subject") or ""), safe="")
    encoded_body = quote(str(email_draft.get("body") or ""), safe="")
    mailto_url = f"mailto:{to_addr}?subject={encoded_subject}&body={encoded_body}"
    return f"[1-Tap Send Email]({mailto_url})"


def fetch_repo_outreach_meta(
    full_name: str,
    owner_login: str,
    token: str = "",
    repo: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Queries GitHub API for SECURITY.md, founder/contributor contacts, owner profile, and B2B signals."""
    headers = _github_headers(token)
    security_md_found = False
    security_md_url = ""
    security_emails: List[str] = []
    private_reporting_note = ""
    prefers_private_advisory = False

    for sec_path in ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"):
        try:
            resp = _github_get_with_backoff(
                f"https://api.github.com/repos/{full_name}/contents/{sec_path}",
                headers=headers,
                timeout=10,
                max_retries=2,
            )
            if resp is not None and resp.ok:
                data = resp.json()
                text = _decode_github_content_text(data)
                security_md_found = True
                security_md_url = str(data.get("html_url") or f"https://github.com/{full_name}/blob/HEAD/{sec_path}")
                security_emails = [e for e in _extract_valid_emails(text) if not _is_jobs_email(e)]
                private_reporting_note = _extract_private_reporting_note(text)
                prefers_private_advisory = _security_md_prefers_advisory_only(text)
                break
        except Exception:
            continue

    repo_dict = repo or {}
    owner_login_clean = (owner_login or full_name.split("/", 1)[0]).strip()
    repo_name = full_name.split("/", 1)[1] if "/" in full_name else full_name
    owner_name = owner_login_clean
    owner_email = ""
    owner_type = str((repo_dict.get("owner") or {}).get("type") or "").strip()
    website_url = str(repo_dict.get("homepage") or "").strip()
    owner_profile_url = f"https://github.com/{owner_login_clean}" if owner_login_clean else ""
    if owner_login_clean:
        try:
            uresp = _github_get_with_backoff(
                f"https://api.github.com/users/{owner_login_clean}",
                headers=headers,
                timeout=10,
                max_retries=2,
            )
            if uresp is not None and uresp.ok:
                udata = uresp.json()
                raw_email = str(udata.get("email") or "").strip()
                valid_owner = [e for e in _extract_valid_emails(raw_email) if not _is_jobs_email(e)]
                if valid_owner:
                    owner_email = valid_owner[0]
                if udata.get("name"):
                    owner_name = str(udata["name"]).strip()
                if udata.get("html_url"):
                    owner_profile_url = str(udata["html_url"])
                if udata.get("type"):
                    owner_type = str(udata["type"]).strip()
                blog = str(udata.get("blog") or "").strip()
                if blog and not website_url:
                    website_url = blog
        except Exception:
            pass

    founder_contact = resolve_founder_contact(
        owner_login_clean,
        repo_name,
        org_email=owner_email,
        token=token,
        security_emails=security_emails,
        prefers_private_advisory=prefers_private_advisory,
        security_md_found=security_md_found,
        owner_name=owner_name,
    )

    all_emails: List[str] = []
    for e in list(security_emails) + ([founder_contact["target_email"]] if founder_contact.get("target_email") else []) + ([owner_email] if owner_email else []):
        if e and not _is_jobs_email(e) and e not in all_emails:
            all_emails.append(e)
    business_emails = [
        e for e in all_emails
        if is_business_domain_email(e) and not is_generic_email(e) and not is_academic_email(e)
    ]
    is_organization = owner_type.lower() == "organization"
    has_website = bool(website_url)
    has_business_email = bool(business_emails)

    recommended_channel = str(founder_contact.get("recommended_channel") or "direct_pr")
    target_email = str(founder_contact.get("target_email") or "").strip()
    if security_md_found and security_emails:
        recommended_to = security_emails[0]
    elif prefers_private_advisory:
        recommended_to = f"Private Security Reporting ({security_md_url or f'https://github.com/{full_name}/security/advisories/new'})"
    elif recommended_channel in ("direct_founder_email", "direct_org_email") and target_email and not _is_jobs_email(target_email):
        recommended_to = target_email
    elif security_md_found:
        recommended_to = f"Private Security Reporting ({security_md_url})"
    else:
        recommended_to = f"Direct GitHub PR (https://github.com/{full_name})"

    return {
        "security_md_found": security_md_found,
        "security_md_url": security_md_url,
        "security_emails": security_emails,
        "private_reporting_note": private_reporting_note,
        "prefers_private_advisory": prefers_private_advisory,
        "owner_name": owner_name,
        "owner_email": owner_email,
        "owner_type": owner_type or "User",
        "is_organization": is_organization,
        "website_url": website_url,
        "has_website": has_website,
        "business_emails": business_emails,
        "has_business_email": has_business_email,
        "owner_profile_url": owner_profile_url,
        "founder_contact": founder_contact,
        "recommended_channel": recommended_channel,
        "recommended_to": recommended_to,
    }


def _build_pr_and_email_drafts(item: Dict[str, Any]) -> Tuple[str, str, Dict[str, str]]:
    """Generates a concise PR title, PR summary, and phone-ready email draft."""
    repo = item["repo"]
    full_name = repo["full_name"]
    findings = item["findings"]
    primary = findings[0]
    cwe = primary["cwe"]
    file_path = primary["file"]
    line_no = primary["line"]
    category = primary["category"]
    meta = item.get("outreach_meta") or {}
    owner_label = meta.get("owner_name") or full_name.split("/", 1)[0]
    founder = meta.get("founder_contact") or {}
    target_type = str(founder.get("target_type") or "").strip().lower()
    if target_type in ("founder_direct", "maintainer_direct") and (founder.get("target_name") or founder.get("github_login")):
        greeting_name = _extract_first_name(
            str(founder.get("target_name") or ""),
            str(founder.get("github_login") or owner_label),
        )
    else:
        greeting_name = owner_label

    stem = Path(file_path).stem or "core"
    pr_title = f"security({stem}): remediate {cwe} in {Path(file_path).name}"
    pr_lines = [
        f"Audited `{file_path}` (L{line_no}) where Kavach AI flagged `[{primary['severity']}] {cwe} ({category})`.",
    ]
    if len(findings) > 1:
        extra = ", ".join(f"`{f['file']}:L{f['line']}` ({f['cwe']})" for f in findings[1:3])
        pr_lines.append(f"Additional locations to verify in the same scan: {extra}.")
    if primary.get("fix"):
        pr_lines.append(f"Suggested hardening pattern: `{primary['fix']}`.")
    pr_summary = " ".join(pr_lines)

    subject = f"Security note for {full_name}: {cwe} in {Path(file_path).name} (L{line_no})"
    disclosure_line = (
        f"Per your SECURITY.md ({meta['private_reporting_note']}), I am reaching out privately first."
        if meta.get("security_md_found")
        else "I'd be happy to open a minimal, tested PR or share details privately if you prefer."
    )
    body = (
        f"Hi {greeting_name},\n\n"
        f"I ran a local static AST/taint scan on {full_name} and wanted to flag a potential {cwe} "
        f"({category}) pattern at {file_path}:L{line_no} ({primary['url']}).\n\n"
        f"Flagged line:\n  {primary['snippet']}\n\n"
        f"{disclosure_line}\n\n"
        f"Best,\nRaja Rajak (Kavach AI — https://github.com/rajrajak99/kavach-ai)"
    )
    email_draft = {
        "to": meta.get("recommended_to") or f"GitHub Private Reporting (https://github.com/{full_name}/security/advisories/new)",
        "subject": subject,
        "body": body,
    }
    return pr_title, pr_summary, email_draft


_RETRYABLE_TRIAGE_STATUS_RE = re.compile(r"\bHTTP\s+(?:429|503)\b")


def _is_retryable_triage_result(tr: Any) -> bool:
    verdict = str(getattr(tr, "verdict", "") or "").upper()
    if verdict != "UNVERIFIED":
        return False
    reason = str(getattr(tr, "reason", "") or "")
    return bool(_RETRYABLE_TRIAGE_STATUS_RE.search(reason))


def apply_ai_triage_to_hits(
    hits: List[Dict[str, Any]],
    min_drop_confidence: float = 0.75,
    triage_fn: Optional[Callable[..., Any]] = None,
    pacing_seconds: float = 4.5,
    max_retries: int = 2,
    retry_base_seconds: float = 10.0,
    sleep_fn: Optional[Callable[[float], None]] = None,
    verified_only: bool = False,
    stats_out: Optional[Dict[str, int]] = None,
) -> List[Dict[str, Any]]:
    """
    Runs Stage 2 AI triage judge ONLY on shortlisted Daily Radar candidates.
    Paces consecutive Gemini calls (~13 RPM) and retries transient HTTP 429/503
    failures with exponential backoff. Drops findings classified as
    FALSE_POSITIVE or HARDENING_ONLY with confidence >= min_drop_confidence.
    When verified_only=True, keeps strictly TRUE_POSITIVE verdicts.
    """
    judge = triage_fn or triage_finding
    sleeper = (lambda sec: sleep_fn(sec)) if sleep_fn is not None else time.sleep
    verified_hits: List[Dict[str, Any]] = []
    last_was_gemini = False
    counts = {"dropped_fp_or_hardening": 0, "dropped_unverified": 0, "kept_true_positive": 0}

    for item in hits:
        kept_findings: List[Dict[str, Any]] = []
        for f in item.get("findings") or []:
            if last_was_gemini and pacing_seconds > 0:
                sleeper(pacing_seconds)
            src_ctx = str(f.get("triage_context") or f.get("context") or f.get("snippet") or "")
            file_path = str(f.get("file") or "")
            attempt = 0
            while True:
                tr = judge(f, src_ctx, file_path)
                if attempt >= max_retries or not _is_retryable_triage_result(tr):
                    break
                sleeper(retry_base_seconds * (2 ** attempt))
                attempt += 1

            provider_used = str(getattr(tr, "provider_used", "offline") or "offline")
            last_was_gemini = provider_used.lower().startswith("gemini:")
            verdict = str(getattr(tr, "verdict", "UNVERIFIED") or "UNVERIFIED").upper()
            confidence = float(getattr(tr, "confidence", 0.0) or 0.0)
            if verdict in ("FALSE_POSITIVE", "HARDENING_ONLY") and confidence >= min_drop_confidence:
                counts["dropped_fp_or_hardening"] += 1
                continue
            if verified_only and verdict != "TRUE_POSITIVE":
                counts["dropped_unverified"] += 1
                continue
            if verdict == "TRUE_POSITIVE":
                counts["kept_true_positive"] += 1
            enriched = dict(f)
            enriched["ai_triage"] = {
                "verdict": verdict,
                "confidence": round(confidence, 2),
                "input_source": str(getattr(tr, "input_source", "unknown") or "unknown"),
                "reason": str(getattr(tr, "reason", "") or "").strip(),
                "verified_fix": getattr(tr, "verified_fix", None),
                "provider": provider_used,
            }
            kept_findings.append(enriched)
        if kept_findings:
            copied = dict(item)
            copied["findings"] = kept_findings
            verified_hits.append(copied)
    if stats_out is not None:
        stats_out.update(counts)
    return verified_hits


def build_report(
    hits: List[Dict[str, Any]],
    scanned_count: int,
    top_k: int = 6,
    noise_metrics: Optional[Dict[str, Any]] = None,
    triage_stats: Optional[Dict[str, int]] = None,
    scan_counts: Optional[Dict[str, int]] = None,
) -> str:
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    selected = hits[:top_k] if top_k > 0 else []
    nm = noise_metrics or {"total_loc": 0, "median_per_kloc": 0.0, "p95_per_kloc": 0.0}
    lines = [
        f"# 🛡️ Kavach AI Daily Security Radar — {today}",
        "",
        f"Scanned **{scanned_count}** active public repositories (pushed within 14 days) and selected the **Top {len(selected)}** verified high-confidence candidates (cap `--top-k {top_k}`). "
        "**Human verification required** before opening any upstream PR or sending any email.",
        f"- **Wild-Repo Noise Metrics:** `{int(nm.get('total_loc') or 0):,}` scanned LOC · median `{float(nm.get('median_per_kloc') or 0.0):.2f}` findings/1k LOC · p95 `{float(nm.get('p95_per_kloc') or 0.0):.2f}` findings/1k LOC",
    ]
    if scan_counts:
        lines.append(
            f"- **Scan Coverage:** `{int(scan_counts.get('actual_scanned') or 0)}` scanned · "
            f"`{int(scan_counts.get('fetched_count') or 0)}` fetched · "
            f"`{int(scan_counts.get('skipped_cached') or 0)}` cached skipped · "
            f"`{int(scan_counts.get('skipped_tarball') or 0)}` tarball/timeout skipped"
        )
    if triage_stats:
        lines.append(
            f"- **Stage 2 AI Triage:** `{triage_stats.get('kept_true_positive', 0)}` verified `TRUE_POSITIVE` · "
            f"`{triage_stats.get('dropped_fp_or_hardening', 0)}` FP/hardening dropped · "
            f"`{triage_stats.get('dropped_unverified', 0)}` unverified skipped (transient API/quota error)"
        )
    lines.append("")
    if not selected:
        lines.append("0 verified high-confidence leads today")
        return "\n".join(lines)

    for rank, item in enumerate(selected, 1):
        repo = item["repo"]
        meta = item.get("outreach_meta") or {}
        sec_status = (
            f"Found ([policy]({meta['security_md_url']})) — {meta.get('private_reporting_note') or 'see policy'}"
            if meta.get("security_md_found")
            else "Not found"
        )
        sec_emails = ", ".join(meta.get("security_emails") or []) or "None"
        owner_email = meta.get("owner_email") or "None published"
        comm_boost, is_org, has_site, has_biz_email = _compute_commercial_boost(item)
        owner_type_label = "Organization" if is_org else str(meta.get("owner_type") or "User")
        website_label = str(meta.get("website_url") or repo.get("homepage") or "").strip() or "None"
        pr_title, pr_summary, email_draft = _build_pr_and_email_drafts(item)
        action_link = _build_outreach_action_link(repo["full_name"], meta, email_draft)
        founder_contact_line = _format_founder_contact_line(meta)
        channel_label = _format_recommended_channel(_resolve_channel_key(meta))
        boost_str = f"+{int(comm_boost)}" if comm_boost >= 0 else f"{int(comm_boost)}"

        repo_html_url = repo.get("html_url") or f"https://github.com/{repo['full_name']}"
        lines.append(
            f"### #{rank} [{repo['full_name']}]({repo_html_url}) "
            f"(⭐ {repo['stargazers_count']} · `{repo.get('language') or 'mixed'}` · score `{score_candidate_repo(item)}`)"
        )
        lines.append(f"- **SECURITY.md:** {sec_status} (emails: `{sec_emails}`)")
        lines.append(f"- **Lead / Founder Contact:** {founder_contact_line}")
        lines.append(f"- **Recommended Channel:** `{channel_label}`")
        lines.append(f"- **Owner Profile Email:** `{owner_email}` (business domain: `{has_biz_email}`)")
        lines.append(f"- **Commercial Profile:** `{owner_type_label}` · Website: `{website_label}` · B2B boost: `{boost_str}`")
        lines.append(f"- **Quick Action:** {action_link}")
        lines.append("")
        lines.append("**Flagged Locations (5-Line Phone Verification Context):**")
        for c in item["findings"][:3]:
            ext = Path(str(c.get("file") or "")).suffix.lower()
            fence_lang = _LANG_BY_EXT.get(ext, "text")
            context_block = c.get("context") or c["snippet"]
            lines.append(
                f"- **[{c['severity']}] {c['cwe']} ({c['category']})** — "
                f"[`{c['file']}:L{c['line']}`]({c['url']})"
            )
            lines.append(f"  ```{fence_lang}")
            for ctx_line in str(context_block).splitlines():
                lines.append(f"  {ctx_line}")
            lines.append("  ```")
            triage_info = c.get("ai_triage")
            if isinstance(triage_info, dict) and triage_info.get("verdict"):
                t_verdict = triage_info.get("verdict", "UNVERIFIED")
                t_conf = float(triage_info.get("confidence") or 0.0)
                t_reason = str(triage_info.get("reason") or "").strip()
                if t_reason:
                    lines.append(f"  - **AI Triage:** `{t_verdict}` (confidence `{t_conf:.2f}`) — {t_reason}")
                else:
                    lines.append(f"  - **AI Triage:** `{t_verdict}` (confidence `{t_conf:.2f}`)")
        lines.append("")
        lines.append("**Ready-to-Send PR Summary:**")
        lines.append(f"- **Title:** `{pr_title}`")
        lines.append(f"- **Summary:** {pr_summary}")
        lines.append("")
        lines.append("**Ready-to-Send Email Draft:**")
        lines.append(f"- **To:** `{email_draft['to']}`")
        lines.append(f"- **Subject:** `{email_draft['subject']}`")
        lines.append(f"- **Action:** {action_link}")
        lines.append("```text")
        lines.append(email_draft["body"])
        lines.append("```")
        lines.append("")
    return "\n".join(lines)


def _scan_one_repo_with_meta(
    repo: Dict[str, Any],
    token: str,
    repo_timeout: float,
) -> Tuple[str, List[Dict[str, Any]], Dict[str, int], Optional[Dict[str, Any]]]:
    full_name = repo["full_name"]
    stats: Dict[str, int] = {}
    try:
        cands = scan_repo_tarball(
            full_name,
            repo.get("default_branch", "main"),
            stats_out=stats,
            timeout_s=repo_timeout,
            token=token,
        )
    except TypeError:
        cands = scan_repo_tarball(full_name, repo.get("default_branch", "main"))

    meta: Optional[Dict[str, Any]] = None
    if cands:
        owner_login = ((repo.get("owner") or {}).get("login")) or full_name.split("/", 1)[0]
        try:
            meta = fetch_repo_outreach_meta(full_name, owner_login, token, repo=repo)
        except TypeError:
            meta = fetch_repo_outreach_meta(full_name, owner_login, token)
    return full_name, cands, stats, meta


def merge_radar_payloads(
    json_paths: List[Path],
    top_k: int = 10,
    counts_out: Optional[Dict[str, int]] = None,
) -> Tuple[List[Dict[str, Any]], int, Dict[str, Any]]:
    """Merges per-language Daily Radar JSON payloads into a unified top-k list & noise metrics."""
    merged_hits: List[Dict[str, Any]] = []
    seen_repos: set = set()
    total_scanned = 0
    all_stats: List[Dict[str, int]] = []
    agg_counts = {
        "fetched_count": 0,
        "actual_scanned": 0,
        "skipped_cached": 0,
        "skipped_tarball": 0,
    }

    for jp in json_paths:
        if not jp.exists():
            continue
        try:
            payload = json.loads(jp.read_text(encoding="utf-8"))
        except Exception:
            continue
        scanned_val = int(payload.get("actual_scanned") if payload.get("actual_scanned") is not None else (payload.get("scanned_count") or 0))
        total_scanned += scanned_val
        agg_counts["actual_scanned"] += scanned_val
        agg_counts["fetched_count"] += int(payload.get("fetched_count") or 0)
        agg_counts["skipped_cached"] += int(payload.get("skipped_cached") or 0)
        agg_counts["skipped_tarball"] += int(payload.get("skipped_tarball") or 0)
        for st in payload.get("repo_stats") or []:
            if isinstance(st, dict):
                all_stats.append(st)
        for item in payload.get("hits") or []:
            fn = str((item.get("repo") or {}).get("full_name") or "")
            if fn and fn in seen_repos:
                continue
            if fn:
                seen_repos.add(fn)
            merged_hits.append(item)

    if counts_out is not None:
        counts_out.update(agg_counts)
    top_hits = rank_and_select_top_k(merged_hits, top_k=top_k)
    noise_metrics = compute_noise_metrics(all_stats)
    return top_hits, total_scanned, noise_metrics


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Kavach AI Daily Public Repo Radar")
    ap.add_argument("--min-stars", type=int, default=20)
    ap.add_argument("--per-lang", type=int, default=4)
    ap.add_argument("--top-k", type=int, default=6)
    ap.add_argument("--languages", default="python,typescript,go", help="Comma-separated languages")
    ap.add_argument("--workers", type=int, default=5, help="Bounded concurrent scan workers per job")
    ap.add_argument("--repo-timeout", type=float, default=30.0, help="Strict per-repo scan timeout in seconds")
    ap.add_argument("--cache-file", default="", help="Optional path to 7-day scanned repo JSON cache")
    ap.add_argument("--cache-days", type=int, default=7, help="Skip repos scanned within N days")
    ap.add_argument("--json-out", default="", help="Optional JSON output path for matrix merge")
    ap.add_argument("--merge", nargs="+", default=None, help="Merge per-language JSON files into one report")
    ap.add_argument("--ai-triage", dest="ai_triage", action="store_true", help="Enable Stage 2 AI triage judge on shortlisted candidates")
    ap.add_argument("--out", default="")
    args = ap.parse_args(argv)

    ai_triage_enabled = bool(
        args.ai_triage
        or (os.getenv("GEMINI_API_KEY") or "").strip()
        or (os.getenv("OPENAI_API_KEY") or "").strip()
    )

    if args.merge:
        merge_paths = [Path(p) for p in args.merge]
        merged_counts: Dict[str, int] = {}
        top_hits, scanned_total, noise_metrics = merge_radar_payloads(merge_paths, top_k=args.top_k, counts_out=merged_counts)
        triage_stats: Optional[Dict[str, int]] = None
        if ai_triage_enabled:
            triage_stats = {}
            top_hits = apply_ai_triage_to_hits(top_hits, verified_only=True, stats_out=triage_stats)
        report = build_report(
            top_hits,
            scanned_total,
            top_k=args.top_k,
            noise_metrics=noise_metrics,
            triage_stats=triage_stats,
            scan_counts=merged_counts,
        )
        if args.out:
            Path(args.out).write_text(report, encoding="utf-8")
        else:
            print(report)
        return 0

    token = os.getenv("GITHUB_TOKEN", "")
    langs = tuple(l.strip().lower() for l in str(args.languages).split(",") if l.strip())
    cache_path = Path(args.cache_file) if str(args.cache_file or "").strip() else None
    seen_cache = load_seen_cache(cache_path, max_age_days=args.cache_days)

    repos: List[Dict[str, Any]] = []
    seen = set()
    fetched_count = 0
    skipped_cached = 0
    for lang in langs:
        fetch_stats: Dict[str, int] = {}
        try:
            fetched_batch = fetch_active_repos(
                lang,
                args.min_stars,
                args.per_lang,
                token,
                exclude_names=seen_cache,
                stats_out=fetch_stats,
            )
        except TypeError:
            fetched_batch = fetch_active_repos(lang, args.min_stars, args.per_lang, token)
        if fetch_stats:
            fetched_count += int(fetch_stats.get("fetched_raw") or 0)
            skipped_cached += int(fetch_stats.get("skipped_cached") or 0)
        else:
            fetched_count += len(fetched_batch)
        for r in fetched_batch:
            fn = r.get("full_name")
            if not fn or fn in seen or "kavach" in fn.lower():
                continue
            if fn in seen_cache:
                skipped_cached += 1
                continue
            seen.add(fn)
            repos.append(r)

    hits: List[Dict[str, Any]] = []
    repo_stats: List[Dict[str, int]] = []
    actual_scanned = 0
    skipped_tarball = 0
    now_iso = datetime.now(timezone.utc).isoformat()
    max_workers = max(1, min(int(args.workers), max(1, len(repos))))

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        future_map = {
            pool.submit(_scan_one_repo_with_meta, r, token, float(args.repo_timeout)): r
            for r in repos
        }
        for fut in concurrent.futures.as_completed(future_map):
            r = future_map[fut]
            try:
                fn, cands, stats, meta = fut.result(timeout=float(args.repo_timeout) + 5.0)
            except Exception:
                skipped_tarball += 1
                continue
            if stats or cands:
                actual_scanned += 1
                if cache_path is not None:
                    seen_cache[fn] = now_iso
                if stats:
                    repo_stats.append(stats)
            else:
                skipped_tarball += 1
            if cands and meta is not None:
                hits.append({"repo": r, "findings": cands, "outreach_meta": meta})

    if cache_path is not None:
        save_seen_cache(cache_path, seen_cache)

    top_hits = rank_and_select_top_k(hits, top_k=args.top_k)
    triage_stats = None
    if ai_triage_enabled and not (args.json_out and not args.out):
        triage_stats = {}
        top_hits = apply_ai_triage_to_hits(top_hits, verified_only=True, stats_out=triage_stats)
    noise_metrics = compute_noise_metrics(repo_stats)
    scan_counts = {
        "fetched_count": fetched_count,
        "actual_scanned": actual_scanned,
        "skipped_cached": skipped_cached,
        "skipped_tarball": skipped_tarball,
    }

    if args.json_out:
        payload = {
            "scanned_count": actual_scanned,
            "actual_scanned": actual_scanned,
            "fetched_count": fetched_count,
            "skipped_cached": skipped_cached,
            "skipped_tarball": skipped_tarball,
            "repo_stats": repo_stats,
            "hits": top_hits,
        }
        Path(args.json_out).write_text(json.dumps(payload, indent=2), encoding="utf-8")

    report = build_report(
        top_hits,
        actual_scanned,
        top_k=args.top_k,
        noise_metrics=noise_metrics,
        triage_stats=triage_stats,
        scan_counts=scan_counts,
    )
    if args.out:
        Path(args.out).write_text(report, encoding="utf-8")
    elif not args.json_out:
        print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
