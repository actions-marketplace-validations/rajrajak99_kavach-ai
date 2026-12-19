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
import io
import math
import os
import re
import statistics
import sys
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.diff_parser import DiffParser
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
_ORG_WEBSITE_BOOST = 25.0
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


def fetch_active_repos(language: str, min_stars: int, per_lang: int, token: str) -> List[Dict[str, Any]]:
    since = (datetime.now(timezone.utc) - timedelta(days=14)).strftime("%Y-%m-%d")
    query = f"language:{language} stars:>={min_stars} size:<50000 pushed:>={since} archived:false fork:false"
    try:
        resp = requests.get(
            "https://api.github.com/search/repositories",
            params={"q": query, "sort": "updated", "order": "desc", "per_page": per_lang},
            headers=_github_headers(token),
            timeout=15,
        )
        if not resp.ok:
            return []
        return resp.json().get("items", [])
    except Exception:
        return []


def _download_bounded_tarball(url: str, max_bytes: int = 20 * 1024 * 1024) -> Optional[bytes]:
    try:
        with requests.get(
            url,
            headers={"User-Agent": _USER_AGENT},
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
) -> List[Dict[str, Any]]:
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
    total_loc = 0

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
                            "fix": (getattr(f, "fixed_code", "") or "")[:180],
                            "url": f"https://github.com/{full_name}/blob/{default_branch}/{rel_path}#L{f.line_number}",
                        })
                scanned += 1
                if scanned >= max_files or len(candidates) >= 10:
                    break
    except Exception:
        return []

    if stats_out is not None:
        stats_out["loc"] = total_loc
        stats_out["files"] = scanned
        stats_out["findings"] = len(candidates)
    return candidates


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


def _compute_commercial_boost(item: Dict[str, Any]) -> Tuple[float, bool, bool, bool]:
    """Returns (boost_points, is_org, has_website, has_business_email)."""
    repo = item.get("repo") or {}
    meta = item.get("outreach_meta") or {}

    owner_type = str(meta.get("owner_type") or (repo.get("owner") or {}).get("type") or "").strip()
    is_org = bool(meta.get("is_organization")) or owner_type.lower() == "organization"

    website = str(meta.get("website_url") or repo.get("homepage") or "").strip()
    has_website = bool(meta.get("has_website")) or bool(website)

    candidate_emails: List[str] = []
    for key in ("business_emails", "security_emails"):
        val = meta.get(key)
        if isinstance(val, list):
            candidate_emails.extend(str(e) for e in val)
    for key in ("owner_email", "recommended_to"):
        val = meta.get(key)
        if isinstance(val, str) and "@" in val:
            candidate_emails.append(val)

    has_business_email = bool(meta.get("has_business_email")) or any(
        is_business_domain_email(e) for e in candidate_emails
    )

    boost = 0.0
    if is_org and has_website:
        boost += _ORG_WEBSITE_BOOST
    if has_business_email:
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
    ranked = sorted(
        hits,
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


def _build_outreach_action_link(full_name: str, meta: Dict[str, Any], email_draft: Dict[str, str]) -> str:
    """Builds a 1-tap mailto: Markdown link or GitHub Advisory fallback link."""
    advisory_url = f"https://github.com/{full_name}/security/advisories/new"
    if _meta_prefers_advisory_only(meta):
        return f"[Open GitHub Security Advisory]({advisory_url})"
    to_addr = str(email_draft.get("to") or "").strip()
    if not to_addr or not _EMAIL_RE.fullmatch(to_addr):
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
    """Queries GitHub API for SECURITY.md, owner profile email, and B2B/commercial signals."""
    headers = _github_headers(token)
    security_md_found = False
    security_md_url = ""
    security_emails: List[str] = []
    private_reporting_note = ""
    prefers_private_advisory = False

    for sec_path in ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"):
        try:
            resp = requests.get(
                f"https://api.github.com/repos/{full_name}/contents/{sec_path}",
                headers=headers,
                timeout=10,
            )
            if resp.ok:
                data = resp.json()
                text = _decode_github_content_text(data)
                security_md_found = True
                security_md_url = str(data.get("html_url") or f"https://github.com/{full_name}/blob/HEAD/{sec_path}")
                security_emails = _extract_valid_emails(text)
                private_reporting_note = _extract_private_reporting_note(text)
                prefers_private_advisory = _security_md_prefers_advisory_only(text)
                break
        except Exception:
            continue

    repo_dict = repo or {}
    owner_name = owner_login or full_name.split("/", 1)[0]
    owner_email = ""
    owner_type = str((repo_dict.get("owner") or {}).get("type") or "").strip()
    website_url = str(repo_dict.get("homepage") or "").strip()
    owner_profile_url = f"https://github.com/{owner_name}" if owner_name else ""
    if owner_name:
        try:
            uresp = requests.get(
                f"https://api.github.com/users/{owner_name}",
                headers=headers,
                timeout=10,
            )
            if uresp.ok:
                udata = uresp.json()
                raw_email = str(udata.get("email") or "").strip()
                valid_owner = _extract_valid_emails(raw_email)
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

    all_emails = security_emails + ([owner_email] if owner_email and owner_email not in security_emails else [])
    business_emails = [e for e in all_emails if is_business_domain_email(e)]
    is_organization = owner_type.lower() == "organization"
    has_website = bool(website_url)
    has_business_email = bool(business_emails)

    preferred_email = business_emails[0] if business_emails else (security_emails[0] if security_emails else owner_email)
    if preferred_email:
        recommended_to = preferred_email
    elif security_md_found:
        recommended_to = f"Private Security Reporting ({security_md_url})"
    else:
        recommended_to = f"GitHub Private Reporting / Issue (https://github.com/{full_name}/security/advisories/new)"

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
    pilot_line = (
        "If your team also wants an automated pre-merge security gate on private repos and PRs, "
        "happy to set up a quick Kavach AI pilot (https://kavach-security.vercel.app)."
    )
    body = (
        f"Hi {owner_label},\n\n"
        f"I ran a local static AST/taint scan on {full_name} and wanted to flag a potential {cwe} "
        f"({category}) pattern at {file_path}:L{line_no} ({primary['url']}).\n\n"
        f"Flagged line:\n  {primary['snippet']}\n\n"
        f"{disclosure_line}\n\n"
        f"{pilot_line}\n\n"
        f"Best,\nRaja Rajak (Kavach AI — https://github.com/rajrajak99/kavach-ai)"
    )
    email_draft = {
        "to": meta.get("recommended_to") or f"GitHub Private Reporting (https://github.com/{full_name}/security/advisories/new)",
        "subject": subject,
        "body": body,
    }
    return pr_title, pr_summary, email_draft


def build_report(
    hits: List[Dict[str, Any]],
    scanned_count: int,
    top_k: int = 6,
    noise_metrics: Optional[Dict[str, Any]] = None,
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
        "",
    ]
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

        lines.append(
            f"### #{rank} [{repo['full_name']}]({repo['html_url']}) "
            f"(⭐ {repo['stargazers_count']} · `{repo.get('language') or 'mixed'}` · score `{score_candidate_repo(item)}`)"
        )
        lines.append(f"- **SECURITY.md:** {sec_status} (emails: `{sec_emails}`)")
        lines.append(f"- **Owner Profile Email:** `{owner_email}` (business domain: `{has_biz_email}`)")
        lines.append(f"- **Commercial Profile:** `{owner_type_label}` · Website: `{website_label}` · B2B boost: `+{int(comm_boost)}`")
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


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Kavach AI Daily Public Repo Radar")
    ap.add_argument("--min-stars", type=int, default=20)
    ap.add_argument("--per-lang", type=int, default=4)
    ap.add_argument("--top-k", type=int, default=6)
    ap.add_argument("--out", default="")
    args = ap.parse_args(argv)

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
    repo_stats: List[Dict[str, int]] = []
    for r in repos:
        stats: Dict[str, int] = {}
        try:
            cands = scan_repo_tarball(r["full_name"], r.get("default_branch", "main"), stats_out=stats)
        except TypeError:
            cands = scan_repo_tarball(r["full_name"], r.get("default_branch", "main"))
        if stats:
            repo_stats.append(stats)
        if cands:
            owner_login = ((r.get("owner") or {}).get("login")) or r["full_name"].split("/", 1)[0]
            try:
                meta = fetch_repo_outreach_meta(r["full_name"], owner_login, token, repo=r)
            except TypeError:
                meta = fetch_repo_outreach_meta(r["full_name"], owner_login, token)
            hits.append({"repo": r, "findings": cands, "outreach_meta": meta})

    top_hits = rank_and_select_top_k(hits, top_k=args.top_k)
    noise_metrics = compute_noise_metrics(repo_stats)

    report = build_report(top_hits, len(repos), top_k=args.top_k, noise_metrics=noise_metrics)
    if args.out:
        Path(args.out).write_text(report, encoding="utf-8")
    else:
        print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
