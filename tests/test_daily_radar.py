import base64
from pathlib import Path
from unittest.mock import MagicMock

from scripts import daily_radar


def test_is_scannable_member_filters_tests_scripts_configs_and_keeps_app_code():
    assert daily_radar.is_scannable_member("src/api/users.py", 1200) is True
    assert daily_radar.is_scannable_member("internal/handler/auth.go", 2048) is True
    assert daily_radar.is_scannable_member("scripts/deploy.py", 1024) is False
    assert daily_radar.is_scannable_member("script/downloadFfmpeg.ts", 1024) is False
    assert daily_radar.is_scannable_member("examples/demo.py", 1024) is False
    assert daily_radar.is_scannable_member("bench/plot.py", 1024) is False
    assert daily_radar.is_scannable_member("vite.config.ts", 500) is False
    assert daily_radar.is_scannable_member("src/app.test.tsx", 500) is False
    assert daily_radar.is_scannable_member("conftest.py", 500) is False


def test_rank_and_select_top_k_prioritizes_higher_signal_and_caps_at_k():
    hits = []
    for idx in range(8):
        sev = "CRITICAL" if idx in (2, 5, 7) else "HIGH"
        cwe = "CWE-89" if idx in (2, 7) else "CWE-918"
        hits.append({
            "repo": {
                "full_name": f"org/repo-{idx}",
                "html_url": f"https://github.com/org/repo-{idx}",
                "stargazers_count": 200 + idx * 100,
                "language": "Python",
            },
            "findings": [
                {
                    "file": "app.py",
                    "line": 10 + idx,
                    "cwe": cwe,
                    "severity": sev,
                    "category": "TestFinding",
                    "snippet": "cursor.execute(f'SELECT * FROM t WHERE id={uid}')",
                    "url": f"https://github.com/org/repo-{idx}/blob/main/app.py#L10",
                }
            ],
        })

    top6 = daily_radar.rank_and_select_top_k(hits, top_k=6)
    assert len(top6) == 6
    assert [item["repo"]["full_name"] for item in top6[:2]] == ["org/repo-7", "org/repo-2"]
    assert daily_radar.rank_and_select_top_k(hits, top_k=0) == []


def test_fetch_repo_outreach_meta_extracts_security_md_and_owner_fallback(monkeypatch):
    sec_md = (
        "# Security Policy\n"
        "Please do not open a public issue. Report vulnerabilities privately via "
        "security@acme-sec.io or GitHub Private Vulnerability Reporting.\n"
    )
    sec_b64 = base64.b64encode(sec_md.encode("utf-8")).decode("ascii")

    def fake_get_with_security(url, headers=None, timeout=10):
        resp = MagicMock()
        if url.endswith("/contents/SECURITY.md"):
            resp.ok = True
            resp.json.return_value = {
                "content": sec_b64,
                "encoding": "base64",
                "html_url": "https://github.com/acme/api/blob/main/SECURITY.md",
            }
            return resp
        if url.endswith("/users/acme"):
            resp.ok = True
            resp.json.return_value = {
                "name": "Acme Maintainer",
                "email": "founder@acme-sec.io",
                "html_url": "https://github.com/acme",
            }
            return resp
        resp.ok = False
        return resp

    monkeypatch.setattr(daily_radar.requests, "get", fake_get_with_security)
    meta = daily_radar.fetch_repo_outreach_meta("acme/api", "acme")
    assert meta["security_md_found"] is True
    assert meta["security_emails"] == ["security@acme-sec.io"]
    assert meta["owner_email"] == "founder@acme-sec.io"
    assert meta["recommended_to"] == "security@acme-sec.io"
    assert "private" in meta["private_reporting_note"].lower()

    # Fallback to owner public email when SECURITY.md is missing
    def fake_get_owner_only(url, headers=None, timeout=10):
        resp = MagicMock()
        if url.endswith("/users/solo-dev"):
            resp.ok = True
            resp.json.return_value = {
                "name": "Solo Dev",
                "email": "solo@example-app.dev",
                "html_url": "https://github.com/solo-dev",
            }
            return resp
        resp.ok = False
        return resp

    monkeypatch.setattr(daily_radar.requests, "get", fake_get_owner_only)
    meta2 = daily_radar.fetch_repo_outreach_meta("solo-dev/backend", "solo-dev")
    assert meta2["security_md_found"] is False
    assert meta2["owner_email"] == "solo@example-app.dev"
    assert meta2["recommended_to"] == "solo@example-app.dev"


def test_build_report_and_main_include_phone_ready_pr_and_email_drafts(monkeypatch, tmp_path):
    sample_hits = [
        {
            "repo": {
                "full_name": "acme/payments",
                "html_url": "https://github.com/acme/payments",
                "stargazers_count": 450,
                "language": "Python",
                "default_branch": "main",
                "owner": {"login": "acme"},
            },
            "findings": [
                {
                    "file": "api/orders.py",
                    "line": 42,
                    "cwe": "CWE-89",
                    "severity": "CRITICAL",
                    "category": "SQL Injection via Dynamic String Formatting",
                    "snippet": 'cursor.execute(f"SELECT * FROM orders WHERE id = {oid}")',
                    "fix": 'cursor.execute("SELECT * FROM orders WHERE id = ?", (oid,))',
                    "url": "https://github.com/acme/payments/blob/main/api/orders.py#L42",
                }
            ],
        }
    ]

    monkeypatch.setattr(
        daily_radar,
        "fetch_active_repos",
        lambda lang, min_stars, per_lang, token: [sample_hits[0]["repo"]] if lang == "python" else [],
    )
    monkeypatch.setattr(
        daily_radar,
        "scan_repo_tarball",
        lambda full_name, default_branch: sample_hits[0]["findings"],
    )
    monkeypatch.setattr(
        daily_radar,
        "fetch_repo_outreach_meta",
        lambda full_name, owner_login, token="": {
            "security_md_found": True,
            "security_md_url": "https://github.com/acme/payments/blob/main/SECURITY.md",
            "security_emails": ["sec@acme.dev"],
            "private_reporting_note": "Requests private disclosure",
            "owner_name": "Acme Team",
            "owner_email": "hi@acme.dev",
            "owner_profile_url": "https://github.com/acme",
            "recommended_to": "sec@acme.dev",
        },
    )

    out_file = Path(tmp_path) / "radar.md"
    rc = daily_radar.main(["--min-stars", "200", "--per-lang", "4", "--top-k", "6", "--out", str(out_file)])
    assert rc == 0
    md = out_file.read_text(encoding="utf-8")
    assert "Top 1" in md
    assert "### #1 [acme/payments]" in md
    assert "**Ready-to-Send PR Summary:**" in md
    assert "**Ready-to-Send Email Draft:**" in md
    assert "- **To:** `sec@acme.dev`" in md
    assert "- **Subject:** `Security note for acme/payments: CWE-89 in orders.py (L42)`" in md
    assert "SECURITY.md:" in md
    assert "happy to set up a quick Kavach AI pilot" not in md
    assert "kavach-security.vercel.app" not in md


def test_is_business_domain_email_excludes_free_personal_providers():
    for free_email in (
        "dev@gmail.com",
        "dev@yahoo.com",
        "dev@outlook.com",
        "dev@proton.me",
        "dev@icloud.com",
        "992822653@qq.com",
        "dev@163.com",
        "dev@foxmail.com",
        "dev@rediffmail.com",
        "12345+user@users.noreply.github.com",
    ):
        assert daily_radar.is_business_domain_email(free_email) is False

    assert daily_radar.is_business_domain_email("security@company.com") is True
    assert daily_radar.is_business_domain_email("hello@company.com") is True


def test_commercial_org_and_business_email_boost_ranks_b2b_above_hobby_repo(monkeypatch):
    def fake_get_b2b(url, headers=None, timeout=10):
        resp = MagicMock()
        if url.endswith("/users/acme-ai"):
            resp.ok = True
            resp.json.return_value = {
                "type": "Organization",
                "name": "Acme AI",
                "blog": "https://acme-ai.com",
                "email": "security@acme-ai.com",
                "html_url": "https://github.com/acme-ai",
            }
            return resp
        if url.endswith("/users/hobby-dev"):
            resp.ok = True
            resp.json.return_value = {
                "type": "User",
                "name": "Hobby Dev",
                "blog": "",
                "email": "hobbydev@gmail.com",
                "html_url": "https://github.com/hobby-dev",
            }
            return resp
        resp.ok = False
        return resp

    monkeypatch.setattr(daily_radar.requests, "get", fake_get_b2b)

    b2b_repo = {
        "full_name": "acme-ai/cloud-agent",
        "html_url": "https://github.com/acme-ai/cloud-agent",
        "stargazers_count": 300,
        "language": "Python",
        "homepage": "https://acme-ai.com",
        "owner": {"login": "acme-ai", "type": "Organization"},
    }
    hobby_repo = {
        "full_name": "hobby-dev/toy-script",
        "html_url": "https://github.com/hobby-dev/toy-script",
        "stargazers_count": 2000,
        "language": "Python",
        "homepage": "",
        "owner": {"login": "hobby-dev", "type": "User"},
    }

    b2b_meta = daily_radar.fetch_repo_outreach_meta("acme-ai/cloud-agent", "acme-ai", repo=b2b_repo)
    hobby_meta = daily_radar.fetch_repo_outreach_meta("hobby-dev/toy-script", "hobby-dev", repo=hobby_repo)

    assert b2b_meta["is_organization"] is True
    assert b2b_meta["has_website"] is True
    assert b2b_meta["has_business_email"] is True
    assert hobby_meta["is_organization"] is False
    assert hobby_meta["has_business_email"] is False

    b2b_item = {
        "repo": b2b_repo,
        "outreach_meta": b2b_meta,
        "findings": [
            {
                "file": "api/proxy.py",
                "line": 12,
                "cwe": "CWE-918",
                "severity": "HIGH",
                "category": "SSRF",
                "snippet": "requests.get(target_url)",
                "url": "https://github.com/acme-ai/cloud-agent/blob/main/api/proxy.py#L12",
            }
        ],
    }
    hobby_item = {
        "repo": hobby_repo,
        "outreach_meta": hobby_meta,
        "findings": [
            {
                "file": "cli.py",
                "line": 8,
                "cwe": "CWE-89",
                "severity": "CRITICAL",
                "category": "SQL Injection",
                "snippet": "cursor.execute(f'SELECT * FROM t WHERE id={uid}')",
                "url": "https://github.com/hobby-dev/toy-script/blob/main/cli.py#L8",
            }
        ],
    }

    b2b_score = daily_radar.score_candidate_repo(b2b_item)
    hobby_score = daily_radar.score_candidate_repo(hobby_item)
    # B2B gets 25(HIGH)+10(CWE-918)+5(count)+0.3(stars)+40(sweet spot)+10(site)+30(direct biz email) = 120.3
    # Hobby gets 40(CRITICAL)+25(CWE-89)+5(count)+2.0(stars)+40(sweet spot)+0(no site)+0(free gmail) = 112.0
    assert b2b_score == 120.3
    assert hobby_score == 112.0

    ranked = daily_radar.rank_and_select_top_k([hobby_item, b2b_item], top_k=6)
    assert [r["repo"]["full_name"] for r in ranked] == ["acme-ai/cloud-agent", "hobby-dev/toy-script"]

    _, _, draft = daily_radar._build_pr_and_email_drafts(b2b_item)
    sec_idx = draft["body"].index("I ran a local static AST/taint scan")
    best_idx = draft["body"].index("Best,\nRaja Rajak")
    assert sec_idx < best_idx
    assert "happy to set up a quick Kavach AI pilot" not in draft["body"]
    assert "kavach-security.vercel.app" not in draft["body"]


def test_strict_gate_suppresses_cli_fetch_and_keeps_web_reachable_ssrf():
    cli_code = "export async function status(url: string) {\n  return fetch(url);\n}\n"
    assert daily_radar.passes_strict_exploitability_gate(
        "src/cli/dashboard.ts", "CWE-918", "return fetch(url);", cli_code
    ) is False
    assert daily_radar.passes_strict_exploitability_gate(
        "cmd/tool/main.go", "CWE-918", 'http.NewRequest("GET", target, nil)', "package main\n"
    ) is False
    assert daily_radar.passes_strict_exploitability_gate(
        "src/harnesses/pentest/docker.ts", "CWE-918", "fetch(endpoint)", cli_code
    ) is False

    # Same CLI path WITH explicit untrusted web/API input source stays flagged
    api_cli_code = "const target = req.query.url;\nreturn fetch(target);\n"
    assert daily_radar.passes_strict_exploitability_gate(
        "src/cli/server.ts", "CWE-918", "return fetch(target);", api_cli_code
    ) is True

    # Static relative/bundled asset URLs are suppressed even outside CLI paths
    assert daily_radar.passes_strict_exploitability_gate(
        "web/loader.js",
        "CWE-918",
        'fetch(new URL("./pipefish.wasm", import.meta.url))',
        'export const load = () => fetch(new URL("./pipefish.wasm", import.meta.url));',
    ) is False


def test_strict_gate_suppresses_hardcoded_cwe78_and_env_var_cwe798():
    # CWE-78 hardcoded literals suppressed
    assert daily_radar.passes_strict_exploitability_gate(
        "internal/probe.go", "CWE-78", 'exec.Command("bash", "-c", "uname -a")', ""
    ) is False
    assert daily_radar.passes_strict_exploitability_gate(
        "core/runner.py", "CWE-78", 'subprocess.run("echo ok", shell=True)', ""
    ) is False
    # CWE-78 dynamic inputs kept
    assert daily_radar.passes_strict_exploitability_gate(
        "source/hub.go", "CWE-78", 'exec.Command("sh", "-c", line[2:])', ""
    ) is True
    assert daily_radar.passes_strict_exploitability_gate(
        "core/runner.py", "CWE-78", 'subprocess.run(f"echo {user_cmd}", shell=True)', ""
    ) is True

    # CWE-798 env-var name constants suppressed
    assert daily_radar.passes_strict_exploitability_gate(
        "config/settings.py", "CWE-798", 'ENV_FOO_API_KEY = "FOO_API_KEY"', ""
    ) is False
    assert daily_radar.passes_strict_exploitability_gate(
        "config/env.ts", "CWE-798", 'export const OPENAI_API_KEY_ENV = "OPENAI_API_KEY";', ""
    ) is False
    # Real secret values kept (assembled dynamically to avoid triggering secret scanners)
    fake_stripe = "sk_" + "live_51abcdef1234567890abcdef"
    assert daily_radar.passes_strict_exploitability_gate(
        "config/settings.py", "CWE-798", f'STRIPE_KEY = "{fake_stripe}"', ""
    ) is True
    assert daily_radar.passes_strict_exploitability_gate(
        "config/settings.py", "CWE-798", 'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"', ""
    ) is True


def test_build_report_mailto_encoding_and_advisory_only_fallback():
    from urllib.parse import quote

    code_sample = "\n".join([
        "line 1",
        "line 2",
        "cursor.execute(f'SELECT * FROM t WHERE id={uid}')",
        "line 4",
        "line 5",
    ])
    context_5line = daily_radar._extract_context_snippet(code_sample, line_number=3, radius=2)
    assert len(context_5line.splitlines()) == 5
    assert "> 3 |" in context_5line

    email_item = {
        "repo": {
            "full_name": "acme/cloud",
            "html_url": "https://github.com/acme/cloud",
            "stargazers_count": 600,
            "language": "Python",
            "owner": {"login": "acme", "type": "Organization"},
        },
        "outreach_meta": {
            "security_md_found": False,
            "security_emails": [],
            "private_reporting_note": "",
            "prefers_private_advisory": False,
            "owner_name": "Acme Security",
            "owner_email": "security@acme.dev",
            "owner_type": "Organization",
            "is_organization": True,
            "website_url": "https://acme.dev",
            "has_website": True,
            "business_emails": ["security@acme.dev"],
            "has_business_email": True,
            "recommended_to": "security@acme.dev",
        },
        "findings": [
            {
                "file": "api/db.py",
                "line": 3,
                "cwe": "CWE-89",
                "severity": "CRITICAL",
                "category": "SQL Injection",
                "snippet": "cursor.execute(f'SELECT * FROM t WHERE id={uid}')",
                "context": context_5line,
                "fix": 'cursor.execute("SELECT * FROM t WHERE id = ?", (uid,))',
                "url": "https://github.com/acme/cloud/blob/main/api/db.py#L3",
            }
        ],
    }

    advisory_item = {
        "repo": {
            "full_name": "safe-org/service",
            "html_url": "https://github.com/safe-org/service",
            "stargazers_count": 700,
            "language": "Go",
            "owner": {"login": "safe-org", "type": "Organization"},
        },
        "outreach_meta": {
            "security_md_found": True,
            "security_md_url": "https://github.com/safe-org/service/blob/main/SECURITY.md",
            "security_emails": ["sec@safe-org.dev"],
            "private_reporting_note": "Prefers GitHub Private Vulnerability Reporting (Security Advisories)",
            "prefers_private_advisory": True,
            "owner_name": "Safe Org",
            "owner_email": "sec@safe-org.dev",
            "owner_type": "Organization",
            "is_organization": True,
            "website_url": "https://safe-org.dev",
            "has_website": True,
            "business_emails": ["sec@safe-org.dev"],
            "has_business_email": True,
            "recommended_to": "sec@safe-org.dev",
        },
        "findings": [
            {
                "file": "internal/exec.go",
                "line": 12,
                "cwe": "CWE-78",
                "severity": "CRITICAL",
                "category": "COMMAND_INJECTION",
                "snippet": 'exec.Command("sh", "-c", userCmd)',
                "context": '  10 | func run(userCmd string) {\n  11 |   // shell\n> 12 |   exec.Command("sh", "-c", userCmd)\n  13 | }',
                "url": "https://github.com/safe-org/service/blob/main/internal/exec.go#L12",
            }
        ],
    }

    metrics = daily_radar.compute_noise_metrics([
        {"loc": 1000, "findings": 0},
        {"loc": 2000, "findings": 2},
        {"loc": 1000, "findings": 4},
    ])
    assert metrics["total_loc"] == 4000
    assert metrics["median_per_kloc"] == 1.0
    assert metrics["p95_per_kloc"] == 3.7

    md_email = daily_radar.build_report([email_item], scanned_count=3, top_k=6, noise_metrics=metrics)
    assert "4,000" in md_email
    assert "median `1.00` findings/1k LOC" in md_email
    assert "p95 `3.70` findings/1k LOC" in md_email
    expected_subj = quote("Security note for acme/cloud: CWE-89 in db.py (L3)", safe="")
    assert f"[1-Tap Send Email](mailto:security@acme.dev?subject={expected_subj}&body=" in md_email
    assert "%20" in md_email
    assert "%0A" in md_email
    assert "> 3 |" in md_email

    md_advisory = daily_radar.build_report([advisory_item], scanned_count=1, top_k=6)
    assert "[Open GitHub Security Advisory](https://github.com/safe-org/service/security/advisories/new)" in md_advisory
    assert "mailto:" not in md_advisory

    md_empty = daily_radar.build_report([], scanned_count=12, top_k=6, noise_metrics=metrics)
    assert "0 verified high-confidence leads today" in md_empty


def test_fetch_active_repos_pagination_auth_and_backoff(monkeypatch):
    calls = []
    sleeps = []

    class DummyResp:
        def __init__(self, status_code, payload=None, headers=None):
            self.status_code = status_code
            self.ok = 200 <= status_code < 300
            self._payload = payload or {}
            self.headers = headers or {}

        def json(self):
            return self._payload

    def fake_get(url, params=None, headers=None, timeout=15):
        calls.append({"url": url, "params": dict(params or {}), "headers": dict(headers or {})})
        page = (params or {}).get("page", 1)
        if len(calls) == 1:
            return DummyResp(429, headers={"Retry-After": "1"})
        if page == 1:
            return DummyResp(
                200,
                {"items": [{"full_name": f"org/repo-{i}", "stargazers_count": 500} for i in range(100)]},
            )
        return DummyResp(
            200,
            {"items": [{"full_name": f"org/repo-{100 + i}", "stargazers_count": 400} for i in range(20)]},
        )

    monkeypatch.setattr(daily_radar.requests, "get", fake_get)
    repos = daily_radar.fetch_active_repos(
        "python",
        min_stars=200,
        per_lang=120,
        token="ghp_testtoken123",
        sleep_fn=lambda s: sleeps.append(s),
    )
    assert len(repos) == 120
    assert calls[0]["headers"]["Authorization"] == "Bearer ghp_testtoken123"
    assert calls[0]["params"]["per_page"] == 100
    assert calls[0]["params"]["page"] == 1
    assert calls[-1]["params"]["page"] == 2
    assert calls[-1]["params"]["per_page"] == 20
    assert 1.0 in sleeps


def test_seven_day_seen_cache_and_matrix_merge(tmp_path, monkeypatch):
    from datetime import datetime, timedelta, timezone

    cache_file = tmp_path / "seen.json"
    now = datetime.now(timezone.utc)
    daily_radar.save_seen_cache(
        cache_file,
        {
            "org/recent-repo": (now - timedelta(days=2)).isoformat(),
            "org/expired-repo": (now - timedelta(days=10)).isoformat(),
        },
    )
    loaded = daily_radar.load_seen_cache(cache_file, max_age_days=7, now=now)
    assert "org/recent-repo" in loaded
    assert "org/expired-repo" not in loaded

    # Verify main skips cached repos and writes json-out + merge combines languages into top 10
    py_json = tmp_path / "radar_python.json"
    go_json = tmp_path / "radar_go.json"
    out_md = tmp_path / "merged.md"

    monkeypatch.setattr(
        daily_radar,
        "fetch_active_repos",
        lambda lang, min_stars, per_lang, token: [
            {"full_name": "org/recent-repo", "html_url": "https://github.com/org/recent-repo", "stargazers_count": 900, "default_branch": "main", "owner": {"login": "org", "type": "Organization"}},
            {"full_name": "org/fresh-py", "html_url": "https://github.com/org/fresh-py", "stargazers_count": 800, "default_branch": "main", "language": "Python", "owner": {"login": "org", "type": "Organization"}},
        ] if lang == "python" else [],
    )
    scanned_names = []

    def fake_scan(full_name, branch, **kwargs):
        scanned_names.append(full_name)
        return [{
            "file": "app/api.py",
            "line": 10,
            "cwe": "CWE-89",
            "severity": "CRITICAL",
            "category": "SQLi",
            "snippet": "cursor.execute(q)",
            "context": "> 10 | cursor.execute(q)",
            "fix": "cursor.execute(q, params)",
            "url": f"https://github.com/{full_name}/blob/main/app/api.py#L10",
        }]

    monkeypatch.setattr(daily_radar, "scan_repo_tarball", fake_scan)
    monkeypatch.setattr(
        daily_radar,
        "fetch_repo_outreach_meta",
        lambda full_name, owner_login, token="", repo=None: {
            "security_md_found": False,
            "owner_name": "Org",
            "owner_type": "Organization",
            "is_organization": True,
            "website_url": "https://org.dev",
            "has_website": True,
            "business_emails": ["sec@org.dev"],
            "has_business_email": True,
            "recommended_to": "sec@org.dev",
        },
    )

    rc1 = daily_radar.main([
        "--languages", "python",
        "--per-lang", "100",
        "--cache-file", str(cache_file),
        "--cache-days", "7",
        "--top-k", "10",
        "--json-out", str(py_json),
    ])
    assert rc1 == 0
    assert scanned_names == ["org/fresh-py"]

    go_json.write_text(
        '{"scanned_count": 100, "repo_stats": [{"loc": 5000, "findings": 1}], "hits": [{'
        '"repo": {"full_name": "org/fresh-go", "html_url": "https://github.com/org/fresh-go", "stargazers_count": 1200, "language": "Go"},'
        '"outreach_meta": {"security_md_found": false, "owner_name": "Org", "is_organization": true, "has_website": true, "has_business_email": true, "business_emails": ["sec@org.dev"], "recommended_to": "sec@org.dev"},'
        '"findings": [{"file": "main.go", "line": 22, "cwe": "CWE-78", "severity": "CRITICAL", "category": "CMDi", "snippet": "exec.Command(\\"sh\\", \\"-c\\", u)", "context": "> 22 | exec.Command(...)", "url": "https://github.com/org/fresh-go/blob/main/main.go#L22"}]'
        '}]}',
        encoding="utf-8",
    )

    rc2 = daily_radar.main(["--merge", str(py_json), str(go_json), "--top-k", "10", "--out", str(out_md)])
    assert rc2 == 0
    merged = out_md.read_text(encoding="utf-8")
    assert "Scanned **101** active public repositories" in merged
    assert "org/fresh-go" in merged
    assert "org/fresh-py" in merged


def test_is_generic_email_and_is_academic_email():
    for generic in (
        "info@acme.io",
        "support@acme.io",
        "contact@acme.io",
        "github@acme.io",
        "jobs@acme.io",
        "jobs+eng@acme.io",
        "careers@acme.io",
        "hr@acme.io",
        "hello@acme.io",
        "hi@acme.io",
        "sales@acme.io",
        "admin@acme.io",
        "team@acme.io",
        "noreply@acme.io",
        "no-reply@acme.io",
        "12345+alice@users.noreply.github.com",
        "opensource@acme.io",
        "press@acme.io",
        "media@acme.io",
        "legal@acme.io",
        "billing@acme.io",
        "office@acme.io",
    ):
        assert daily_radar.is_generic_email(generic) is True, f"Expected generic: {generic}"

    for non_generic in (
        "alice@acme.io",
        "security@acme.io",
        "founder@startup.dev",
        "cto@company.com",
        "",
    ):
        assert daily_radar.is_generic_email(non_generic) is False, f"Expected non-generic: {non_generic}"

    for academic in (
        "prof@mit.edu",
        "lab@cs.tsinghua.edu.cn",
        "sec@ox.ac.uk",
        "research@iitb.ac.in",
        "team@unsw.edu.au",
    ):
        assert daily_radar.is_academic_email(academic) is True, f"Expected academic: {academic}"

    for non_academic in ("alice@acme.io", "dev@edu-startup.com", ""):
        assert daily_radar.is_academic_email(non_academic) is False


def test_resolve_founder_contact_skips_bots_prefers_founder_and_handles_generic_and_jobs(monkeypatch):
    def fake_get_founder(url, headers=None, timeout=10):
        resp = MagicMock()
        if "/contributors?per_page=5" in url:
            resp.ok = True
            resp.json.return_value = [
                {"login": "dependabot[bot]", "type": "Bot", "contributions": 200},
                {"login": "cursoragent", "type": "User", "contributions": 150},
                {"login": "ci-helper", "type": "Bot", "contributions": 120},
                {"login": "bob-dev", "type": "User", "contributions": 80},
                {"login": "alice-ceo", "type": "User", "contributions": 45},
            ]
            return resp
        if url.endswith("/users/bob-dev"):
            resp.ok = True
            resp.json.return_value = {
                "name": "Bob Builder",
                "email": "bob@acme.io",
                "twitter_username": "",
                "blog": "",
                "bio": "Backend engineer",
            }
            return resp
        if url.endswith("/users/alice-ceo"):
            resp.ok = True
            resp.json.return_value = {
                "name": "Alice Chen",
                "email": "alice@acme.io",
                "twitter_username": "alicechen",
                "blog": "https://alice.dev",
                "bio": "Co-founder & CTO building Acme AI",
            }
            return resp
        raise AssertionError(f"Unexpected bot or unknown lookup: {url}")

    monkeypatch.setattr(daily_radar.requests, "get", fake_get_founder)
    contact = daily_radar.resolve_founder_contact("acme", "agent", org_email="info@acme.io")
    assert contact == {
        "target_email": "alice@acme.io",
        "target_type": "founder_direct",
        "target_name": "Alice Chen",
        "github_login": "alice-ceo",
        "twitter": "alicechen",
        "blog": "https://alice.dev",
        "recommended_channel": "direct_founder_email",
    }

    # Only generic org email and no direct contributor emails -> direct_pr
    def fake_get_generic(url, headers=None, timeout=10):
        resp = MagicMock()
        if "/contributors?per_page=5" in url:
            resp.ok = True
            resp.json.return_value = [
                {"login": "no-email-dev", "type": "User", "contributions": 30},
            ]
            return resp
        if url.endswith("/users/no-email-dev"):
            resp.ok = True
            resp.json.return_value = {
                "name": "No Email Dev",
                "email": "123+noemail@users.noreply.github.com",
                "twitter_username": "noemaildev",
                "blog": "https://acme.io",
                "bio": "Maintainer of Acme",
            }
            return resp
        resp.ok = False
        return resp

    monkeypatch.setattr(daily_radar.requests, "get", fake_get_generic)
    generic_contact = daily_radar.resolve_founder_contact("acme", "agent", org_email="info@acme.io")
    assert generic_contact["target_email"] == "info@acme.io"
    assert generic_contact["target_type"] == "org_generic"
    assert generic_contact["recommended_channel"] == "direct_pr"

    # Never select jobs@ emails as outreach recipients
    jobs_contact = daily_radar.resolve_founder_contact("acme", "agent", org_email="jobs@acme.io")
    assert jobs_contact["target_email"] == ""
    assert jobs_contact["target_type"] == "org_generic"
    assert jobs_contact["recommended_channel"] == "direct_pr"

    # Contributor with jobs@ email is skipped in favor of fallback
    def fake_get_jobs_contrib(url, headers=None, timeout=10):
        resp = MagicMock()
        if "/contributors?per_page=5" in url:
            resp.ok = True
            resp.json.return_value = [{"login": "hiring", "type": "User", "contributions": 50}]
            return resp
        if url.endswith("/users/hiring"):
            resp.ok = True
            resp.json.return_value = {"name": "Hiring", "email": "jobs@acme.io", "bio": "Founder"}
            return resp
        resp.ok = False
        return resp

    monkeypatch.setattr(daily_radar.requests, "get", fake_get_jobs_contrib)
    jobs_contrib_contact = daily_radar.resolve_founder_contact("acme", "agent", org_email="jobs@acme.io")
    assert jobs_contrib_contact["target_email"] == ""
    assert jobs_contrib_contact["recommended_channel"] == "direct_pr"


def test_resolve_founder_contact_and_meta_preserve_security_md_precedence(monkeypatch):
    sec_md = (
        "# Security Policy\n"
        "Please report vulnerabilities privately to security@acme-startup.io "
        "or via GitHub Private Vulnerability Reporting.\n"
    )
    sec_b64 = base64.b64encode(sec_md.encode("utf-8")).decode("ascii")

    def fake_get(url, headers=None, timeout=10):
        resp = MagicMock()
        if url.endswith("/contents/SECURITY.md"):
            resp.ok = True
            resp.json.return_value = {
                "content": sec_b64,
                "encoding": "base64",
                "html_url": "https://github.com/acme-startup/core/blob/main/SECURITY.md",
            }
            return resp
        if url.endswith("/users/acme-startup"):
            resp.ok = True
            resp.json.return_value = {
                "type": "Organization",
                "name": "Acme Startup",
                "email": "info@acme-startup.io",
                "blog": "https://acme-startup.io",
            }
            return resp
        if "/contributors?per_page=5" in url:
            resp.ok = True
            resp.json.return_value = [{"login": "maya-cto", "type": "User", "contributions": 100}]
            return resp
        if url.endswith("/users/maya-cto"):
            resp.ok = True
            resp.json.return_value = {
                "name": "Maya Lin",
                "email": "maya@acme-startup.io",
                "twitter_username": "mayalin",
                "blog": "https://mayalin.dev",
                "bio": "Co-founder & CTO at Acme Startup",
            }
            return resp
        resp.ok = False
        return resp

    monkeypatch.setattr(daily_radar.requests, "get", fake_get)
    meta = daily_radar.fetch_repo_outreach_meta(
        "acme-startup/core",
        "acme-startup",
        repo={"stargazers_count": 420, "homepage": "https://acme-startup.io", "owner": {"type": "Organization"}},
    )
    assert meta["recommended_channel"] == "security_advisory"
    assert meta["recommended_to"] == "security@acme-startup.io"
    assert meta["founder_contact"]["target_email"] == "maya@acme-startup.io"
    assert meta["founder_contact"]["target_type"] == "founder_direct"
    assert meta["founder_contact"]["github_login"] == "maya-cto"

    # Dedicated security email without advisory-only wording keeps security_md_email primary
    c_only_sec = daily_radar.resolve_founder_contact(
        "acme-startup",
        "core",
        org_email="info@acme-startup.io",
        security_emails=["security@acme-startup.io"],
        security_md_found=True,
        prefers_private_advisory=False,
    )
    assert c_only_sec["recommended_channel"] == "security_md_email"
    assert c_only_sec["target_email"] == "maya@acme-startup.io"


def test_compute_b2b_startup_boost_and_ranking():
    startup_contact = {"target_email": "alice@startup.io", "target_type": "founder_direct"}
    maintainer_contact = {"target_email": "bob@startup.io", "target_type": "maintainer_direct"}
    mega_contact = {"target_email": "info@mega.com", "target_type": "org_generic"}
    edu_contact = {"target_email": "lab@mit.edu", "target_type": "org_generic"}

    # 100..5000 (+40) + founder_direct (+45) + website (+10) = +95
    assert daily_radar.compute_b2b_startup_boost(400, startup_contact, True) == 95.0
    # 100..5000 (+40) + maintainer_direct (+30) = +70
    assert daily_radar.compute_b2b_startup_boost(400, maintainer_contact, False) == 70.0
    # 50..99 (+15) and 5001..15000 (+15)
    assert daily_radar.compute_b2b_startup_boost(75, {"target_type": "org_direct", "target_email": "a@b.io"}, False) == 15.0
    assert daily_radar.compute_b2b_startup_boost(9000, {"target_type": "org_direct", "target_email": "a@b.io"}, True) == 25.0
    # >15000 (-25) + org_generic (-20) + website (+10) = -35
    assert daily_radar.compute_b2b_startup_boost(35000, mega_contact, True) == -35.0
    # 100..5000 (+40) + org_generic (-20) + academic (-30) = -10
    assert daily_radar.compute_b2b_startup_boost(400, edu_contact, False) == -10.0

    base_finding = [{
        "file": "api/run.py",
        "line": 10,
        "cwe": "CWE-78",
        "severity": "CRITICAL",
        "category": "Command Injection",
        "snippet": "subprocess.run(cmd, shell=True)",
        "url": "https://github.com/org/repo/blob/main/api/run.py#L10",
    }]
    startup_item = {
        "repo": {"full_name": "startup/app", "stargazers_count": 400, "homepage": "https://startup.io", "owner": {"type": "Organization"}},
        "outreach_meta": {"founder_contact": startup_contact, "is_organization": True, "has_website": True, "recommended_to": "alice@startup.io"},
        "findings": base_finding,
    }
    mega_item = {
        "repo": {"full_name": "mega/platform", "stargazers_count": 35000, "homepage": "https://mega.com", "owner": {"type": "Organization"}},
        "outreach_meta": {"founder_contact": mega_contact, "is_organization": True, "has_website": True, "recommended_to": "info@mega.com"},
        "findings": base_finding,
    }
    edu_item = {
        "repo": {"full_name": "uni/lab", "stargazers_count": 400, "homepage": "", "owner": {"type": "Organization"}},
        "outreach_meta": {"founder_contact": edu_contact, "is_organization": True, "has_website": False, "recommended_to": "lab@mit.edu"},
        "findings": base_finding,
    }

    ranked = daily_radar.rank_and_select_top_k([edu_item, mega_item, startup_item], top_k=3)
    assert [item["repo"]["full_name"] for item in ranked] == ["startup/app", "mega/platform", "uni/lab"]


def test_report_renders_founder_contact_channel_and_first_name_greeting():
    finding = [{
        "file": "api/exec.py",
        "line": 14,
        "cwe": "CWE-78",
        "severity": "CRITICAL",
        "category": "Command Injection",
        "snippet": "subprocess.run(cmd, shell=True)",
        "context": "> 14 | subprocess.run(cmd, shell=True)",
        "url": "https://github.com/acme/api/blob/main/api/exec.py#L14",
    }]

    founder_item = {
        "repo": {"full_name": "acme/api", "html_url": "https://github.com/acme/api", "stargazers_count": 420, "language": "Python"},
        "outreach_meta": {
            "security_md_found": False,
            "owner_name": "Acme Inc",
            "owner_email": "info@acme.io",
            "is_organization": True,
            "has_website": True,
            "website_url": "https://acme.io",
            "founder_contact": {
                "target_email": "alice@acme.io",
                "target_type": "founder_direct",
                "target_name": "Alice Chen",
                "github_login": "alicechen",
                "twitter": "alicechen",
                "blog": "https://alice.dev",
                "recommended_channel": "direct_founder_email",
            },
            "recommended_channel": "direct_founder_email",
            "recommended_to": "alice@acme.io",
        },
        "findings": finding,
    }
    md_founder = daily_radar.build_report([founder_item], scanned_count=5, top_k=6)
    assert "**Lead / Founder Contact:** Alice Chen (`@alicechen`) · `alice@acme.io` (`founder_direct`)" in md_founder
    assert "X: [@alicechen](https://x.com/alicechen)" in md_founder
    assert "Blog: [https://alice.dev](https://alice.dev)" in md_founder
    assert "**Recommended Channel:** `Direct Founder Email`" in md_founder
    assert "Hi Alice," in md_founder
    assert "happy to set up a quick Kavach AI pilot" not in md_founder

    pr_item = {
        "repo": {"full_name": "acme/generic", "html_url": "https://github.com/acme/generic", "stargazers_count": 300, "language": "Python"},
        "outreach_meta": {
            "security_md_found": False,
            "owner_name": "Acme Generic",
            "owner_email": "info@acme.io",
            "founder_contact": {
                "target_email": "info@acme.io",
                "target_type": "org_generic",
                "target_name": "Dev One",
                "github_login": "devone",
                "twitter": "",
                "blog": "",
                "recommended_channel": "direct_pr",
            },
            "recommended_channel": "direct_pr",
            "recommended_to": "Direct GitHub PR (https://github.com/acme/generic)",
        },
        "findings": finding,
    }
    md_pr = daily_radar.build_report([pr_item], scanned_count=5, top_k=6)
    assert "**Recommended Channel:** `Direct GitHub PR`" in md_pr
    assert "[Open Direct GitHub PR](https://github.com/acme/generic)" in md_pr
    assert "mailto:info@acme.io" not in md_pr


def test_fetch_active_repos_backfills_past_cached_repos(monkeypatch):
    calls = []

    class DummyResp:
        def __init__(self, payload):
            self.status_code = 200
            self.ok = True
            self._payload = payload
            self.headers = {}

        def json(self):
            return self._payload

    def fake_get(url, params=None, headers=None, timeout=15):
        calls.append(dict(params or {}))
        page = (params or {}).get("page", 1)
        start = (page - 1) * 100
        return DummyResp({
            "items": [
                {"full_name": f"org/repo-{start + i}", "stargazers_count": 500}
                for i in range(100)
            ]
        })

    monkeypatch.setattr(daily_radar.requests, "get", fake_get)
    # Mark first 55 repos as already cached; backfill should page to page 2 and return 100 fresh repos
    exclude = {f"org/repo-{i}" for i in range(55)}
    fetch_stats = {}
    repos = daily_radar.fetch_active_repos(
        "python",
        min_stars=200,
        per_lang=100,
        token="ghp_test",
        exclude_names=exclude,
        stats_out=fetch_stats,
        sleep_fn=lambda _s: None,
    )
    assert len(repos) == 100
    assert all(r["full_name"] not in exclude for r in repos)
    assert len(calls) == 2
    assert calls[0]["per_page"] == 100 and calls[0]["page"] == 1
    assert calls[1]["per_page"] == 100 and calls[1]["page"] == 2
    assert fetch_stats["fetched_raw"] == 200
    assert fetch_stats["skipped_cached"] == 55


def test_main_does_not_cache_skipped_tarballs_and_reports_accurate_counts(tmp_path, monkeypatch):
    import json

    cache_file = tmp_path / "seen.json"
    json_out = tmp_path / "radar_python.json"
    merged_md = tmp_path / "merged.md"

    def fake_fetch(lang, min_stars, per_lang, token, exclude_names=None, stats_out=None):
        if lang != "python":
            return []
        if stats_out is not None:
            stats_out["fetched_raw"] = 5
            stats_out["skipped_cached"] = 2
            stats_out["skipped_filtered"] = 0
        return [
            {"full_name": "org/scanned-clean", "default_branch": "main", "owner": {"login": "org"}},
            {"full_name": "org/tarball-failed", "default_branch": "main", "owner": {"login": "org"}},
            {"full_name": "org/timed-out", "default_branch": "main", "owner": {"login": "org"}},
        ]

    def fake_scan(full_name, branch, stats_out=None, timeout_s=30.0, token=""):
        if full_name == "org/scanned-clean":
            if stats_out is not None:
                stats_out["loc"] = 1200
                stats_out["files"] = 10
                stats_out["findings"] = 0
            return []
        if full_name == "org/tarball-failed":
            # Simulates download failure / >20MB skip: returns [] with empty stats_out
            return []
        raise TimeoutError("simulated timeout")

    monkeypatch.setattr(daily_radar, "fetch_active_repos", fake_fetch)
    monkeypatch.setattr(daily_radar, "scan_repo_tarball", fake_scan)

    rc = daily_radar.main([
        "--languages", "python",
        "--per-lang", "3",
        "--cache-file", str(cache_file),
        "--cache-days", "7",
        "--json-out", str(json_out),
    ])
    assert rc == 0

    payload = json.loads(json_out.read_text(encoding="utf-8"))
    assert payload["fetched_count"] == 5
    assert payload["skipped_cached"] == 2
    assert payload["actual_scanned"] == 1
    assert payload["scanned_count"] == 1
    assert payload["skipped_tarball"] == 2

    saved_cache = daily_radar.load_seen_cache(cache_file, max_age_days=7)
    assert "org/scanned-clean" in saved_cache
    assert "org/tarball-failed" not in saved_cache
    assert "org/timed-out" not in saved_cache

    rc_merge = daily_radar.main(["--merge", str(json_out), "--top-k", "10", "--out", str(merged_md)])
    assert rc_merge == 0
    md = merged_md.read_text(encoding="utf-8")
    assert "Scanned **1** active public repositories" in md
    assert "**Scan Coverage:** `1` scanned · `5` fetched · `2` cached skipped · `2` tarball/timeout skipped" in md



