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
