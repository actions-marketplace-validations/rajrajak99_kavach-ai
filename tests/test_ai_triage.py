import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import cli
from core import ai_reasoner
from core.ai_reasoner import TriageResult, extract_triage_context, triage_finding
from scripts import daily_radar


def _sample_finding(line: int = 5, cwe: str = "CWE-89", snippet: str = 'cursor.execute(f"SELECT * FROM t WHERE id={uid}")'):
    return SimpleNamespace(
        severity="CRITICAL",
        category="SQL Injection",
        line_number=line,
        cwe_id=cwe,
        problem_code=snippet,
        fixed_code='cursor.execute("SELECT * FROM t WHERE id = ?", (uid,))',
        explanation="Dynamic SQL interpolation.",
        language="python",
    )


def _clear_ai_env(monkeypatch):
    for var in (
        "GEMINI_API_KEY",
        "GEMINI_MODEL",
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "OPENAI_MODEL",
        "KAVACH_OLLAMA_URL",
        "KAVACH_OLLAMA_MODEL",
    ):
        monkeypatch.delenv(var, raising=False)


def test_offline_fallback_when_no_backend_configured(monkeypatch):
    _clear_ai_env(monkeypatch)
    called = False

    def _boom(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("Should not make any network call in offline mode")

    monkeypatch.setattr(ai_reasoner.requests, "post", _boom)
    res = triage_finding(_sample_finding(), "import sqlite3\n", "app/db.py")
    assert isinstance(res, TriageResult)
    assert res.verdict == "UNVERIFIED"
    assert res.confidence == 0.0
    assert res.input_source == "unknown"
    assert res.provider_used == "offline"
    assert called is False


def test_extract_triage_context_includes_imports_and_window():
    lines = ["import os", "import sqlite3"] + [f"x_{i} = {i}" for i in range(3, 120)]
    code = "\n".join(lines)
    ctx = extract_triage_context(code, line_number=80, radius=35)
    assert "import os" in ctx
    assert "import sqlite3" in ctx
    assert "..." in ctx
    assert ">  80 | x_80 = 80" in ctx
    assert "   45 | x_45 = 45" in ctx
    assert "  115 | x_115 = 115" in ctx
    assert "  116 | x_116 = 116" not in ctx
    # Already-numbered context is returned verbatim (no double-prefix)
    assert extract_triage_context(ctx, line_number=80) == ctx


@pytest.mark.parametrize(
    "raw_text,expected_verdict,expected_conf,expected_source",
    [
        (
            '{"verdict": "TRUE_POSITIVE", "confidence": 0.96, "input_source": "user_request", "reason": "request arg uid flows directly into f-string SQL.", "verified_fix": "cursor.execute(\\"SELECT * FROM t WHERE id=?\\", (uid,))"}',
            "TRUE_POSITIVE",
            0.96,
            "user_request",
        ),
        (
            '```json\n{"verdict": "FALSE_POSITIVE", "confidence": 0.91, "input_source": "hardcoded", "reason": "table iterates over _ALLOWED_TABLES constant tuple.", "verified_fix": null}\n```',
            "FALSE_POSITIVE",
            0.91,
            "hardcoded",
        ),
        (
            'Here is the triage result:\n```\n{"verdict": "HARDENING_ONLY", "confidence": 0.84, "input_source": "operator_config", "reason": "BASE_URL comes from operator environment config.", "verified_fix": null}\n```',
            "HARDENING_ONLY",
            0.84,
            "operator_config",
        ),
    ],
)
def test_gemini_triage_parses_verdicts_and_fenced_json(
    monkeypatch, raw_text, expected_verdict, expected_conf, expected_source
):
    _clear_ai_env(monkeypatch)
    monkeypatch.setenv("GEMINI_API_KEY", "test-gemini-key")
    captured = {}

    def fake_post(url, headers=None, json=None, timeout=15):
        captured["url"] = url
        captured["headers"] = headers
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {"candidates": [{"content": {"parts": [{"text": raw_text}]}}]}
        return resp

    monkeypatch.setattr(ai_reasoner.requests, "post", fake_post)
    res = triage_finding(_sample_finding(), "import sqlite3\ncursor.execute(q)\n", "app/db.py")
    assert "gemini-3.5-flash-lite" in captured["url"]
    assert captured["headers"]["x-goog-api-key"] == "test-gemini-key"
    assert res.verdict == expected_verdict
    assert res.confidence == pytest.approx(expected_conf)
    assert res.input_source == expected_source
    assert res.reason
    assert res.provider_used == "gemini:gemini-3.5-flash-lite"


def test_openai_and_ollama_backends_mocked(monkeypatch):
    _clear_ai_env(monkeypatch)
    monkeypatch.setenv("OPENAI_API_KEY", "test-openai-key")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://llm.internal.example/v1")
    seen = {}

    def fake_openai(url, headers=None, json=None, timeout=15):
        seen["url"] = url
        seen["auth"] = headers.get("Authorization")
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {
            "choices": [{
                "message": {
                    "content": '{"verdict":"FALSE_POSITIVE","confidence":0.88,"input_source":"hardcoded","reason":"Uses constant allowlist.","verified_fix":null}'
                }
            }]
        }
        return resp

    monkeypatch.setattr(ai_reasoner.requests, "post", fake_openai)
    res_oai = triage_finding(_sample_finding(), "x = 1\n", "app.py")
    assert seen["url"] == "https://llm.internal.example/v1/chat/completions"
    assert seen["auth"] == "Bearer test-openai-key"
    assert res_oai.verdict == "FALSE_POSITIVE"

    # Ollama backend
    _clear_ai_env(monkeypatch)
    monkeypatch.setenv("KAVACH_OLLAMA_URL", "http://localhost:11434")

    def fake_ollama(url, headers=None, json=None, timeout=15):
        seen["ollama_url"] = url
        seen["ollama_model"] = json.get("model")
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {
            "response": '{"verdict":"TRUE_POSITIVE","confidence":0.9,"input_source":"user_request","reason":"Untrusted query parameter.","verified_fix":null}'
        }
        return resp

    monkeypatch.setattr(ai_reasoner.requests, "post", fake_ollama)
    res_ol = triage_finding(_sample_finding(), "x = 1\n", "app.py")
    assert seen["ollama_url"] == "http://localhost:11434/api/generate"
    assert seen["ollama_model"] == "qwen2.5-coder:7b"
    assert res_ol.verdict == "TRUE_POSITIVE"

    # Ollama metadata SSRF URL rejected without network call
    monkeypatch.setenv("KAVACH_OLLAMA_URL", "http://metadata.google.internal")
    monkeypatch.setattr(ai_reasoner.requests, "post", lambda *a, **k: (_ for _ in ()).throw(AssertionError("SSRF")))
    blocked = triage_finding(_sample_finding(), "x = 1\n", "app.py")
    assert blocked.verdict == "UNVERIFIED"


def test_timeout_http_error_and_malformed_json_fail_open(monkeypatch):
    _clear_ai_env(monkeypatch)
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")

    # 1. Timeout
    def raise_timeout(*args, **kwargs):
        raise TimeoutError("timed out")

    monkeypatch.setattr(ai_reasoner.requests, "post", raise_timeout)
    r1 = triage_finding(_sample_finding(), "x = 1\n", "app.py")
    assert r1.verdict == "UNVERIFIED"
    assert "TimeoutError" in r1.reason

    # 2. HTTP 500
    def return_500(*args, **kwargs):
        resp = MagicMock()
        resp.status_code = 500
        return resp

    monkeypatch.setattr(ai_reasoner.requests, "post", return_500)
    r2 = triage_finding(_sample_finding(), "x = 1\n", "app.py")
    assert r2.verdict == "UNVERIFIED"

    # 3. Malformed JSON
    def return_bad_json(*args, **kwargs):
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {"candidates": [{"content": {"parts": [{"text": "not json at all"}]}}]}
        return resp

    monkeypatch.setattr(ai_reasoner.requests, "post", return_bad_json)
    r3 = triage_finding(_sample_finding(), "x = 1\n", "app.py")
    assert r3.verdict == "UNVERIFIED"


def test_gemini_http_error_surfaces_status_and_body_without_leaking_secret(monkeypatch, caplog):
    import io
    import urllib.error

    _clear_ai_env(monkeypatch)
    secret = "my-super-secret-gemini-token-9876"
    aiza_secret = "AIzaSyDummyLeakTestKey1234567890"
    monkeypatch.setenv("GEMINI_API_KEY", secret)

    # 1. requests path: HTTP 404 with JSON error body containing secrets
    def return_404(*args, **kwargs):
        resp = MagicMock()
        resp.status_code = 404
        resp.text = json.dumps({
            "error": {
                "code": 404,
                "status": "NOT_FOUND",
                "message": f"Model not found for key {secret} / {aiza_secret}",
            }
        })
        return resp

    monkeypatch.setattr(ai_reasoner.requests, "post", return_404)
    with caplog.at_level("WARNING", logger="core.ai_reasoner"):
        res_404 = triage_finding(_sample_finding(), "x = 1\n", "app.py")
    assert res_404.verdict == "UNVERIFIED"
    assert "RuntimeError" in res_404.reason
    assert "HTTP 404" in res_404.reason
    assert "NOT_FOUND: Model not found" in res_404.reason
    assert "[REDACTED]" in res_404.reason
    assert secret not in res_404.reason
    assert aiza_secret not in res_404.reason
    assert secret not in caplog.text
    assert aiza_secret not in caplog.text

    # 2. urllib fallback path: HTTPError 403 redacts key
    monkeypatch.setattr(ai_reasoner, "requests", None)

    def raise_urllib_403(req, timeout=15):
        err_body = json.dumps({
            "error": {"status": "INVALID_ARGUMENT", "message": f"API key not valid: {secret}"}
        }).encode("utf-8")
        raise urllib.error.HTTPError(
            req.full_url, 403, "Forbidden", hdrs=None, fp=io.BytesIO(err_body)
        )

    monkeypatch.setattr(ai_reasoner.urllib.request, "urlopen", raise_urllib_403)
    res_403 = triage_finding(_sample_finding(), "x = 1\n", "app.py")
    assert res_403.verdict == "UNVERIFIED"
    assert "HTTP 403" in res_403.reason
    assert "INVALID_ARGUMENT: API key not valid" in res_403.reason
    assert secret not in res_403.reason
    assert "[REDACTED]" in res_403.reason


def test_cli_ai_triage_drops_high_confidence_fp_and_attaches_reason(monkeypatch, tmp_path, capsys):
    target = Path(tmp_path) / "vuln.py"
    target.write_text(
        'def handle(cursor, user_id, bad_id):\n'
        '    cursor.execute(f"SELECT * FROM a WHERE id = {user_id}")\n'
        '    cursor.execute(f"SELECT * FROM b WHERE id = {bad_id}")\n',
        encoding="utf-8",
    )

    def fake_triage(finding, source_code, file_path="", timeout=15):
        if "user_id" in finding.problem_code:
            return TriageResult("FALSE_POSITIVE", 0.92, "hardcoded", "Guarded upstream.", None, "gemini:gemini-3.5-flash-lite")
        return TriageResult("TRUE_POSITIVE", 0.95, "user_request", "Direct user param in SQL.", None, "gemini:gemini-3.5-flash-lite")

    monkeypatch.setattr(cli, "triage_finding", fake_triage)
    rc = cli.scan_path(str(target), output_patch=None, as_json=True, ai_triage=True)
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["total_findings"] == 1
    assert "bad_id" in out["findings"][0]["problem_code"]
    assert out["findings"][0]["ai_triage"]["verdict"] == "TRUE_POSITIVE"
    assert "Direct user param" in out["findings"][0]["ai_triage"]["reason"]


def test_daily_radar_ai_triage_filters_fp_and_hardening_and_renders_verdict(monkeypatch, tmp_path):
    hits = [
        {
            "repo": {
                "full_name": "acme/fp-repo",
                "html_url": "https://github.com/acme/fp-repo",
                "stargazers_count": 300,
                "language": "Python",
                "default_branch": "main",
            },
            "findings": [
                {
                    "file": "app/fp.py",
                    "line": 10,
                    "cwe": "CWE-89",
                    "severity": "CRITICAL",
                    "category": "SQL Injection",
                    "snippet": "cursor.execute(q_fp)",
                    "context": "cursor.execute(q_fp)",
                    "url": "https://github.com/acme/fp-repo/blob/main/app/fp.py#L10",
                }
            ],
            "outreach_meta": {"recommended_to": "sec@acme.dev"},
        },
        {
            "repo": {
                "full_name": "acme/hardening-repo",
                "html_url": "https://github.com/acme/hardening-repo",
                "stargazers_count": 400,
                "language": "Python",
                "default_branch": "main",
            },
            "findings": [
                {
                    "file": "app/cfg.py",
                    "line": 12,
                    "cwe": "CWE-918",
                    "severity": "HIGH",
                    "category": "SSRF",
                    "snippet": "requests.get(cfg_url)",
                    "context": "requests.get(cfg_url)",
                    "url": "https://github.com/acme/hardening-repo/blob/main/app/cfg.py#L12",
                }
            ],
            "outreach_meta": {"recommended_to": "sec@acme.dev"},
        },
        {
            "repo": {
                "full_name": "acme/real-vuln",
                "html_url": "https://github.com/acme/real-vuln",
                "stargazers_count": 500,
                "language": "Python",
                "default_branch": "main",
            },
            "findings": [
                {
                    "file": "app/orders.py",
                    "line": 22,
                    "cwe": "CWE-89",
                    "severity": "CRITICAL",
                    "category": "SQL Injection",
                    "snippet": 'cursor.execute(f"SELECT * FROM orders WHERE id={oid}")',
                    "context": 'cursor.execute(f"SELECT * FROM orders WHERE id={oid}")',
                    "url": "https://github.com/acme/real-vuln/blob/main/app/orders.py#L22",
                }
            ],
            "outreach_meta": {"recommended_to": "sec@acme.dev"},
        },
    ]

    def fake_judge(finding, source_code, file_path=""):
        if "fp.py" in file_path:
            return TriageResult("FALSE_POSITIVE", 0.9, "hardcoded", "Allowlist protected.", None, "gemini:gemini-3.5-flash-lite")
        if "cfg.py" in file_path:
            return TriageResult("HARDENING_ONLY", 0.85, "operator_config", "Operator env URL only.", None, "gemini:gemini-3.5-flash-lite")
        return TriageResult("TRUE_POSITIVE", 0.95, "user_request", "oid flows from HTTP query directly into SQL.", None, "gemini:gemini-3.5-flash-lite")

    monkeypatch.setattr(daily_radar.time, "sleep", lambda _s: None)
    triaged = daily_radar.apply_ai_triage_to_hits(hits, triage_fn=fake_judge)
    assert [h["repo"]["full_name"] for h in triaged] == ["acme/real-vuln"]
    report = daily_radar.build_report(triaged, scanned_count=3, top_k=6)
    assert "acme/fp-repo" not in report
    assert "acme/hardening-repo" not in report
    assert "acme/real-vuln" in report
    assert "**AI Triage:** `TRUE_POSITIVE` (confidence `0.95`) — oid flows from HTTP query directly into SQL." in report

    # End-to-end daily_radar.main() auto-enables Stage 2 triage when GEMINI_API_KEY is set
    _clear_ai_env(monkeypatch)
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    merge_file = Path(tmp_path) / "python.json"
    merge_file.write_text(json.dumps({"scanned_count": 3, "repo_stats": [], "hits": hits}), encoding="utf-8")
    out_md = Path(tmp_path) / "radar.md"
    monkeypatch.setattr(daily_radar, "triage_finding", fake_judge)
    rc = daily_radar.main(["--merge", str(merge_file), "--out", str(out_md)])
    assert rc == 0
    md = out_md.read_text(encoding="utf-8")
    assert "acme/fp-repo" not in md
    assert "acme/real-vuln" in md
    assert "AI Triage:" in md


def test_daily_radar_ai_triage_paces_gemini_and_retries_429_503(monkeypatch):
    sleeps = []
    monkeypatch.setattr(daily_radar.time, "sleep", sleeps.append)

    calls = {"a.py": 0, "b.py": 0, "c.py": 0, "d.py": 0}
    hits = [
        {
            "repo": {"full_name": "acme/retry-demo"},
            "findings": [
                {"file": "a.py", "line": 1, "snippet": "q1"},
                {"file": "b.py", "line": 2, "snippet": "q2"},
                {"file": "c.py", "line": 3, "snippet": "q3"},
                {"file": "d.py", "line": 4, "snippet": "q4"},
            ],
        }
    ]

    def scripted_judge(finding, source_code, file_path=""):
        calls[file_path] += 1
        n = calls[file_path]
        if file_path == "a.py":
            if n == 1:
                return TriageResult("UNVERIFIED", 0.0, "unknown", "AI triage failed open (RuntimeError: HTTP 429: RESOURCE_EXHAUSTED); preserving Stage 1 finding.", None, "gemini:gemini-3.5-flash-lite")
            if n == 2:
                return TriageResult("UNVERIFIED", 0.0, "unknown", "AI triage failed open (RuntimeError: HTTP 503: UNAVAILABLE); preserving Stage 1 finding.", None, "gemini:gemini-3.5-flash-lite")
            return TriageResult("TRUE_POSITIVE", 0.94, "user_request", "Recovered after retry.", None, "gemini:gemini-3.5-flash-lite")
        if file_path == "b.py":
            return TriageResult("UNVERIFIED", 0.0, "unknown", "AI triage failed open (RuntimeError: HTTP 429: quota exceeded); preserving Stage 1 finding.", None, "gemini:gemini-3.5-flash-lite")
        if file_path == "c.py":
            return TriageResult("UNVERIFIED", 0.0, "unknown", "AI triage failed open (RuntimeError: HTTP 404: NOT_FOUND); preserving Stage 1 finding.", None, "openai:gpt-4o-mini")
        return TriageResult("TRUE_POSITIVE", 0.9, "user_request", "Non-paced follow-up after non-Gemini.", None, "gemini:gemini-3.5-flash-lite")

    out = daily_radar.apply_ai_triage_to_hits(hits, triage_fn=scripted_judge)
    findings = {f["file"]: f["ai_triage"] for f in out[0]["findings"]}

    assert calls == {"a.py": 3, "b.py": 3, "c.py": 1, "d.py": 1}
    assert findings["a.py"]["verdict"] == "TRUE_POSITIVE"
    assert findings["b.py"]["verdict"] == "UNVERIFIED"
    assert findings["c.py"]["verdict"] == "UNVERIFIED"
    assert findings["d.py"]["verdict"] == "TRUE_POSITIVE"
    # a.py: 10s, 20s backoff; pacing 4.5s before b.py; b.py: 10s, 20s backoff; pacing 4.5s before c.py; no pacing before d.py (after openai)
    assert sleeps == [10.0, 20.0, 4.5, 10.0, 20.0, 4.5]

    # verified_only=True keeps strictly TRUE_POSITIVE findings and records dropped counts
    calls.update({"a.py": 0, "b.py": 0, "c.py": 0, "d.py": 0})
    stats = {}
    verified = daily_radar.apply_ai_triage_to_hits(
        hits, triage_fn=scripted_judge, sleep_fn=lambda _s: None, verified_only=True, stats_out=stats
    )
    assert [f["file"] for f in verified[0]["findings"]] == ["a.py", "d.py"]
    assert all(f["ai_triage"]["verdict"] == "TRUE_POSITIVE" for f in verified[0]["findings"])
    assert stats == {"dropped_fp_or_hardening": 0, "dropped_unverified": 2, "kept_true_positive": 2}


def test_triage_prompt_classifies_sanitized_local_os_metadata_as_hardening():
    prompt = ai_reasoner._build_triage_prompt(
        _sample_finding(line=10, cwe="CWE-78", snippet='subprocess.run(f"ip {iface}", shell=True)'),
        "iface = sanitize_shell_chars(ifconfig_out)",
        "net/info.py",
    )
    assert "trusted local OS/system command output" in prompt
    assert "ifconfig" in prompt
    assert "shell metacharacters" in prompt
    assert "quotes, `$`, backticks, backslashes, newlines" in prompt
    assert "HARDENING_ONLY" in prompt
    assert "TRUE_POSITIVE" in prompt
