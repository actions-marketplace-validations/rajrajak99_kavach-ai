import pytest
from core.github_app import GitHubAppDaemon

def test_github_app_installation_event():
    daemon = GitHubAppDaemon(app_id="12345", private_key="test-key", webhook_secret="secret123")
    payload = {
        "action": "created",
        "installation": {
            "id": 999,
            "account": {"login": "EnterpriseAcmeCorp"}
        }
    }
    res = daemon.handle_webhook_event("installation", payload)
    assert res["status"] == "success"
    assert "EnterpriseAcmeCorp" in res["message"]

def test_github_app_pr_opened_event():
    daemon = GitHubAppDaemon()
    payload = {
        "action": "opened",
        "repository": {"full_name": "EnterpriseAcmeCorp/payment-gateway"},
        "pull_request": {"number": 42}
    }
    res = daemon.handle_webhook_event("pull_request", payload)
    assert res["status"] == "success"
    assert res["pr_number"] == 42
    assert res["gate_status"] == "SECURITY_GATE_PASSED"

def test_github_app_webhook_signature_verification():
    import hmac
    import hashlib

    secret = "my_super_secret_webhook_key_123"
    daemon = GitHubAppDaemon(webhook_secret=secret)
    body = b'{"action":"opened","pull_request":{"number":1}}'

    # 1. Missing signature header fails closed
    assert daemon.verify_webhook_signature(body, None) is False
    assert daemon.verify_webhook_signature(body, "") is False

    # 2. Tampered signature fails closed
    assert daemon.verify_webhook_signature(body, "sha256=invalidhexsignature00000") is False

    # 3. Valid HMAC-SHA256 signature succeeds
    expected_hex = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    assert daemon.verify_webhook_signature(body, f"sha256={expected_hex}") is True

def test_github_app_pr_blocks_on_vulnerabilities():
    daemon = GitHubAppDaemon()
    vuln_code = 'import os\n\ndef query_db(uid):\n    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")\n'
    payload = {
        "action": "opened",
        "repository": {"full_name": "EnterpriseAcmeCorp/payment-gateway"},
        "pull_request": {"number": 43},
        "diff": vuln_code
    }
    res = daemon.handle_webhook_event("pull_request", payload)
    assert res["status"] == "success"
    assert res["gate_status"] == "SECURITY_GATE_FAILED"
    assert res["findings_count"] > 0


def _generate_test_rsa_pem():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    return pem, private_key.public_key()


def test_github_app_jwt_generation_and_validation():
    import base64
    import json
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    missing_daemon = GitHubAppDaemon()
    with pytest.raises(ValueError):
        missing_daemon.generate_app_jwt()

    pem, public_key = _generate_test_rsa_pem()
    daemon = GitHubAppDaemon(app_id="98765", private_key=pem)
    token = daemon.generate_app_jwt(now=1_700_000_000)

    parts = token.split(".")
    assert len(parts) == 3

    def _b64dec(segment: str) -> bytes:
        pad = "=" * ((4 - len(segment) % 4) % 4)
        return base64.urlsafe_b64decode(segment + pad)

    header = json.loads(_b64dec(parts[0]).decode("utf-8"))
    claims = json.loads(_b64dec(parts[1]).decode("utf-8"))
    assert header == {"alg": "RS256", "typ": "JWT"}
    assert claims == {"iat": 1_699_999_940, "exp": 1_700_000_540, "iss": "98765"}

    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    public_key.verify(_b64dec(parts[2]), signing_input, padding.PKCS1v15(), hashes.SHA256())


class _MockHttpResponse:
    def __init__(self, status: int, body: bytes):
        self.status = status
        self._body = body

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def _make_mock_github_urlopen(installation_id: int, repo: str, pr_number: int, token_value: str, diff_text: str, recorded_calls: list):
    import json

    def fake_urlopen(req, timeout=15):
        url = req.full_url
        method = req.get_method()
        headers = {k.lower(): v for k, v in req.header_items()}
        body = json.loads(req.data.decode("utf-8")) if req.data else None
        recorded_calls.append({"method": method, "url": url, "headers": headers, "body": body})

        if url.endswith(f"/app/installations/{installation_id}/access_tokens"):
            return _MockHttpResponse(201, json.dumps({"token": token_value}).encode("utf-8"))
        if url.endswith(f"/repos/{repo}/pulls/{pr_number}"):
            return _MockHttpResponse(200, diff_text.encode("utf-8"))
        if url.endswith(f"/repos/{repo}/pulls/{pr_number}/comments"):
            return _MockHttpResponse(201, json.dumps({"id": 5001, "path": body["path"]}).encode("utf-8"))
        if url.endswith(f"/repos/{repo}/check-runs"):
            return _MockHttpResponse(201, json.dumps({"id": 9001, "conclusion": body["conclusion"]}).encode("utf-8"))
        raise AssertionError(f"Unexpected URL: {url}")

    return fake_urlopen


def test_github_app_pr_api_flow_posts_suggestions_and_action_required(monkeypatch):
    pem, _ = _generate_test_rsa_pem()
    daemon = GitHubAppDaemon(app_id="98765", private_key=pem, webhook_secret="whsec")
    recorded_calls = []

    vuln_diff = (
        "diff --git a/app.py b/app.py\n"
        "index 1111111..2222222 100644\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,4 @@\n"
        " def get_user(cursor, uid):\n"
        '+    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")\n'
    )

    monkeypatch.setattr(
        "urllib.request.urlopen",
        _make_mock_github_urlopen(777, "acme/payments", 101, "ghs_install_tok_123", vuln_diff, recorded_calls),
    )

    payload = {
        "action": "synchronize",
        "installation": {"id": 777, "account": {"login": "acme"}},
        "repository": {"full_name": "acme/payments"},
        "pull_request": {"number": 101, "head": {"sha": "deadbeef123"}},
    }
    res = daemon.handle_webhook_event("pull_request", payload)

    assert res["status"] == "success"
    assert res["gate_status"] == "SECURITY_GATE_FAILED"
    assert res["findings_count"] >= 1
    assert res["comments_posted"] == res["findings_count"]
    assert res["check_run_conclusion"] == "action_required"

    urls = [c["url"] for c in recorded_calls]
    assert any(u.endswith("/app/installations/777/access_tokens") for u in urls)
    diff_calls = [c for c in recorded_calls if c["url"].endswith("/repos/acme/payments/pulls/101")]
    assert len(diff_calls) == 1
    assert diff_calls[0]["headers"]["accept"] == "application/vnd.github.v3.diff"
    assert diff_calls[0]["headers"]["authorization"] == "Bearer ghs_install_tok_123"

    comment_calls = [c for c in recorded_calls if c["url"].endswith("/repos/acme/payments/pulls/101/comments")]
    assert len(comment_calls) >= 1
    assert comment_calls[0]["body"]["path"] == "app.py"
    assert comment_calls[0]["body"]["commit_id"] == "deadbeef123"
    assert comment_calls[0]["body"]["side"] == "RIGHT"
    assert "```suggestion" in comment_calls[0]["body"]["body"]

    check_calls = [c for c in recorded_calls if c["url"].endswith("/repos/acme/payments/check-runs")]
    assert len(check_calls) == 1
    assert check_calls[0]["body"]["head_sha"] == "deadbeef123"
    assert check_calls[0]["body"]["conclusion"] == "action_required"


def test_github_app_pr_clean_diff_posts_success_check_run(monkeypatch):
    pem, _ = _generate_test_rsa_pem()
    daemon = GitHubAppDaemon(app_id="98765", private_key=pem)
    recorded_calls = []

    clean_diff = (
        "diff --git a/app.py b/app.py\n"
        "index 1111111..2222222 100644\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,4 @@\n"
        " def get_user(cursor, uid):\n"
        '+    cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))\n'
    )

    monkeypatch.setattr(
        "urllib.request.urlopen",
        _make_mock_github_urlopen(888, "acme/payments", 102, "ghs_clean_tok", clean_diff, recorded_calls),
    )

    payload = {
        "action": "opened",
        "installation": {"id": 888},
        "repository": {"full_name": "acme/payments"},
        "pull_request": {"number": 102, "head": {"sha": "cleanface456"}},
    }
    res = daemon.handle_webhook_event("pull_request", payload)

    assert res["status"] == "success"
    assert res["gate_status"] == "SECURITY_GATE_PASSED"
    assert res["findings_count"] == 0
    assert res["comments_posted"] == 0
    assert res["check_run_conclusion"] == "success"
    assert not any(c["url"].endswith("/comments") for c in recorded_calls)

    with pytest.raises(ValueError):
        daemon.fetch_pr_diff("evil.com/../other/repo", 1, "tok")
    with pytest.raises(ValueError):
        daemon._github_request("GET", "https://169.254.169.254/latest/meta-data", "tok")


def _http_request(url: str, method: str = "GET", body: bytes = None, headers: dict = None):
    import json
    import urllib.error
    import urllib.request

    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def test_github_app_http_server_health_and_fail_closed_webhook():
    import hashlib
    import hmac
    import json
    import threading
    from core.github_app import create_webhook_server

    pem, _ = _generate_test_rsa_pem()
    secret = "whsec_http_test_999"
    daemon = GitHubAppDaemon(app_id="98765", private_key=pem, webhook_secret=secret)
    server = create_webhook_server(host="127.0.0.1", port=0, daemon=daemon)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        port = server.server_address[1]
        base = f"http://127.0.0.1:{port}"

        status, health = _http_request(f"{base}/health")
        assert status == 200
        assert health["status"] == "ok"
        assert health["service"] == "kavach-github-app"
        assert health["configured"]["app_id"] is True
        assert health["configured"]["private_key"] is True
        assert health["configured"]["webhook_secret"] is True

        # Fail closed when signature header is missing or invalid
        ping_body = json.dumps({"zen": "Keep it logically awesome."}).encode("utf-8")
        status, err = _http_request(
            f"{base}/webhook",
            method="POST",
            body=ping_body,
            headers={"X-GitHub-Event": "ping", "Content-Type": "application/json"},
        )
        assert status == 401
        assert err["status"] == "error"

        # Valid HMAC ping succeeds
        ping_sig = "sha256=" + hmac.new(secret.encode("utf-8"), ping_body, hashlib.sha256).hexdigest()
        status, pong = _http_request(
            f"{base}/webhook",
            method="POST",
            body=ping_body,
            headers={
                "X-GitHub-Event": "ping",
                "X-Hub-Signature-256": ping_sig,
                "Content-Type": "application/json",
            },
        )
        assert status == 200
        assert pong["event"] == "ping"
        assert pong["zen"] == "Keep it logically awesome."

        # Valid signed pull_request event audits inline diff and blocks vulnerable code
        pr_payload = json.dumps({
            "action": "opened",
            "repository": {"full_name": "acme/payments"},
            "pull_request": {"number": 55},
            "diff": 'cursor.execute(f"SELECT * FROM users WHERE id = {uid}")\n',
        }).encode("utf-8")
        pr_sig = "sha256=" + hmac.new(secret.encode("utf-8"), pr_payload, hashlib.sha256).hexdigest()
        status, pr_res = _http_request(
            f"{base}/webhook",
            method="POST",
            body=pr_payload,
            headers={
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": pr_sig,
                "Content-Type": "application/json",
            },
        )
        assert status == 200
        assert pr_res["gate_status"] == "SECURITY_GATE_FAILED"
        assert pr_res["findings_count"] >= 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


