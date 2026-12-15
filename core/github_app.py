"""
Kavach AI — Enterprise 1-Click GitHub Marketplace App Webhook Daemon
Listens for pull_request and installation webhooks, verifies HMAC signatures,
mints RS256 App JWTs / installation access tokens, fetches PR diffs via the
GitHub REST API, posts inline ```suggestion review comments, and publishes
Check Runs across organization repositories without per-repo YAML setup.
"""

import argparse
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple


BLOCKING_SEVERITIES = {"CRITICAL", "HIGH", "SECURITY"}
MAX_WEBHOOK_PAYLOAD_BYTES = 5 * 1024 * 1024
_VALID_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_LOGGER = logging.getLogger("kavach.github_app")


def _b64url_encode(raw: bytes) -> str:
    """Encodes bytes using URL-safe Base64 without trailing padding."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _format_suggestion_comment(finding: Any) -> str:
    """Builds a GitHub PR review comment body with an inline suggestion block."""
    severity = getattr(finding, "severity", "SECURITY")
    category = getattr(finding, "category", "Security Vulnerability")
    cwe_id = getattr(finding, "cwe_id", None) or "Security"
    explanation = getattr(finding, "explanation", "")
    suggestion = (getattr(finding, "github_suggestion_block", "") or "").strip()
    if not suggestion:
        fixed = (getattr(finding, "fixed_code", "") or "").strip()
        if fixed:
            suggestion = f"```suggestion\n{fixed}\n```"

    parts = [f"**[Kavach AI | {severity}] {category} ({cwe_id})**"]
    if explanation:
        parts.append(explanation)
    if suggestion:
        parts.append(suggestion)
    return "\n\n".join(parts)


class GitHubAppDaemon:
    """
    Enterprise Webhook Daemon for Kavach AI GitHub App.
    Signs RS256 JWTs, exchanges installation tokens, fetches PR diffs,
    posts inline suggestion comments, and creates GitHub Check Runs.
    """

    def __init__(
        self,
        app_id: Optional[str] = None,
        private_key: Optional[str] = None,
        webhook_secret: Optional[str] = None,
        api_base_url: Optional[str] = None,
    ):
        self.app_id = app_id or os.getenv("KAVACH_GH_APP_ID", "")
        raw_key = private_key if private_key is not None else os.getenv("KAVACH_GH_APP_PRIVATE_KEY", "")
        self.private_key = raw_key.replace("\\n", "\n") if raw_key else ""
        self.webhook_secret = webhook_secret or os.getenv("KAVACH_GH_APP_WEBHOOK_SECRET", "")
        self.api_base_url = (api_base_url or os.getenv("KAVACH_GH_API_URL", "https://api.github.com")).rstrip("/")

    def verify_webhook_signature(self, payload_body: bytes, signature_header: Optional[str]) -> bool:
        """Verifies GitHub SHA-256 webhook signature header. Fails closed."""
        if not self.webhook_secret:
            # Only allow unsigned webhooks if explicitly enabled in local dev environment
            return os.getenv("KAVACH_DEV_ALLOW_UNSIGNED_WEBHOOKS", "0") == "1"
        if not signature_header:
            return False
        expected = "sha256=" + hmac.new(
            self.webhook_secret.encode("utf-8"),
            payload_body,
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(expected, signature_header)

    def generate_app_jwt(self, now: Optional[int] = None) -> str:
        """Generates a short-lived RS256 JWT for GitHub App authentication."""
        if not self.app_id or not self.private_key:
            raise ValueError("KAVACH_GH_APP_ID and KAVACH_GH_APP_PRIVATE_KEY are required to sign GitHub App JWTs.")

        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding

        ts = int(time.time()) if now is None else int(now)
        header_b64 = _b64url_encode(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
        payload_b64 = _b64url_encode(
            json.dumps({"iat": ts - 60, "exp": ts + 540, "iss": str(self.app_id)}, separators=(",", ":")).encode("utf-8")
        )
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")

        key_obj = serialization.load_pem_private_key(self.private_key.encode("utf-8"), password=None)
        signature = key_obj.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        return f"{header_b64}.{payload_b64}.{_b64url_encode(signature)}"

    @staticmethod
    def _validate_repo_name(repo: str) -> str:
        if not repo or not _VALID_REPO_RE.fullmatch(repo) or ".." in repo:
            raise ValueError(f"Invalid GitHub repository slug: {repo!r}")
        return repo

    def _github_request(
        self,
        method: str,
        path: str,
        token: str,
        payload: Optional[Dict[str, Any]] = None,
        accept: str = "application/vnd.github+json",
    ) -> Tuple[int, bytes]:
        """Executes an authenticated GitHub REST API request constrained to api_base_url."""
        clean_path = path.lstrip("/")
        if clean_path.startswith(("http://", "https://")) or "//" in clean_path or ".." in clean_path:
            raise ValueError(f"GitHub API path must be a normalized relative endpoint: {path!r}")
        url = f"{self.api_base_url}/{clean_path}"
        parsed = urllib.parse.urlparse(url)
        allowed_hosts = {urllib.parse.urlparse(self.api_base_url).netloc}
        if parsed.scheme not in ("https", "http") or parsed.netloc not in allowed_hosts:
            raise ValueError(f"Blocked disallowed GitHub API target: {url!r}")
        headers = {
            "Accept": accept,
            "Authorization": f"Bearer {token}",
            "User-Agent": "Kavach-AI-GitHub-App/1.6",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        data: Optional[bytes] = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                status = getattr(resp, "status", 200)
                return status, resp.read()
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace") if hasattr(exc, "read") else str(exc)
            raise RuntimeError(f"GitHub API {method} {url} failed with HTTP {exc.code}: {err_body}") from exc

    def get_installation_token(self, installation_id: int) -> str:
        """Exchanges an App RS256 JWT for an installation-scoped access token."""
        app_jwt = self.generate_app_jwt()
        _, raw = self._github_request(
            "POST",
            f"app/installations/{int(installation_id)}/access_tokens",
            token=app_jwt,
            payload={},
        )
        data = json.loads(raw.decode("utf-8"))
        token = data.get("token", "")
        if not token:
            raise RuntimeError("GitHub installation token response did not include a token.")
        return token

    def fetch_pr_diff(self, repo: str, pr_number: int, token: str) -> str:
        """Fetches the unified git diff for a pull request from GitHub."""
        safe_repo = self._validate_repo_name(repo)
        _, raw = self._github_request(
            "GET",
            f"repos/{safe_repo}/pulls/{int(pr_number)}",
            token=token,
            accept="application/vnd.github.v3.diff",
        )
        return raw.decode("utf-8", errors="replace")

    def post_pr_inline_comments(
        self,
        repo: str,
        pr_number: int,
        commit_sha: str,
        diff_findings: List[Tuple[str, Any]],
        token: str,
    ) -> List[Dict[str, Any]]:
        """Posts inline PR review comments containing GitHub ```suggestion blocks."""
        safe_repo = self._validate_repo_name(repo)
        posted: List[Dict[str, Any]] = []
        for file_path, finding in diff_findings:
            line_no = int(getattr(finding, "line_number", 0) or 0)
            if not file_path or line_no <= 0:
                continue
            comment_payload = {
                "body": _format_suggestion_comment(finding),
                "commit_id": commit_sha,
                "path": file_path,
                "line": line_no,
                "side": "RIGHT",
            }
            _, raw = self._github_request(
                "POST",
                f"repos/{safe_repo}/pulls/{int(pr_number)}/comments",
                token=token,
                payload=comment_payload,
            )
            posted.append(json.loads(raw.decode("utf-8")) if raw else comment_payload)
        return posted

    def create_check_run(
        self,
        repo: str,
        head_sha: str,
        findings: List[Any],
        token: str,
        latency_ms: float = 0.0,
    ) -> Dict[str, Any]:
        """Publishes a GitHub Check Run summarizing findings and gate conclusion."""
        safe_repo = self._validate_repo_name(repo)
        blocking = [f for f in findings if getattr(f, "severity", "") in BLOCKING_SEVERITIES]
        conclusion = "action_required" if blocking else "success"
        title = (
            f"Kavach AI blocked PR: {len(blocking)} critical/high issue(s)"
            if blocking
            else (
                f"Kavach AI passed with {len(findings)} advisory note(s)"
                if findings
                else "Kavach AI passed: 0 vulnerabilities detected"
            )
        )
        summary_lines = [
            f"- **Gate Decision:** `{conclusion}`",
            f"- **Total Findings:** {len(findings)} ({len(blocking)} blocking)",
            f"- **Audit Latency:** {latency_ms} ms",
        ]
        for f in findings[:10]:
            summary_lines.append(
                f"- Line {getattr(f, 'line_number', '?')} `[{getattr(f, 'severity', 'SECURITY')}]` "
                f"{getattr(f, 'category', '')} ({getattr(f, 'cwe_id', '') or 'Security'})"
            )

        body = {
            "name": "Kavach AI Security Gate",
            "head_sha": head_sha,
            "status": "completed",
            "conclusion": conclusion,
            "output": {
                "title": title,
                "summary": "\n".join(summary_lines),
            },
        }
        _, raw = self._github_request("POST", f"repos/{safe_repo}/check-runs", token=token, payload=body)
        return json.loads(raw.decode("utf-8")) if raw else body

    @staticmethod
    def _analyze_diff_text(code_to_scan: str, fallback_filename: str = "pr_patch.py") -> List[Tuple[str, Any]]:
        """Parses raw diff or code snippet and returns (file_path, PatchFinding) tuples."""
        if not code_to_scan:
            return []
        from core.diff_parser import DiffParser
        from core.surgical_analyzer import SurgicalAnalyzer

        parser = DiffParser()
        analyzer = SurgicalAnalyzer()
        if "diff --git " in code_to_scan or "\n@@ " in code_to_scan or code_to_scan.startswith("@@ "):
            diffs = parser.parse_git_diff(code_to_scan)
        else:
            diffs = [parser.parse_raw_snippet(fallback_filename, code_to_scan)]

        diff_findings: List[Tuple[str, Any]] = []
        for fd in diffs:
            target_path = fd.filename_new or fallback_filename
            for finding in analyzer.analyze_file_diff(fd):
                diff_findings.append((target_path, finding))
        return diff_findings

    def handle_webhook_event(self, event_type: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Routes GitHub webhook events: installation, installation_repositories, pull_request."""
        if event_type in ("installation", "installation_repositories"):
            action = payload.get("action")
            org = payload.get("installation", {}).get("account", {}).get("login", "unknown")
            return {
                "status": "success",
                "action": f"installation_{action}",
                "message": f"Successfully onboarded organization {org} across all repositories.",
            }

        if event_type == "pull_request":
            action = payload.get("action")
            pr_data = payload.get("pull_request", {})
            pr_number = pr_data.get("number")
            repo = payload.get("repository", {}).get("full_name")
            head_sha = (pr_data.get("head") or {}).get("sha", "")
            installation_id = (payload.get("installation") or {}).get("id")

            if action in ("opened", "synchronize", "reopened"):
                t_start = time.perf_counter()
                code_to_scan = payload.get("diff") or payload.get("code") or pr_data.get("diff") or ""
                fallback_name = payload.get("filename") or pr_data.get("filename") or "pr_patch.py"

                token: Optional[str] = None
                can_authenticate = bool(installation_id and self.app_id and self.private_key)
                if not code_to_scan and can_authenticate and repo and pr_number:
                    token = self.get_installation_token(int(installation_id))
                    code_to_scan = self.fetch_pr_diff(repo, int(pr_number), token)

                diff_findings = self._analyze_diff_text(code_to_scan, fallback_filename=fallback_name)
                findings = [f for _, f in diff_findings]
                has_blocking = any(getattr(f, "severity", "") in BLOCKING_SEVERITIES for f in findings)
                gate_status = "SECURITY_GATE_FAILED" if has_blocking else "SECURITY_GATE_PASSED"
                latency_ms = round((time.perf_counter() - t_start) * 1000, 2)

                comments_posted = 0
                check_run_conclusion: Optional[str] = None
                if can_authenticate and repo and head_sha:
                    if token is None:
                        token = self.get_installation_token(int(installation_id))
                    if diff_findings and pr_number:
                        posted = self.post_pr_inline_comments(repo, int(pr_number), head_sha, diff_findings, token)
                        comments_posted = len(posted)
                    check_resp = self.create_check_run(repo, head_sha, findings, token, latency_ms=latency_ms)
                    check_run_conclusion = check_resp.get("conclusion") or (
                        "action_required" if has_blocking else "success"
                    )

                return {
                    "status": "success",
                    "action": "pr_audited",
                    "repo": repo,
                    "pr_number": pr_number,
                    "gate_status": gate_status,
                    "findings_count": len(findings),
                    "comments_posted": comments_posted,
                    "check_run_conclusion": check_run_conclusion,
                    "latency_ms": latency_ms,
                }
            return {"status": "ignored", "action": action}

        return {"status": "unhandled_event", "event": event_type}


def _read_health_status(daemon: GitHubAppDaemon) -> Dict[str, Any]:
    """Returns non-sensitive readiness metadata for container health probes."""
    return {
        "status": "ok",
        "service": "kavach-github-app",
        "configured": {
            "app_id": bool(daemon.app_id),
            "private_key": bool(daemon.private_key),
            "webhook_secret": bool(daemon.webhook_secret),
            "dev_unsigned_allowed": os.getenv("KAVACH_DEV_ALLOW_UNSIGNED_WEBHOOKS", "0") == "1",
        },
    }


def create_webhook_server(
    host: Optional[str] = None,
    port: Optional[int] = None,
    daemon: Optional[GitHubAppDaemon] = None,
) -> ThreadingHTTPServer:
    """Creates a threaded HTTP server for GitHub App webhooks and health checks."""
    app_daemon = daemon or GitHubAppDaemon()
    bind_host = host if host is not None else os.getenv("KAVACH_GH_APP_HOST", "0.0.0.0")
    if port is None:
        raw_port = os.getenv("PORT") or os.getenv("KAVACH_GH_APP_PORT") or "8080"
        bind_port = int(raw_port)
    else:
        bind_port = int(port)

    class GitHubWebhookHandler(BaseHTTPRequestHandler):
        """HTTP handler exposing /health and fail-closed /webhook endpoints."""

        server_version = "KavachGitHubApp/1.6"

        def log_message(self, format: str, *args: Any) -> None:
            _LOGGER.info("%s - %s", self.address_string(), format % args)

        def _send_json(self, status_code: int, payload: Dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            path = urllib.parse.urlparse(self.path).path
            if path in ("/health", "/healthz", "/"):
                self._send_json(200, _read_health_status(app_daemon))
                return
            self._send_json(404, {"status": "error", "error": "Not found"})

        def do_POST(self) -> None:
            path = urllib.parse.urlparse(self.path).path
            if path not in ("/webhook", "/api/github/webhook", "/"):
                self._send_json(404, {"status": "error", "error": "Not found"})
                return

            raw_length = self.headers.get("Content-Length")
            if raw_length is None:
                self._send_json(411, {"status": "error", "error": "Content-Length header is required"})
                return
            try:
                content_length = int(raw_length)
            except ValueError:
                self._send_json(400, {"status": "error", "error": "Invalid Content-Length header"})
                return
            if content_length < 0:
                self._send_json(400, {"status": "error", "error": "Negative Content-Length is invalid"})
                return
            if content_length > MAX_WEBHOOK_PAYLOAD_BYTES:
                self._send_json(413, {"status": "error", "error": "Webhook payload exceeds 5 MiB limit"})
                return

            raw_body = self.rfile.read(content_length)
            signature = self.headers.get("X-Hub-Signature-256")
            if not app_daemon.verify_webhook_signature(raw_body, signature):
                self._send_json(401, {"status": "error", "error": "Invalid or missing webhook signature"})
                return

            try:
                payload = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"status": "error", "error": "Invalid JSON payload"})
                return
            if not isinstance(payload, dict):
                self._send_json(400, {"status": "error", "error": "Webhook payload must be a JSON object"})
                return

            event_type = (self.headers.get("X-GitHub-Event") or "").strip()
            if not event_type:
                self._send_json(400, {"status": "error", "error": "Missing X-GitHub-Event header"})
                return
            if event_type == "ping":
                self._send_json(200, {"status": "ok", "event": "ping", "zen": payload.get("zen", "")})
                return

            try:
                result = app_daemon.handle_webhook_event(event_type, payload)
                self._send_json(200, result)
            except Exception as exc:
                _LOGGER.exception("Failed handling GitHub webhook event %s: %s", event_type, exc)
                self._send_json(500, {"status": "error", "error": "Internal webhook processing error"})

    ThreadingHTTPServer.allow_reuse_address = True
    return ThreadingHTTPServer((bind_host, bind_port), GitHubWebhookHandler)


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint to run the hosted Kavach AI GitHub App webhook server."""
    parser = argparse.ArgumentParser(description="Kavach AI Hosted GitHub App Webhook Daemon")
    parser.add_argument("--host", default=None, help="Bind address (default: KAVACH_GH_APP_HOST or 0.0.0.0)")
    parser.add_argument("--port", type=int, default=None, help="Listen port (default: PORT or 8080)")
    args = parser.parse_args(argv)

    logging.basicConfig(level=os.getenv("KAVACH_LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    server = create_webhook_server(host=args.host, port=args.port)
    addr, port = server.server_address[:2]
    _LOGGER.info("Kavach AI GitHub App daemon listening on http://%s:%s", addr, port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        _LOGGER.info("Shutting down Kavach AI GitHub App daemon")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
