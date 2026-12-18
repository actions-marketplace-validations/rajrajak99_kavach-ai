from core.diff_parser import DiffParser
from core.surgical_analyzer import SurgicalAnalyzer


def _scan_python(code: str, filename: str = "snippet.py"):
    parser = DiffParser()
    analyzer = SurgicalAnalyzer()
    diff = parser.parse_raw_snippet(filename, code)
    return analyzer.generate_pull_request_review([diff]).get("findings", [])


def test_pathlib_slash_and_comments_not_flagged_as_zerodivision():
    code = """
from pathlib import Path
import os

def build_paths(workspace, sub, dead, _local, tmp_path):
    (workspace / sub).mkdir(exist_ok=True)
    wrapper = tmp_path / 'chromium-browser'  # Ubuntu's /usr/bin/chromium-browser
    (dead / f"{sub}.json").write_text("ok")
    os.utime(dead / _local.OWNER, (1, 1))
"""
    findings = _scan_python(code)
    assert [f for f in findings if f.cwe_id == "CWE-369"] == []


def test_max_lower_bound_and_prior_zero_guard_not_flagged():
    code = """
def score(overlap, query_terms):
    return overlap / max(len(query_terms), 1)

def divide(a: float, b: float) -> float:
    if b == 0:
        raise ValueError("zero")
    try:
        return a / b
    except Exception:
        return 0.0
"""
    findings = _scan_python(code)
    assert [f for f in findings if f.cwe_id == "CWE-369"] == []


def test_real_unguarded_division_still_flagged():
    code = """
def ratio(total, count_items):
    return total / count_items
"""
    findings = _scan_python(code)
    assert any(f.cwe_id == "CWE-369" for f in findings)


def test_parameterized_execute_with_bind_params_not_flagged():
    code = """
def get_doc(session, keyspace, table_name, name):
    query = f"SELECT * FROM {keyspace}.{table_name} WHERE name = %s"
    return session.execute(query, (name,))
"""
    findings = _scan_python(code)
    assert [f for f in findings if f.cwe_id == "CWE-89"] == []


def test_regex_allowlist_and_int_coercion_not_flagged_as_sqli():
    code = """
import re
from sqlalchemy import text

def search_user(session, raw_input, raw_id):
    if not re.fullmatch("^[a-zA-Z0-9_.#-]+$", raw_input):
        raise ValueError("forbidden")
    processed = raw_input
    session.execute(text("SELECT * FROM users WHERE name = '" + str(processed) + "'"))

    _coerced = int(raw_id)
    session.execute(text("SELECT * FROM users WHERE id = " + str(_coerced)))
"""
    findings = _scan_python(code)
    assert [f for f in findings if f.cwe_id == "CWE-89"] == []


def test_regex_allowlist_and_tuple_membership_not_flagged_as_cmdi():
    code = """
import re, subprocess, os

def run_cmd(action_str, cmd_name):
    if not re.fullmatch("^(asc|desc|name|created)$", str(action_str)):
        raise ValueError("forbidden")
    subprocess.Popen("echo " + str(action_str), shell=True).wait()

    if cmd_name not in ('ls', 'cat', 'date', 'whoami'):
        raise ValueError("invalid command")
    os.system("echo " + str(cmd_name))
"""
    findings = _scan_python(code)
    assert [f for f in findings if f.cwe_id == "CWE-78"] == []


def test_vulnerable_raw_sqli_and_cmdi_still_flagged():
    code = """
import subprocess, os

def insecure_db(cursor, user_input):
    cursor.execute(f"SELECT * FROM users WHERE name = '{user_input}'")

def insecure_cmd(user_arg):
    subprocess.Popen(f"echo {user_arg}", shell=True)
"""
    findings = _scan_python(code)
    assert any(f.cwe_id == "CWE-89" for f in findings)
    assert any(f.cwe_id == "CWE-78" for f in findings)


def test_re_search_and_aliased_yaml_safe_loader_not_flagged():
    code = """
import re
from yaml import CSafeLoader as _Loader
import yaml

def inspect_sql(sql: str, stream):
    m = re.search(r"SELECT\\s+(.*?)\\s+FROM\\s+users", sql, re.I)
    cfg = yaml.load(stream, Loader=_Loader)
    return m, cfg
"""
    findings = _scan_python(code)
    assert [f for f in findings if f.cwe_id in ("CWE-90", "CWE-502")] == []


def test_real_ldap_injection_and_unsafe_yaml_still_flagged():
    code = """
import ldap3
import yaml

def bad_lookup(conn, username, raw_yaml):
    conn.search("dc=example,dc=com", f"(uid={username})")
    return yaml.load(raw_yaml, Loader=yaml.FullLoader)
"""
    findings = _scan_python(code)
    assert any(f.cwe_id == "CWE-90" for f in findings)
    assert any(f.cwe_id == "CWE-502" for f in findings)


def test_pathlib_uploads_slash_key_and_constant_path_read_not_flagged():
    code = """
from pathlib import Path

CHANGELOG = Path(__file__).parent / "CHANGELOG.md"

def store_blob(uploads: Path, key: str, content: bytes):
    path = uploads / key
    text = CHANGELOG.read_text(encoding="utf-8")
    return path, text
"""
    findings = _scan_python(code)
    assert [f for f in findings if f.cwe_id in ("CWE-369", "CWE-22")] == []


def test_trusted_redirect_and_healthcheck_url_not_flagged_while_unvalidated_still_caught():
    code = """
from fastapi.responses import RedirectResponse
from urllib import request

BASE_URL = "http://localhost:8000"

def safe_redirect(req, next_param: str):
    target = safe_next_url(next_param, fallback="/admin/")
    endpoint_url = f"{BASE_URL}/health"
    r = request.urlopen(endpoint_url, timeout=5)
    return RedirectResponse(target, status_code=303), r

def unsafe_redirect(raw_next: str):
    return RedirectResponse(raw_next, status_code=303)
"""
    findings = _scan_python(code)
    cwe_601 = [f for f in findings if f.cwe_id == "CWE-601"]
    assert len(cwe_601) == 1
    assert cwe_601[0].line_number > 12
    assert [f for f in findings if f.cwe_id == "CWE-918"] == []


def test_python_is_relative_to_and_sanitized_exec_guards():
    safe_code = """
import re
from pathlib import Path

BASE = Path("/var/app/uploads").resolve()

def read_safe(filename: str, expr: str):
    target = (BASE / filename).resolve()
    if not target.is_relative_to(BASE):
        raise ValueError("path traversal")
    if not re.fullmatch(r"[0-9+\\-*/ ]+", expr):
        raise ValueError("invalid expr")
    data = target.read_text(encoding="utf-8")
    result = eval(expr)
    return data, result
"""
    safe_findings = _scan_python(safe_code)
    assert [f for f in safe_findings if f.cwe_id in ("CWE-22", "CWE-95")] == []

    unsafe_code = """
from pathlib import Path

def read_unsafe(filename: str, user_expr: str):
    content = open("/var/app/uploads/" + filename, "r").read()
    val = eval(user_expr)
    return content, val
"""
    unsafe_findings = _scan_python(unsafe_code)
    assert any(f.cwe_id == "CWE-22" for f in unsafe_findings)
    assert any(f.cwe_id == "CWE-95" for f in unsafe_findings)


def test_django_httpresponse_and_template_context_xss():
    safe_code = """
import html
from django.http import HttpResponse
from django.template import Context, Template

def safe_views(request, name: str):
    plain = HttpResponse("ok")
    escaped = HttpResponse(html.escape(name), content_type="text/html")
    rendered = Template("<p>{{ user }}</p>").render(Context({"user": name}))
    return plain, escaped, rendered
"""
    safe_findings = _scan_python(safe_code)
    assert [f for f in safe_findings if f.cwe_id == "CWE-79"] == []

    unsafe_code = """
from django.http import HttpResponse
from django.template import Context, Template

def unsafe_response(request, name: str):
    return HttpResponse(f"<h1>{name}</h1>", content_type="text/html")

def unsafe_template(request, bio: str):
    tpl = Template(f"<div>{bio}</div>")
    return tpl.render(Context({}))
"""
    unsafe_findings = _scan_python(unsafe_code)
    cwe_79 = [f for f in unsafe_findings if f.cwe_id == "CWE-79"]
    assert len(cwe_79) >= 1


def test_python_ssrf_validated_vs_raw():
    safe_code = """
from urllib.parse import urlparse
import requests

ALLOWED_HOSTS = {"api.example.com"}

def fetch_safe(target_url: str):
    parsed = urlparse(target_url)
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("blocked")
    return requests.get(target_url, timeout=5)
"""
    safe_findings = _scan_python(safe_code)
    assert [f for f in safe_findings if f.cwe_id == "CWE-918"] == []

    unsafe_code = """
import requests

def fetch_unsafe(raw_url: str):
    return requests.get(raw_url, timeout=5)
"""
    unsafe_findings = _scan_python(unsafe_code)
    cwe_918 = [f for f in unsafe_findings if f.cwe_id == "CWE-918"]
    assert len(cwe_918) == 1
    assert cwe_918[0].line_number == 5


def _scan_js_ts(code: str, filename: str = "worker.ts"):
    parser = DiffParser()
    analyzer = SurgicalAnalyzer()
    diff = parser.parse_raw_snippet(filename, code)
    return analyzer.generate_pull_request_review([diff]).get("findings", [])


def test_js_ts_regex_exec_worker_fetch_and_json_eval_strings_not_flagged():
    safe_code = """
export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const pathname = new URL(request.url).pathname;
    const match = /^\\/saves\\/(\\d+)$/.exec(pathname);
    const scram = /^(([ny]|p=[^,]+),[^,]*,)(.*)$/s.exec(pathname);
    const meta = {"note": "Avoid eval(userInput) in runtime", "id": match?.[1] ?? ""};
    return Response.json({ match, scram, meta });
  },
};
"""
    findings = _scan_js_ts(safe_code, filename="cloudflare/worker.ts")
    assert [f for f in findings if f.cwe_id in ("CWE-78", "CWE-94", "CWE-95", "CWE-918")] == []


def test_js_ts_real_cmd_exec_outbound_fetch_and_eval_still_flagged():
    unsafe_code = """
import { exec } from "child_process";

export async function handleProxy(req: any) {
  const cmd = req.body.cmd;
  exec(cmd);
  const res = await fetch(req.query.target);
  const out = eval(req.body.expr);
  return { res, out };
}
"""
    findings = _scan_js_ts(unsafe_code, filename="routes/proxy.ts")
    cwes = {f.cwe_id for f in findings}
    assert "CWE-78" in cwes
    assert "CWE-918" in cwes
    assert any(c in cwes for c in ("CWE-94", "CWE-95"))


def test_daily_radar_skips_js_ts_test_and_bundle_files():
    from scripts.daily_radar import is_scannable_member

    assert is_scannable_member("apps/api/src/auth/remote-mcp-oauth-routes.test.ts", 2048) is False
    assert is_scannable_member("src/components/App.spec.tsx", 1024) is False
    assert is_scannable_member("dist/app.bundle.js", 1024) is False
    assert is_scannable_member("apps/api/src/auth/routes.ts", 2048) is True


def test_go_parameterized_exec_before_later_concat_not_flagged_as_sqli():
    code = """
package controlpanel

func setTenant(tx any, ctx any, tenantID int, label string) error {
    if _, err := tx.Exec(ctx, "SELECT set_config('app.tenant_id', $1, true)", stringFromInt(tenantID)); err != nil {
        return err
    }
    msg := "prefix_" + label
    _ = msg
    return nil
}

func unsafeQuery(db any, ctx any, uid string) {
    db.QueryContext(ctx, "SELECT * FROM users WHERE id = " + uid)
}
"""
    parser = DiffParser()
    analyzer = SurgicalAnalyzer()
    diff = parser.parse_raw_snippet("internal/controlpanel/allocations.go", code)
    findings = analyzer.generate_pull_request_review([diff]).get("findings", [])
    cwe89 = [f for f in findings if f.cwe_id == "CWE-89"]
    assert len(cwe89) == 1
    assert cwe89[0].line_number > 10


def test_ts_async_exec_method_decl_and_custom_team_fetch_not_flagged():
    safe_code = """
export class Runner {
  async exec(command: string, args: string[], options: any) {
    return { command, args, options };
  }
}

export async function loadTeam(team: any, sent: any) {
  return team.fetch(sent);
}
"""
    findings = _scan_js_ts(safe_code, filename="extension/repository.ts")
    assert [f for f in findings if f.cwe_id in ("CWE-78", "CWE-918")] == []


def test_go_static_shell_exec_not_flagged_but_dynamic_shell_exec_flagged():
    safe_code = """
package thunderbolt

import "os/exec"

func probeUSB() ([]byte, error) {
    cmd := exec.Command("bash", "-c", `ioreg -r -c IOUSBHostDevice | awk '/USB/{print}'`)
    return cmd.Output()
}

func probeUname() ([]byte, error) {
    return exec.Command("sh", "-c", "uname -a").Output()
}
"""
    parser = DiffParser()
    analyzer = SurgicalAnalyzer()
    safe_diff = parser.parse_raw_snippet("internal/app/thunderbolt.go", safe_code)
    safe_findings = analyzer.generate_pull_request_review([safe_diff]).get("findings", [])
    assert [f for f in safe_findings if f.cwe_id == "CWE-78"] == []

    unsafe_code = """
package hub

import "os/exec"

func runUserShell(line string, userDir string) {
    _ = exec.Command("sh", "-c", line[2:])
    _ = exec.Command("bash", "-c", "ls " + userDir)
}
"""
    unsafe_diff = parser.parse_raw_snippet("source/hub/hub.go", unsafe_code)
    unsafe_findings = analyzer.generate_pull_request_review([unsafe_diff]).get("findings", [])
    cwe78 = [f for f in unsafe_findings if f.cwe_id == "CWE-78"]
    assert len(cwe78) == 2


def test_ts_static_relative_new_url_fetch_not_flagged_but_dynamic_url_flagged():
    safe_code = """
export async function loadWasm() {
  return await fetch(new URL("./pipefish.wasm", import.meta.url));
}
"""
    safe_findings = _scan_js_ts(safe_code, filename="klee/klee-server.js")
    assert [f for f in safe_findings if f.cwe_id == "CWE-918"] == []

    unsafe_code = """
export async function proxyAsset(userPath: string, externalBase: string) {
  const a = await fetch(new URL(userPath, import.meta.url));
  const b = await fetch(new URL("./data.json", externalBase));
  return { a, b };
}
"""
    unsafe_findings = _scan_js_ts(unsafe_code, filename="routes/assets.ts")
    cwe918 = [f for f in unsafe_findings if f.cwe_id == "CWE-918"]
    assert len(cwe918) == 2






