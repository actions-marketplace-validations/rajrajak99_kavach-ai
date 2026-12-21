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


# ---------------- 1. TS/JS MULTI-LINE TYPE BLOCKS, CLIENT SSRF, ASSET IMPORTS & ALL_CAPS URLS ----------------

def test_ts_strip_annotations_preserves_line_numbers_and_strips_multiline_blocks():
    from core.polyglot.ts_scanner import strip_ts_annotations

    code = """interface DbAdapter {
  exec(sql: string): unknown;
  fetch(url: string): Promise<Response>;
}

export type QueryRunner = {
  exec(sql: string): Promise<void>;
};

declare module "custom-db" {
  export function exec(sql: string): unknown;
}

export abstract class BaseAdapter {
  abstract exec(sql: string): unknown;
  abstract fetch(url: string): Promise<Response>;
}

export function runReal(cmd: string) {
  exec(cmd);
}
"""
    stripped = strip_ts_annotations(code)
    assert len(stripped.splitlines()) == len(code.splitlines())
    findings = _scan_js_ts(code, filename="src/db/adapter.ts")
    cwe78 = [f for f in findings if f.cwe_id == "CWE-78"]
    cwe918 = [f for f in findings if f.cwe_id == "CWE-918"]
    assert cwe918 == []
    assert len(cwe78) == 1
    assert cwe78[0].line_number == 20


def test_ts_client_side_files_skip_ssrf_but_keep_xss_secrets_and_server_ssrf():
    from core.polyglot.ts_scanner import TSScanner

    stripe_tok = "sk_live_" + "51Abcdefghijklmnopqrstuvwxyz987654"
    client_code = f"""'use client';
import {{ useEffect }} from 'react';

export function Dashboard({{ apiUrl, htmlContent }}: any) {{
  useEffect(() => {{
    fetch(apiUrl);
  }}, [apiUrl]);
  const key = "{stripe_tok}";
  return <div dangerouslySetInnerHTML={{{{ __html: htmlContent }}}} data-k={{key}} />;
}}
"""
    for fp in (
        "app/dashboard/page.tsx",
        "components/Widget.vue",
        "src/lib/Card.svelte",
        "client/src/components/Panel.tsx",
        "frontend/js/widget.js",
    ):
        findings = TSScanner().scan_code(client_code, file_path=fp)
        cwes = {f.cwe_id for f in findings}
        assert "CWE-918" not in cwes, f"Unexpected CWE-918 in client file {fp}: {findings}"
        assert "CWE-79" in cwes, f"Expected CWE-79 preserved in client file {fp}"
        assert "CWE-798" in cwes, f"Expected CWE-798 preserved in client file {fp}"

    asset_js = """
const saved = localStorage.getItem("endpoint");
export async function loadConfig() {
  return fetch(saved);
}
"""
    assert [f for f in _scan_js_ts(asset_js, filename="assets/app.js") if f.cwe_id == "CWE-918"] == []

    server_action = """"use server";
export async function proxyFetch(targetUrl: string) {
  return await fetch(targetUrl);
}
"""
    sa_findings = _scan_js_ts(server_action, filename="client/src/components/actions.ts")
    assert any(f.cwe_id == "CWE-918" for f in sa_findings)


def test_ts_bundler_asset_imports_and_all_caps_urls_not_flagged_as_ssrf():
    safe_code = """
import logoUrl from "./foo.png?url";
import wasmUrl from "./engine.wasm?url";

const SOURCE_PACKAGE_URL = "https://registry.example.com/pkg.json";

export async function loadAssets() {
  const a = await fetch(logoUrl);
  const b = await fetch(wasmUrl);
  const c = await fetch(SOURCE_PACKAGE_URL);
  return { a, b, c };
}
"""
    safe_findings = _scan_js_ts(safe_code, filename="server/loader.ts")
    assert [f for f in safe_findings if f.cwe_id == "CWE-918"] == []

    unsafe_code = """
export async function proxy(req: any) {
  const TARGET_URL = req.query.url;
  const a = await fetch(req.query.other);
  const b = await fetch(TARGET_URL);
  return { a, b };
}
"""
    unsafe_findings = _scan_js_ts(unsafe_code, filename="server/proxy.ts")
    cwe918 = [f for f in unsafe_findings if f.cwe_id == "CWE-918"]
    assert len(cwe918) == 2


# ---------------- 2. HARDCODED SECRET FALSE POSITIVES (CWE-798 IN JS/TS & FRONTEND) ----------------

def test_js_low_entropy_property_and_storage_keys_not_flagged_as_secrets():
    safe_code = """
const URL_QUERY_ALLOWED_KEY = 'isUrlQueryAllowed';
const PDF_FORMAT_KEY = 'giapha-pdf-format';
export { URL_QUERY_ALLOWED_KEY, PDF_FORMAT_KEY };
"""
    findings = _scan_js_ts(safe_code, filename="src/constants/keys.ts")
    assert [f for f in findings if f.cwe_id == "CWE-798"] == []


def test_jsx_code_block_doc_placeholders_not_flagged_but_real_secrets_still_caught():
    safe_jsx = """
export function SetupDocs() {
  return (
    <div>
      <code>NEXT_PUBLIC_SUPABASE_ANON_KEY=your_supabase_anon_key</code>
      <pre>{`
NEXT_PUBLIC_API_KEY=your_api_key
const demo_key = "example_demo_token_value";
const pass_key = "changeme";
      `}</pre>
    </div>
  );
}
"""
    safe_findings = _scan_js_ts(safe_jsx, filename="src/pages/Docs.tsx")
    assert [f for f in safe_findings if f.cwe_id == "CWE-798"] == []

    stripe_tok = "sk_live_" + "51Abcdefghijklmnopqrstuvwxyz987654"
    gh_tok = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    aws_tok = "AKIA" + "IOSFODNN7ABCD123"
    unsafe_code = f"""
export function SetupDocs() {{
  return (
    <code>const leaked = "{stripe_tok}";</code>
  );
}}
const REAL_GH_KEY = "{gh_tok}";
const REAL_AWS_KEY = "{aws_tok}";
const HIGH_ENTROPY_TOKEN = "9xK2mP7qR4tV8wY1zA6cE3fG5hJ0nL";
const pub = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;
"""
    unsafe_findings = _scan_js_ts(unsafe_code, filename="src/config/secrets.tsx")
    cwe798 = [f for f in unsafe_findings if f.cwe_id == "CWE-798"]
    assert len(cwe798) >= 4


# ---------------- 3. INTERNAL TABLE-NAME CONSTANTS IN SQLI (PYTHON & GO) ----------------

def test_python_internal_uppercase_table_loop_not_flagged_while_user_sqli_caught():
    safe_code = """
_AGENT_SCOPED_TABLES = ("messages", "sessions", "tasks")

def cleanup_agent(conn, agent_id):
    for table in _AGENT_SCOPED_TABLES:
        conn.execute(f"DELETE FROM {table} WHERE agent_id = ?", (agent_id,))
"""
    safe_findings = _scan_python(safe_code, filename="app/cleanup.py")
    assert [f for f in safe_findings if f.cwe_id == "CWE-89"] == []

    imported_const_safe = """
def purge_all(conn, org_id):
    for tbl in _ORG_SCOPED_TABLES:
        conn.execute(f"DELETE FROM {tbl} WHERE org_id = %s", (org_id,))
"""
    assert [f for f in _scan_python(imported_const_safe, filename="app/purge.py") if f.cwe_id == "CWE-89"] == []

    unsafe_code = """
_AGENT_SCOPED_TABLES = ("messages", "sessions")

def bad_cleanup(conn, agent_id, user_table):
    for table in _AGENT_SCOPED_TABLES:
        conn.execute(f"DELETE FROM {table} WHERE agent_id = '{agent_id}'")
    conn.execute(f"DELETE FROM {user_table} WHERE id = ?", (agent_id,))
"""
    unsafe_findings = _scan_python(unsafe_code, filename="app/bad_cleanup.py")
    cwe89 = [f for f in unsafe_findings if f.cwe_id == "CWE-89"]
    assert len(cwe89) == 2


def test_go_internal_table_helpers_and_struct_fields_not_flagged_while_user_sqli_caught():
    from core.polyglot.go_scanner import GoScanner

    scanner = GoScanner()
    safe_go = """package store

import "fmt"

func (s *Store) maintain(ctx any, id string) {
    db.ExecContext(ctx, fmt.Sprintf("VACUUM %s", quotedManagedTables(s.tables)))
    db.ExecContext(ctx, fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s (id TEXT PRIMARY KEY)", s.tables.state))
    db.QueryContext(ctx, fmt.Sprintf("SELECT id FROM %s WHERE id = $1", s.tables.rollups), id)
    db.Exec("VACUUM " + s.tables.state)
    tbls := quotedManagedTables(s.tables)
    db.Exec(fmt.Sprintf("VACUUM %s", tbls))
}
"""
    assert [f for f in scanner.scan_code(safe_go, "store/maintain.go") if f.cwe_id == "CWE-89"] == []

    unsafe_go = """package store

import "fmt"

func (s *Store) bad(ctx any, r any, userInput string) {
    db.Query(fmt.Sprintf("SELECT * FROM %s WHERE name = '%s'", s.tables.state, userInput))
    db.Exec("VACUUM " + quotedManagedTables(r.URL.Query().Get("t")))
    db.Query("SELECT * FROM users WHERE id = " + userInput)
}
"""
    cwe89 = [f for f in scanner.scan_code(unsafe_go, "store/bad.go") if f.cwe_id == "CWE-89"]
    assert len(cwe89) == 3


# ---------------- 4. INTERNAL CONFIG-URL GETTERS IN PYTHON SSRF (CWE-918) ----------------

def test_python_internal_config_url_getter_not_flagged_while_tainted_ssrf_caught():
    safe_code = """
import requests

def list_providers():
    return requests.get(f"{get_elephant_url()}/providers", timeout=10)

def check_health():
    endpoint = f"{_get_backend_url()}/health"
    return requests.get(endpoint, timeout=5)
"""
    safe_findings = _scan_python(safe_code, filename="app/providers.py")
    assert [f for f in safe_findings if f.cwe_id == "CWE-918"] == []

    unsafe_code = """
import requests

def fetch_user_url(user_url, user_id):
    a = requests.get(user_url, timeout=5)
    b = requests.get(f"{get_elephant_url()}/items/{user_id}", timeout=5)
    c = requests.get(f"{get_elephant_url(user_id)}/providers", timeout=5)
    d = requests.get(f"{get_user_url()}/providers", timeout=5)
    return a, b, c, d
"""
    unsafe_findings = _scan_python(unsafe_code, filename="app/proxy.py")
    cwe918 = [f for f in unsafe_findings if f.cwe_id == "CWE-918"]
    assert len(cwe918) == 4


def test_python_local_tainted_config_getter_still_flagged_as_ssrf():
    unsafe_code = """
import requests

def get_elephant_url():
    return request.args["url"]

def fetch_providers():
    return requests.get(f"{get_elephant_url()}/providers", timeout=5)
"""
    unsafe_findings = _scan_python(unsafe_code, filename="app/tainted_getter.py")
    assert any(f.cwe_id == "CWE-918" for f in unsafe_findings)
