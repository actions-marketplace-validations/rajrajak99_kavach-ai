import ast

from core.diff_parser import DiffParser
from core.fp_filters import (
    has_local_fetch_shadow,
    is_client_side_ts_context,
    is_config_only_go_url,
    is_config_only_ts_url,
    is_constant_dict_allowlist,
    is_docker_unix_socket_url,
    is_hardcoded_loopback_go,
    is_hardcoded_loopback_ts,
    is_non_prod_path,
    is_self_pickling_call,
    is_sql_sanitizer_call,
)
from core.polyglot.go_scanner import GoScanner
from core.polyglot.ts_scanner import TSScanner
from core.surgical_analyzer import SurgicalAnalyzer
from scripts import daily_radar


def _scan_py(code: str, filename: str = "app/service.py"):
    parser = DiffParser()
    analyzer = SurgicalAnalyzer()
    diff = parser.parse_raw_snippet(filename, code)
    return analyzer.generate_pull_request_review([diff]).get("findings", [])


def _scan_ts(code: str, filename: str = "src/service.ts"):
    parser = DiffParser()
    analyzer = SurgicalAnalyzer()
    diff = parser.parse_raw_snippet(filename, code)
    return analyzer.generate_pull_request_review([diff]).get("findings", [])


# ---------------- Unit tests for core/fp_filters.py ----------------


def test_is_non_prod_path_matches_all_configured_dirs_and_keeps_prod():
    non_prod = [
        "docs/example.py",
        "documentation/api.ts",
        "examples/quickstart.py",
        "samples/demo.go",
        "competitions/kaggle/run.py",
        "benchmarks/perf.py",
        "tests/test_app.py",
        "web/__tests__/comp.tsx",
        "pkg/integrationTests/flow.ts",
        "integration/helpers/playwright-fixture.ts",
        "integration/loader-test.ts",
        "e2e/login.spec.ts",
        "e2e-tests/checkout.spec.ts",
        "web-e2e-tests/login.spec.ts",
        "fixtures/data.py",
        "mocks/server.ts",
        "demo/server.py",
        "cicd/deploy.py",
        "ci/check.py",
        "scripts/sync.py",
        "build-scripts/release.py",
        "resources/seed.py",
        "build/gen.py",
        "migrations/001_init.py",
        "alembic/versions/abcd1234_add_col.py",
        ".claude/skills/helper.py",
    ]
    for path in non_prod:
        assert is_non_prod_path(path) is True, f"Expected non-prod: {path}"

    prod = [
        "src/api/routes.ts",
        "app/services/auth.py",
        "internal/handler/proxy.go",
        "pkg/storage/db.go",
        "app/services/demo_service.py",
        "app/integration_service.py",
        "main.py",
    ]
    for path in prod:
        assert is_non_prod_path(path) is False, f"Expected prod: {path}"


def test_python_ast_helpers_unit():
    assert is_self_pickling_call(ast.parse("pickle.loads(pickle.dumps(exc))").body[0].value) is True
    assert is_self_pickling_call(ast.parse("dill.loads(dill.dumps(obj))").body[0].value) is True
    assert is_self_pickling_call(ast.parse("marshal.loads(marshal.dumps(code))").body[0].value) is True
    assert is_self_pickling_call(ast.parse("pickle.loads(dill.dumps(obj))").body[0].value) is False
    assert is_self_pickling_call(ast.parse("pickle.loads(request.data)").body[0].value) is False

    assert is_constant_dict_allowlist(ast.parse('{"new": "i.published DESC"}[sort_key]').body[0].value) is True
    assert is_constant_dict_allowlist(ast.parse('{"a": "col_a", "b": "col_b"}.get(k, "col_a")').body[0].value) is True
    assert is_constant_dict_allowlist(ast.parse('{"a": "col_a"}.get(k, user_default)').body[0].value) is False
    assert is_constant_dict_allowlist(ast.parse('{"a": user_expr}[k]').body[0].value) is False

    assert is_sql_sanitizer_call(ast.parse("exp.to_identifier(col, quoted=True).sql(dialect='postgres')").body[0].value) is True
    assert is_sql_sanitizer_call(ast.parse("exp.Literal.string(val).sql()").body[0].value) is True
    assert is_sql_sanitizer_call(ast.parse("exp.Literal.number(num)").body[0].value) is True
    assert is_sql_sanitizer_call(ast.parse("exp.to_identifier(col)").body[0].value) is False
    assert is_sql_sanitizer_call(ast.parse("qualified_name(tbl)").body[0].value) is True
    assert is_sql_sanitizer_call(ast.parse("quoted_identifier(tbl)").body[0].value) is True
    assert is_sql_sanitizer_call(ast.parse("quote_ident(tbl)").body[0].value) is True
    assert is_sql_sanitizer_call(ast.parse("psycopg2.sql.Identifier(tbl)").body[0].value) is True
    assert is_sql_sanitizer_call(ast.parse("psycopg.sql.Identifier(tbl)").body[0].value) is True
    assert is_sql_sanitizer_call(ast.parse("sqlalchemy.sql.quoted_name(tbl, True)").body[0].value) is True
    assert is_sql_sanitizer_call(ast.parse("connection.ops.quote_name(tbl)").body[0].value) is True
    assert is_sql_sanitizer_call(ast.parse("ops.quote_name(col)").body[0].value) is True
    assert is_sql_sanitizer_call(ast.parse("str(user_input)").body[0].value) is False


def test_ts_and_go_ssrf_helpers_unit():
    assert is_client_side_ts_context("browser-extension/bg.ts", "fetch(u)") is True
    assert is_client_side_ts_context("chrome-extension/popup.ts", "fetch(u)") is True
    assert is_client_side_ts_context("web-extension/content.ts", "fetch(u)") is True
    assert is_client_side_ts_context("extension/index.ts", "fetch(u)") is True
    assert is_client_side_ts_context("src/components/Card.tsx", "fetch(u)") is True
    assert is_client_side_ts_context("src/components/Card.jsx", "fetch(u)") is True
    assert is_client_side_ts_context("src/client.ts", "chrome.runtime.sendMessage({}); fetch(u);") is True
    assert is_client_side_ts_context("src/client.ts", "browser.runtime.getURL('x'); fetch(u);") is True
    assert is_client_side_ts_context("src/client.ts", "window.location.href; fetch(u);") is True
    assert is_client_side_ts_context("src/client.ts", "document.body; fetch(u);") is True
    assert is_client_side_ts_context("src/client.ts", "const base = import.meta.env.VITE_API; fetch(u);") is True
    # Excluded server contexts
    assert is_client_side_ts_context("api/proxy.tsx", "window.location; fetch(u);") is False
    assert is_client_side_ts_context("server/proxy.ts", "fetch(u)") is False
    assert is_client_side_ts_context("backend/handler.ts", "fetch(u)") is False
    assert is_client_side_ts_context("routes/proxy.ts", "fetch(u)") is False
    assert is_client_side_ts_context("browser-extension/action.ts", "'use server';\nfetch(u);") is False

    assert has_local_fetch_shadow("function fetch(url) { return url; }") is True
    assert has_local_fetch_shadow("const fetch = createClient();") is True
    assert has_local_fetch_shadow('import { fetch } from "./http";') is True
    assert has_local_fetch_shadow('import fetch from "../net/fetch";') is True
    assert has_local_fetch_shadow("export async function run(u: string) { return fetch(u); }") is False

    assert is_hardcoded_loopback_ts('fetch("http://127.0.0.1:8080/health" + p)') is True
    assert is_hardcoded_loopback_ts("fetch(`http://localhost:${port}/api`)") is True
    assert is_hardcoded_loopback_ts('fetch("http://[::1]:9000/" + p)') is True
    assert is_hardcoded_loopback_ts('fetch("http://0.0.0.0:3000/" + p)') is True
    assert is_hardcoded_loopback_ts("fetch(req.body.url)") is False

    assert is_config_only_ts_url("process.env.API_URL") is True
    assert is_config_only_ts_url("import.meta.env.VITE_API_BASE") is True
    assert is_config_only_ts_url("config.baseUrl") is True
    assert is_config_only_ts_url("cfg.endpoint") is True
    assert is_config_only_ts_url("settings.host") is True
    assert is_config_only_ts_url("options.apiBase") is True
    assert is_config_only_ts_url("`${process.env.API_URL}/status`") is True
    assert is_config_only_ts_url("config.baseUrl + userPath") is False
    assert is_config_only_ts_url("req.body.url") is False

    assert is_hardcoded_loopback_go('"http://127.0.0.1:8080" + path') is True
    assert is_hardcoded_loopback_go('fmt.Sprintf("http://localhost:%d/ok", port)') is True
    assert is_hardcoded_loopback_go('"http://[::1]:8080/api"') is True
    assert is_hardcoded_loopback_go('r.URL.Query().Get("url")') is False

    assert is_docker_unix_socket_url('"http://docker" + path') is True
    assert is_docker_unix_socket_url('"http://unix/containers/json"') is True
    assert is_docker_unix_socket_url('"https://example.com" + path') is False

    assert is_config_only_go_url("cfg.BaseURL") is True
    assert is_config_only_go_url("c.cfg.APIEndpoint") is True
    assert is_config_only_go_url("config.ServiceHost") is True
    assert is_config_only_go_url('os.Getenv("UPSTREAM_URL")') is True
    assert is_config_only_go_url('r.URL.Query().Get("target")') is False


# ---------------- Scanner integration: false-positive suppressions ----------------


def test_python_fp_suppressions_pickle_inline_tuple_dict_allowlist_and_sqlglot():
    code = """
import pickle
from sqlglot import exp

RENDERED = "rendered_items"
DECLARED = "declared_items"

def round_trip(exc):
    return pickle.loads(pickle.dumps(exc))

def cleanup_inline_const_tuple(conn):
    for name in (RENDERED, DECLARED):
        conn.execute(f"DROP TABLE IF EXISTS {name}")

def list_items(cursor, sort_key):
    order_clause = {"new": "i.published DESC", "top": "i.score DESC"}[sort_key]
    cursor.execute(f"SELECT id FROM items ORDER BY {order_clause}")

def query_with_sqlglot(cursor, col, val):
    ident = exp.to_identifier(col, quoted=True).sql(dialect="postgres")
    lit = exp.Literal.string(val).sql(dialect="postgres")
    cursor.execute(f"SELECT {ident} FROM events WHERE kind = {lit}")
    cursor.execute(f"SELECT {exp.to_identifier(col, quoted=True).sql()} FROM events")

def query_with_django_quote_name(connection, ops, tbl, col):
    quoted_tbl = connection.ops.quote_name(tbl)
    quoted_col = ops.quote_name(col)
    with connection.cursor() as cursor:
        cursor.execute(f"SELECT {quoted_col} FROM {quoted_tbl}")
        cursor.execute(f"SELECT {ops.quote_name(col)} FROM {connection.ops.quote_name(tbl)}")
"""
    findings = _scan_py(code, filename="app/queries.py")
    assert [f for f in findings if f.cwe_id in ("CWE-502", "CWE-89")] == []


def test_ts_fp_suppressions_extension_shadow_loopback_and_config_severity():
    ext_code = """
export async function syncExtension(targetUrl: string) {
  return await fetch(targetUrl);
}
"""
    assert [f for f in _scan_ts(ext_code, filename="browser-extension/background.ts") if f.cwe_id == "CWE-918"] == []

    shadow_code = """
import { fetch } from "./custom-fetch";

export async function run(targetUrl: string) {
  return await fetch(targetUrl);
}
"""
    assert [f for f in _scan_ts(shadow_code, filename="server/client.ts") if f.cwe_id == "CWE-918"] == []

    loopback_code = """
export async function probe(path: string) {
  return await fetch("http://127.0.0.1:8080" + path);
}
"""
    assert [f for f in _scan_ts(loopback_code, filename="server/probe.ts") if f.cwe_id == "CWE-918"] == []

    cfg_code = """
export async function callService() {
  return await fetch(process.env.SERVICE_URL);
}
"""
    cfg_findings = [f for f in TSScanner().scan_code(cfg_code, file_path="server/svc.ts") if f.cwe_id == "CWE-918"]
    assert len(cfg_findings) == 1
    assert cfg_findings[0].severity == "LOW"


def test_go_fp_suppressions_loopback_docker_unix_and_config_severity():
    scanner = GoScanner()
    safe_go = """package client

import "net/http"

func calls(path string) {
    http.NewRequest("GET", "http://127.0.0.1:8080"+path, nil)
    http.NewRequest("GET", "http://docker"+path, nil)
    http.NewRequest("GET", "http://unix"+path, nil)
}
"""
    assert [f for f in scanner.scan_code(safe_go, "pkg/client.go") if f.cwe_id == "CWE-918"] == []

    cfg_go = """package client

import (
    "net/http"
    "os"
)

func cfgCalls(cfg any) {
    http.NewRequest("GET", cfg.BaseURL, nil)
    http.Get(os.Getenv("UPSTREAM_URL"))
}
"""
    cfg_findings = [f for f in scanner.scan_code(cfg_go, "pkg/cfg_client.go") if f.cwe_id == "CWE-918"]
    assert len(cfg_findings) == 2
    assert all(f.severity == "LOW" for f in cfg_findings)


def test_daily_radar_skips_non_prod_paths_in_top_k_selection():
    hits = [
        {
            "repo": {"full_name": "org/docs-only", "stargazers_count": 5000, "language": "Python"},
            "findings": [
                {
                    "file": "docs/examples/demo.py",
                    "line": 10,
                    "cwe": "CWE-89",
                    "severity": "CRITICAL",
                    "snippet": 'cursor.execute(f"SELECT * FROM t WHERE id={uid}")',
                }
            ],
        },
        {
            "repo": {"full_name": "org/real-app", "stargazers_count": 100, "language": "Python"},
            "findings": [
                {
                    "file": "alembic/versions/001.py",
                    "line": 5,
                    "cwe": "CWE-89",
                    "severity": "CRITICAL",
                    "snippet": 'cursor.execute(f"ALTER TABLE {x}")',
                },
                {
                    "file": "app/api/orders.py",
                    "line": 42,
                    "cwe": "CWE-89",
                    "severity": "CRITICAL",
                    "snippet": 'cursor.execute(f"SELECT * FROM orders WHERE id={uid}")',
                },
            ],
        },
    ]
    top = daily_radar.rank_and_select_top_k(hits, top_k=5)
    assert [item["repo"]["full_name"] for item in top] == ["org/real-app"]
    assert [f["file"] for f in top[0]["findings"]] == ["app/api/orders.py"]


# ---------------- True-positive guardrails (must STILL trigger) ----------------


def test_real_vulnerabilities_still_flagged_across_python_ts_and_go():
    py_code = """
import pickle

def bad(cursor, request, user_id):
    obj = pickle.loads(request.data)
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    return obj
"""
    py_cwes = {f.cwe_id for f in _scan_py(py_code, filename="app/api.py")}
    assert "CWE-502" in py_cwes
    assert "CWE-89" in py_cwes

    ts_code = """
export async function proxy(req: any) {
  return await fetch(req.body.url);
}
"""
    ts_ssrf = [f for f in TSScanner().scan_code(ts_code, file_path="server/proxy.ts") if f.cwe_id == "CWE-918"]
    assert len(ts_ssrf) == 1
    assert ts_ssrf[0].severity == "HIGH"

    go_code = """package api

import "net/http"

func proxy(w http.ResponseWriter, r *http.Request) {
    http.NewRequest("GET", r.URL.Query().Get("target"), nil)
}
"""
    go_ssrf = [f for f in GoScanner().scan_code(go_code, "internal/api/proxy.go") if f.cwe_id == "CWE-918"]
    assert len(go_ssrf) == 1
    assert go_ssrf[0].severity == "HIGH"
