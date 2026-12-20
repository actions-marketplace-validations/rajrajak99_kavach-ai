import pytest
from core.surgical_analyzer import SurgicalAnalyzer
from core.diff_parser import DiffParser
from core.project_scanner import ProjectASTScanner
from core.sca_scanner import SCAScanner
from core.billing import BillingManager

@pytest.fixture
def parser():
    return DiffParser()

@pytest.fixture
def analyzer():
    return SurgicalAnalyzer()

# ----------------- 1. CROSS-FILE AST TAINT TESTS -----------------
def test_cross_file_sql_taint():
    scanner = ProjectASTScanner()
    file_contents = {
        "routes/user.py": (
            "from services.query_service import search_users\n\n"
            "def handle_search(request):\n"
            "    user_query = request.args.get('search')\n"
            "    return search_users(user_query)\n"
        ),
        "services/query_service.py": (
            "import sqlite3\n\n"
            "def search_users(query_str):\n"
            "    conn = sqlite3.connect('app.db')\n"
            "    cursor = conn.cursor()\n"
            "    cursor.execute(query_str)\n"
            "    return cursor.fetchall()\n"
        )
    }

    res = scanner.analyze_file_bundle(file_contents, project_name="test_proj")
    cf_findings = res["cross_file_findings"]
    assert len(cf_findings) >= 1
    f = cf_findings[0]
    assert f.cwe_id == "CWE-89"
    assert "routes/user.py" in f.source_file
    assert "services/query_service.py" in f.sink_file
    assert f.sink_function == "search_users"

def test_cross_file_command_injection_taint():
    scanner = ProjectASTScanner()
    file_contents = {
        "api/handler.py": (
            "from utils.runner import run_system_diagnostic\n\n"
            "def on_ping(req):\n"
            "    target = req.POST.get('host')\n"
            "    run_system_diagnostic(target)\n"
        ),
        "utils/runner.py": (
            "import os\n\n"
            "def run_system_diagnostic(target_host):\n"
            "    os.system(f'ping -c 1 {target_host}')\n"
        )
    }

    res = scanner.analyze_file_bundle(file_contents, project_name="test_proj")
    cf_findings = res["cross_file_findings"]
    assert len(cf_findings) >= 1
    f = cf_findings[0]
    assert f.cwe_id == "CWE-78"


def test_cross_file_multi_hop_python_taint():
    scanner = ProjectASTScanner()
    file_contents = {
        "routes/user.py": (
            "from services.auth import verify_user\n\n"
            "async def get_profile(request):\n"
            "    username = request.query_params.get('user')\n"
            "    return verify_user(username)\n"
        ),
        "services/auth.py": (
            "from db.repo import find_user\n\n"
            "def verify_user(uname):\n"
            "    return find_user(uname)\n"
        ),
        "db/repo.py": (
            "import sqlite3\n\n"
            "def find_user(account_name):\n"
            "    cursor = sqlite3.connect('app.db').cursor()\n"
            "    cursor.execute(f\"SELECT * FROM users WHERE name = '{account_name}'\")\n"
            "    return cursor.fetchall()\n"
        ),
    }

    res = scanner.analyze_file_bundle(file_contents, project_name="multi_hop_proj")
    cf = res["cross_file_findings"]
    assert len(cf) == 1
    assert cf[0].cwe_id == "CWE-89"
    assert cf[0].source_file == "routes/user.py"
    assert cf[0].sink_file == "db/repo.py"
    assert cf[0].sink_function == "find_user"


def test_cross_file_js_ts_taint():
    scanner = ProjectASTScanner()
    file_contents = {
        "routes/users.ts": (
            "import { queryUserByEmail } from '../db/users';\n"
            "export async function handler(req: any) {\n"
            "  const email = req.body.email;\n"
            "  return queryUserByEmail(email);\n"
            "}\n"
        ),
        "db/users.ts": (
            "export async function queryUserByEmail(userEmail: string) {\n"
            "  return db.query(`SELECT * FROM users WHERE email = '${userEmail}'`);\n"
            "}\n"
        ),
    }
    res = scanner.analyze_file_bundle(file_contents, project_name="ts_proj")
    cf = res["cross_file_findings"]
    assert len(cf) >= 1
    assert cf[0].cwe_id == "CWE-89"
    assert cf[0].source_file == "routes/users.ts"
    assert cf[0].sink_file == "db/users.ts"


def test_cross_file_go_multi_hop_sqli_and_ssrf():
    scanner = ProjectASTScanner()
    file_contents = {
        "handlers/user.go": (
            'package handlers\n'
            'import (\n'
            '    "github.com/gin-gonic/gin"\n'
            '    "myapp/services"\n'
            ')\n'
            'func GetUserHandler(c *gin.Context) {\n'
            '    userID := c.Query("id")\n'
            '    services.FetchUserProfile(db, userID)\n'
            '}\n'
        ),
        "services/user_service.go": (
            'package services\n'
            'import "myapp/repo"\n'
            'func FetchUserProfile(db *sql.DB, id string) {\n'
            '    repo.QueryUserByID(db, id)\n'
            '}\n'
        ),
        "repo/user_repo.go": (
            'package repo\n'
            'import "fmt"\n'
            'func QueryUserByID(db *sql.DB, uid string) {\n'
            '    db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", uid))\n'
            '}\n'
        ),
        "handlers/proxy.go": (
            'package handlers\n'
            'import (\n'
            '    "net/http"\n'
            '    "myapp/clients"\n'
            ')\n'
            'func ProxyWebhook(w http.ResponseWriter, r *http.Request) {\n'
            '    targetURL := r.URL.Query().Get("url")\n'
            '    clients.FetchRemote(targetURL)\n'
            '}\n'
        ),
        "clients/fetcher.go": (
            'package clients\n'
            'import "net/http"\n'
            'func FetchRemote(endpoint string) {\n'
            '    http.Get(endpoint)\n'
            '}\n'
        ),
    }
    res = scanner.analyze_file_bundle(file_contents, project_name="go_multi_hop")
    cf = res["cross_file_findings"]
    cwes = {f.cwe_id for f in cf}
    assert "CWE-89" in cwes
    assert "CWE-918" in cwes
    sqli = next(f for f in cf if f.cwe_id == "CWE-89")
    assert sqli.source_file == "handlers/user.go"
    assert sqli.sink_file == "repo/user_repo.go"
    assert sqli.sink_function == "QueryUserByID"


def test_cross_file_go_safe_sanitized_no_false_positives():
    scanner = ProjectASTScanner()
    file_contents = {
        "handlers/safe.go": (
            'package handlers\n'
            'import (\n'
            '    "strconv"\n'
            '    "myapp/repo"\n'
            ')\n'
            'const DefaultQuery = "42"\n'
            'func SafeUserHandler(rawID string) {\n'
            '    cleanID, _ := strconv.Atoi(rawID)\n'
            '    repo.QueryUserByID(db, cleanID)\n'
            '    repo.QueryUserByID(db, "100")\n'
            '    repo.QueryUserByID(db, DefaultQuery)\n'
            '}\n'
        ),
        "repo/user_repo.go": (
            'package repo\n'
            'import "fmt"\n'
            'func QueryUserByID(db *sql.DB, uid string) {\n'
            '    db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", uid))\n'
            '}\n'
        ),
    }
    res = scanner.analyze_file_bundle(file_contents, project_name="go_safe")
    assert res["cross_file_findings"] == []


def test_cross_file_js_ts_namespace_and_arrow_multi_hop():
    scanner = ProjectASTScanner()
    file_contents = {
        "app/api/proxy/route.ts": (
            "import * as svc from '../../../lib/service';\n"
            "export async function GET(req: any) {\n"
            "  const target = req.nextUrl.searchParams.get('url');\n"
            "  return svc.proxyRequest(target);\n"
            "}\n"
        ),
        "lib/service.ts": (
            "import { callUpstream } from './http';\n"
            "export const proxyRequest = async (url: string) => {\n"
            "  return callUpstream(url);\n"
            "};\n"
        ),
        "lib/http.ts": (
            "export const callUpstream = async (endpoint: string) => {\n"
            "  return fetch(endpoint);\n"
            "};\n"
        ),
    }
    res = scanner.analyze_file_bundle(file_contents, project_name="ts_namespace_multi_hop")
    cf = res["cross_file_findings"]
    assert len(cf) == 1
    assert cf[0].cwe_id == "CWE-918"
    assert cf[0].source_file == "app/api/proxy/route.ts"
    assert cf[0].sink_file == "lib/http.ts"
    assert cf[0].sink_function == "callUpstream"


def test_cross_file_js_ts_no_false_positives_on_regex_exec_write_data_or_relative_fetch():
    scanner = ProjectASTScanner()
    file_contents = {
        "components/Widget.tsx": (
            "import { getVariable } from '../utils/vars';\n"
            "import { writeLogs } from '../utils/logger';\n"
            "import { useLiveQuotes } from '../hooks/quotes';\n"
            "export function Widget(prompt: string, payload: any, sym: string) {\n"
            "  const v = getVariable(prompt);\n"
            "  writeLogs('app.json', payload);\n"
            "  return useLiveQuotes(sym);\n"
            "}\n"
        ),
        "utils/vars.ts": (
            "export function getVariable(text: string) {\n"
            "  const re = /\\{(\\w+)\\}/g;\n"
            "  return re.exec(text);\n"
            "}\n"
        ),
        "utils/logger.ts": (
            "import fs from 'fs';\n"
            "export function writeLogs(name: string, data: any) {\n"
            "  const logPath = `/tmp/${name}`;\n"
            "  fs.writeFileSync(logPath, JSON.stringify(data));\n"
            "}\n"
        ),
        "hooks/quotes.ts": (
            "export async function useLiveQuotes(symbol: string) {\n"
            "  return fetch(`/api/quotes?s=${encodeURIComponent(symbol)}`);\n"
            "}\n"
        ),
    }
    res = scanner.analyze_file_bundle(file_contents, project_name="ts_fp_guard")
    assert res["cross_file_findings"] == []

# ----------------- 2. ENTERPRISE FRAMEWORK RULES TESTS -----------------
def test_rule_yaml_unsafe_load(parser, analyzer):
    code = "import yaml\ndata = yaml.load(raw_config)"
    diff = parser.parse_raw_snippet("config.py", code)
    res = analyzer.generate_pull_request_review([diff])
    findings = [f for f in res['findings'] if f.cwe_id == "CWE-502"]
    assert len(findings) == 1
    assert "yaml.safe_load" in findings[0].fixed_code

def test_rule_pickle_loads(parser, analyzer):
    code = "import pickle\nobj = pickle.loads(untrusted_stream)"
    diff = parser.parse_raw_snippet("handler.py", code)
    res = analyzer.generate_pull_request_review([diff])
    findings = [f for f in res['findings'] if f.cwe_id == "CWE-502"]
    assert len(findings) == 1

def test_rule_jwt_unverified_decode(parser, analyzer):
    code = "import jwt\npayload = jwt.decode(token, verify=False)"
    diff = parser.parse_raw_snippet("auth.py", code)
    res = analyzer.generate_pull_request_review([diff])
    findings = [f for f in res['findings'] if f.cwe_id == "CWE-347"]
    assert len(findings) == 1

def test_rule_flask_template_injection(parser, analyzer):
    code = "from flask import render_template_string\nhtml = render_template_string(user_tpl)"
    diff = parser.parse_raw_snippet("view.py", code)
    res = analyzer.generate_pull_request_review([diff])
    findings = [f for f in res['findings'] if f.cwe_id == "CWE-1336"]
    assert len(findings) == 1

def test_rule_orm_text_sqli(parser, analyzer):
    code = "from sqlalchemy import text\nres = db.session.execute(text(f'SELECT * FROM users WHERE id = {uid}'))"
    diff = parser.parse_raw_snippet("repo.py", code)
    res = analyzer.generate_pull_request_review([diff])
    findings = [f for f in res['findings'] if f.cwe_id == "CWE-89"]
    assert len(findings) >= 1
    assert any(f.category == "Raw SQL Injection in ORM text()/raw()" for f in findings)

def test_rule_subprocess_shell_true(parser, analyzer):
    code = "import subprocess\nsubprocess.run(user_cmd, shell=True)"
    diff = parser.parse_raw_snippet("exec.py", code)
    res = analyzer.generate_pull_request_review([diff])
    findings = [f for f in res['findings'] if f.cwe_id == "CWE-78"]
    assert len(findings) >= 1
    assert any(f.category == "Remote Command Injection via subprocess(shell=True)" for f in findings)

def test_rule_react_dangerously_set_html(parser, analyzer):
    code = "const el = <div dangerouslySetInnerHTML={{ __html: user_comment }} />;"
    diff = parser.parse_raw_snippet("Component.jsx", code)
    res = analyzer.generate_pull_request_review([diff])
    findings = [f for f in res['findings'] if f.cwe_id == "CWE-79"]
    assert len(findings) == 1

def test_rule_frontend_secret_leak(parser, analyzer):
    code = "const apiKey = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;"
    diff = parser.parse_raw_snippet("api.js", code)
    res = analyzer.generate_pull_request_review([diff])
    findings = [f for f in res['findings'] if f.cwe_id == "CWE-798"]
    assert len(findings) == 1

# ----------------- 3. SCA & AST REACHABILITY TESTS -----------------
def test_sca_reachability_classification():
    sca = SCAScanner()
    manifests = {
        "requirements.txt": (
            "requests==2.28.0\n"   # Vulnerable below 2.31.0
            "pyyaml==5.3.1\n"      # Vulnerable below 5.4.0
        )
    }
    # requests is imported in app.py, but pyyaml is NEVER imported
    codes = {
        "app.py": "import requests\nresp = requests.get('https://api.github.com')"
    }

    findings = sca.scan_dependencies_and_reachability(manifests, codes)
    assert len(findings) == 2

    requests_finding = next(f for f in findings if f.package_name == "requests")
    assert requests_finding.is_reachable is True
    assert "REACHABLE IN AST" in requests_finding.reachability_status
    assert "app.py" in requests_finding.imported_files

    yaml_finding = next(f for f in findings if f.package_name == "pyyaml")
    assert yaml_finding.is_reachable is False
    assert "UNREACHABLE" in yaml_finding.reachability_status
    assert len(yaml_finding.imported_files) == 0

# ----------------- 4. BILLING & MoR PIPELINE TESTS -----------------
def test_billing_redirect_activation():
    # Successful payment callback with valid payment_id
    query_params = {
        "status": "success",
        "payment_id": "dodo_test_ord_987654",
        "tier": "DEVELOPER_PRO"
    }
    res = BillingManager.inspect_and_activate_redirect(query_params)
    assert res is not None
    assert res["activated"] is True
    assert res["tier"] == "DEVELOPER_PRO"
    assert res["license_key"].startswith("KAVACH-PRO-")

    # Negative test 1: Failed / canceled payment must be rejected
    assert BillingManager.inspect_and_activate_redirect({"status": "failed", "payment_id": "ord_12345"}) is None
    assert BillingManager.inspect_and_activate_redirect({"status": "cancelled", "payment_id": "ord_12345"}) is None

    # Negative test 2: Missing or blank payment_id must fail closed
    assert BillingManager.inspect_and_activate_redirect({"status": "success", "payment_id": ""}) is None
    assert BillingManager.inspect_and_activate_redirect({"status": "success"}) is None

    # Negative test 3: Unrecognized tier must fail closed
    assert BillingManager.inspect_and_activate_redirect({"status": "success", "payment_id": "ord_12345", "tier": "HACK_GOD_TIER"}) is None

def test_billing_invoice_mailto_generation():
    url = BillingManager.get_invoice_request_url("Team Enterprise", "annual")
    assert url.startswith(f"mailto:{BillingManager.FOUNDER_BILLING_EMAIL}?")
    assert "Team+Enterprise" in url or "Team%20Enterprise" in url

def test_billing_invoice_gmail_web_generation():
    import urllib.parse
    url = BillingManager.get_gmail_invoice_url("Global Enterprise & Compliance", "Annual ($4,990/yr)")
    assert url.startswith("https://mail.google.com/mail/?view=cm&fs=1")
    encoded_email = urllib.parse.quote(BillingManager.FOUNDER_BILLING_EMAIL)
    assert f"to={encoded_email}" in url or f"to={BillingManager.FOUNDER_BILLING_EMAIL}" in url
    assert "Global+Enterprise" in url or "Global%20Enterprise" in url

# ----------------- 5. SOC 2 COMPLIANCE REPORT GENERATOR TESTS -----------------
def test_soc2_compliance_report_generation(analyzer, parser):
    from app import generate_soc2_compliance_report

    # 1. Clean snippet test
    clean_code = "def add(a, b):\n    return a + b\n"
    diff_clean = [parser.parse_raw_snippet("math.py", clean_code)]
    res_clean = analyzer.generate_pull_request_review(diff_clean)
    report_clean = generate_soc2_compliance_report(clean_code, res_clean)
    assert "# 🛡️ KAVACH AI — SOC 2 TYPE II" in report_clean
    assert "COMPLIANT" in report_clean
    assert "Audit Digest Hash" in report_clean

    # 2. Vulnerable snippet test (SQLi)
    vuln_code = (
        "import sqlite3\n"
        "def find_user(username):\n"
        "    conn = sqlite3.connect('db.sqlite')\n"
        "    c = conn.cursor()\n"
        "    c.execute(f'SELECT * FROM users WHERE name = {username}')\n"
        "    return c.fetchall()\n"
    )
    diff_vuln = [parser.parse_raw_snippet("db.py", vuln_code)]
    res_vuln = analyzer.generate_pull_request_review(diff_vuln)
    report_vuln = generate_soc2_compliance_report(vuln_code, res_vuln)
    assert "# 🛡️ KAVACH AI — SOC 2 TYPE II" in report_vuln
    assert "CWE-89" in report_vuln
    assert "NON-COMPLIANT" in report_vuln
