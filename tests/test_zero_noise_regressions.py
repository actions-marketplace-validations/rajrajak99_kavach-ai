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


