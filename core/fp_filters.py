"""
Kavach AI — False-Positive Suppression & Severity-Calibration Filters

Deterministic helpers derived from Daily Radar triage to eliminate common
non-exploitable noise across Python, TypeScript/JS, and Go scanners while
preserving recall on genuine vulnerabilities.
"""

import ast
import re
from typing import Optional

NON_PROD_PATH_RE = re.compile(
    r"(?:^|[/\\])(?:"
    r"docs|documentation|examples|samples|competitions|benchmarks|"
    r"tests|__tests__|integration|integrationTests|e2e|(?:[a-zA-Z0-9._-]+-)?e2e-tests|"
    r"fixtures|mocks|demo|"
    r"cicd|ci|scripts|build-scripts|resources|build|migrations|"
    r"alembic[/\\]versions|\.claude[/\\]skills"
    r")(?:[/\\]|$)",
    re.IGNORECASE,
)


def is_non_prod_path(file_path: str) -> bool:
    """Return True if file_path lies under a non-production directory."""
    if not file_path:
        return False
    return bool(NON_PROD_PATH_RE.search(file_path.replace("\\", "/")))


# ---------------- Python AST False-Positive Helpers ----------------

_SERIALIZATION_FAMILIES = (
    frozenset({"pickle", "_pickle", "cPickle"}),
    frozenset({"dill"}),
    frozenset({"marshal"}),
)


def _serialization_family(mod_name: str) -> Optional[frozenset]:
    for fam in _SERIALIZATION_FAMILIES:
        if mod_name in fam:
            return fam
    return None


def is_self_pickling_call(call_node: ast.AST) -> bool:
    """Return True for in-memory round-trip calls like pickle.loads(pickle.dumps(exc))."""
    if not isinstance(call_node, ast.Call):
        return False
    if not (
        isinstance(call_node.func, ast.Attribute)
        and call_node.func.attr == "loads"
        and isinstance(call_node.func.value, ast.Name)
    ):
        return False
    outer_fam = _serialization_family(call_node.func.value.id)
    if outer_fam is None or not call_node.args:
        return False
    inner = call_node.args[0]
    if not (
        isinstance(inner, ast.Call)
        and isinstance(inner.func, ast.Attribute)
        and inner.func.attr == "dumps"
        and isinstance(inner.func.value, ast.Name)
    ):
        return False
    return inner.func.value.id in outer_fam


def _dict_values_are_const_strings(dict_node: ast.Dict) -> bool:
    if not dict_node.values:
        return False
    return all(
        isinstance(v, ast.Constant) and isinstance(v.value, str)
        for v in dict_node.values
    )


def is_constant_dict_allowlist(expr: ast.AST) -> bool:
    """
    Return True for a dict subscript or .get() call whose values (and default,
    if provided) are all constant strings, e.g. {"new": "i.published DESC"}[sort_key].
    """
    if isinstance(expr, ast.Subscript) and isinstance(expr.value, ast.Dict):
        return _dict_values_are_const_strings(expr.value)
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr == "get"
        and isinstance(expr.func.value, ast.Dict)
    ):
        if not _dict_values_are_const_strings(expr.func.value):
            return False
        default_node: Optional[ast.AST] = None
        if len(expr.args) >= 2:
            default_node = expr.args[1]
        else:
            for kw in expr.keywords:
                if kw.arg == "default":
                    default_node = kw.value
                    break
        if default_node is not None:
            return isinstance(default_node, ast.Constant) and (
                default_node.value is None or isinstance(default_node.value, str)
            )
        return True
    return False


def _dotted_name(node: ast.AST) -> str:
    parts = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


_SQL_IDENT_HELPER_NAMES = frozenset({
    "qualified_name",
    "quoted_identifier",
    "quote_ident",
    "quoted_name",
})


def _is_sqlglot_safe_builder(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    dotted = _dotted_name(node.func)
    if dotted in ("exp.to_identifier", "to_identifier", "sqlglot.exp.to_identifier"):
        has_quoted_true = any(
            kw.arg == "quoted" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in node.keywords
        )
        if not has_quoted_true and len(node.args) >= 2:
            has_quoted_true = isinstance(node.args[1], ast.Constant) and node.args[1].value is True
        return has_quoted_true
    if dotted in (
        "exp.Literal.string",
        "exp.Literal.number",
        "Literal.string",
        "Literal.number",
        "sqlglot.exp.Literal.string",
        "sqlglot.exp.Literal.number",
    ):
        return True
    return False


SQL_SANITIZERS = frozenset({
    "psycopg2.sql.Identifier",
    "psycopg.sql.Identifier",
    "sql.Identifier",
    "sqlalchemy.sql.quoted_name",
    "connection.ops.quote_name",
    "ops.quote_name",
})


def is_sql_sanitizer_call(node: ast.AST) -> bool:
    """
    Return True for known SQL identifier/literal sanitizer builders such as
    sqlglot exp.to_identifier(..., quoted=True)/.sql(), exp.Literal.string/number,
    qualified_name, quoted_identifier, quote_ident, psycopg(2).sql.Identifier,
    sqlalchemy.sql.quoted_name, and Django connection.ops.quote_name / ops.quote_name.
    """
    if not isinstance(node, ast.Call):
        return False

    # Direct sqlglot builder: exp.to_identifier(..., quoted=True) / exp.Literal.string(...) / .number(...)
    if _is_sqlglot_safe_builder(node):
        return True

    # Chained .sql(...) on a safe sqlglot builder: exp.to_identifier(x, quoted=True).sql(...)
    if (
        isinstance(node.func, ast.Attribute)
        and node.func.attr == "sql"
        and _is_sqlglot_safe_builder(node.func.value)
    ):
        return True

    dotted = _dotted_name(node.func)
    fn_name = node.func.id if isinstance(node.func, ast.Name) else (
        node.func.attr if isinstance(node.func, ast.Attribute) else ""
    )

    if fn_name in _SQL_IDENT_HELPER_NAMES:
        return True
    if dotted in SQL_SANITIZERS:
        return True
    return False


# ---------------- TypeScript / JavaScript SSRF Helpers ----------------

_TS_SERVER_PATH_RE = re.compile(r"(?:^|/)(?:api|server|backend|routes)/", re.IGNORECASE)
_TS_EXTENSION_PATH_RE = re.compile(
    r"(?:^|/)(?:browser-extension|chrome-extension|web-extension|extension)/",
    re.IGNORECASE,
)
_TS_USE_SERVER_RE = re.compile(r"""^\s*["']use server["']\s*;?\s*(?://.*)?$""", re.MULTILINE)
_TS_CLIENT_GLOBAL_RE = re.compile(
    r"""\b(?:chrome\.runtime|browser\.runtime|window\.|document\.|import\.meta\.env)\b"""
)
_TS_FETCH_LOCAL_DECL_RE = re.compile(
    r"""(?:^|[;\n{])\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+fetch\s*\(|\b(?:const|let|var)\s+fetch\s*="""
)
_TS_FETCH_REL_IMPORT_RE = re.compile(
    r"""\bimport\s+(?!type\b)(?:\{[^}]*\bfetch\b[^}]*\}|fetch\b|\*\s+as\s+fetch\b)\s+from\s+["']\.\.?/"""
)
_TS_LOOPBACK_LITERAL_RE = re.compile(
    r"""["'`][^"'`\n]*(?:127\.0\.0\.1|(?<![A-Za-z0-9_])localhost(?![A-Za-z0-9_])|::1|0\.0\.0\.0)[^"'`\n]*["'`]"""
)
_TS_CONFIG_URL_ATOM = (
    r"(?:process\.env\.[A-Za-z_][A-Za-z0-9_]*|"
    r"import\.meta\.env\.[A-Za-z_][A-Za-z0-9_]*|"
    r"(?:this\.)?(?:cfg|config|settings|options)\.(?:url|baseUrl|endpoint|host|apiBase))"
)
_TS_CONFIG_URL_RE = re.compile(
    rf"""^\s*(?:{_TS_CONFIG_URL_ATOM}(?:\.trim\(\))?(?:\s*\+\s*["'][^"'`\n]*["'])?|`\$\{{{_TS_CONFIG_URL_ATOM}(?:\.trim\(\))?\}}(?:/[^$`{{}}]*)?`)\s*$"""
)


def is_client_side_ts_context(file_path: str, source_code: str) -> bool:
    """
    Return True for browser extensions, .jsx/.tsx, or client-global files,
    unless the path is under api/server/backend/routes or the file has 'use server'.
    """
    fp = (file_path or "").replace("\\", "/").lower()
    if _TS_SERVER_PATH_RE.search(fp):
        return False
    if _TS_USE_SERVER_RE.search(source_code or ""):
        return False
    if _TS_EXTENSION_PATH_RE.search(fp):
        return True
    if fp.endswith((".jsx", ".tsx")):
        return True
    if _TS_CLIENT_GLOBAL_RE.search(source_code or ""):
        return True
    return False


def has_local_fetch_shadow(source_code: str) -> bool:
    """Return True if fetch is declared locally or imported from a relative path."""
    code = source_code or ""
    return bool(_TS_FETCH_LOCAL_DECL_RE.search(code) or _TS_FETCH_REL_IMPORT_RE.search(code))


def is_hardcoded_loopback_ts(line: str) -> bool:
    """Return True if line references a hardcoded loopback host literal."""
    return bool(_TS_LOOPBACK_LITERAL_RE.search(line or ""))


def is_config_only_ts_url(arg: str) -> bool:
    """Return True if arg is purely env/config-derived (no untrusted concatenation)."""
    return bool(_TS_CONFIG_URL_RE.match((arg or "").strip()))


# ---------------- Go SSRF Helpers ----------------

_GO_LOOPBACK_LITERAL_RE = re.compile(
    r"""["'`][^"'`\n]*(?:127\.0\.0\.1|(?<![A-Za-z0-9_])localhost(?![A-Za-z0-9_])|\[::1\])[^"'`\n]*["'`]"""
)
_GO_DOCKER_UNIX_URL_RE = re.compile(
    r"""["'`]http://(?:docker|unix)(?:/[^"'`\n]*)?["'`]"""
)
_GO_CONFIG_URL_ATOM = (
    r"(?:(?:c\.cfg|cfg|config)\.[A-Za-z_][A-Za-z0-9_.]*(?:URL|Url|url|Endpoint|Host|Base|Addr|URI|Uri)[A-Za-z0-9_]*|"
    r"os\.Getenv\s*\([^)]+\))"
)
_GO_CONFIG_URL_RE = re.compile(
    rf"""^\s*{_GO_CONFIG_URL_ATOM}(?:\s*\+\s*["'`][^"'`\n]*["'`])?\s*$"""
)


def is_hardcoded_loopback_go(arg: str) -> bool:
    """Return True if Go URL arg targets hardcoded 127.0.0.1, localhost, or [::1]."""
    return bool(_GO_LOOPBACK_LITERAL_RE.search(arg or ""))


def is_docker_unix_socket_url(arg: str) -> bool:
    """Return True if Go URL arg uses a Docker/Unix socket pseudo-host URL."""
    return bool(_GO_DOCKER_UNIX_URL_RE.search(arg or ""))


def is_config_only_go_url(arg: str) -> bool:
    """Return True if Go URL arg is sourced only from cfg/c.cfg/config URL fields or os.Getenv."""
    return bool(_GO_CONFIG_URL_RE.match((arg or "").strip()))
