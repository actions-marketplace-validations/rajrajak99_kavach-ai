"""
Kavach AI — High-Speed Go AST & Taint Security Scanner
Detects SQL Injection (CWE-89), OS Command Injection (CWE-78),
Path Traversal (CWE-22), Open Redirect (CWE-601), SSRF (CWE-918),
XSS (CWE-79), Weak Crypto/Hash/Random (CWE-327/328/330),
Insecure Cookie (CWE-614), LDAP Injection (CWE-90), and Hardcoded Secrets (CWE-798).
"""

import re
from typing import List, Set
from dataclasses import dataclass

from core.remediation import synthesize_secret_replacement, synthesize_go_sqli_fix
from core.fp_filters import (
    is_hardcoded_loopback_go,
    is_docker_unix_socket_url,
    is_config_only_go_url,
)


@dataclass
class GoFinding:
    severity: str
    category: str
    file_path: str
    line_number: int
    cwe_id: str
    explanation: str
    vulnerable_snippet: str
    remediation_patch: str


_DANGEROUS_CHARS = ("'", '"', ";", "--", "/*", "&", "`", "$(", "${", "\n", "\r", "\x00")


def _is_safe_pattern(pat: str) -> bool:
    return not any(c in pat for c in _DANGEROUS_CHARS)


def extract_go_sanitized_vars(code: str) -> Set[str]:
    """
    Extract Go variables protected by numeric conversions, regex allowlists,
    map/switch allowlists, filepath.Base, html.EscapeString, or ldap.EscapeFilter.
    """
    sanitized: Set[str] = set()
    lines = code.splitlines()

    # 1. Numeric conversions: x, err := strconv.Atoi(y) / ParseInt / ParseFloat
    for m in re.finditer(
        r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:,\s*[a-zA-Z_][a-zA-Z0-9_]*)?\s*:?=\s*strconv\.(?:Atoi|ParseInt|ParseUint|ParseFloat)\s*\(",
        code,
    ):
        sanitized.add(m.group(1))

    # 2. Direct sanitizer calls: filepath.Base, html.EscapeString, template.HTMLEscapeString, ldap.EscapeFilter
    for m in re.finditer(
        r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*:?=\s*[^\n]*(?:filepath\.Base|path\.Base|html\.EscapeString|template\.HTMLEscapeString|ldap\.EscapeFilter)\s*\(",
        code,
    ):
        sanitized.add(m.group(1))

    # Track url.Parse(data) sources and regexp.MustCompile(...) vars
    url_parse_sources = {}
    for m in re.finditer(
        r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:,\s*[a-zA-Z_][a-zA-Z0-9_]*)?\s*:?=\s*url\.Parse\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\)",
        code,
    ):
        url_parse_sources[m.group(1)] = m.group(2)

    safe_regex_vars: Set[str] = set()
    for m in re.finditer(
        r'\b([a-zA-Z_][a-zA-Z0-9_]*)\s*:?=\s*regexp\.MustCompile\s*\(\s*[`"]([^`"]+)[`"]\s*\)',
        code,
    ):
        if _is_safe_pattern(m.group(2)):
            safe_regex_vars.add(m.group(1))

    # 3. Guard blocks with early return
    for idx, line in enumerate(lines):
        window = " ".join(lines[idx : min(len(lines), idx + 5)])
        if "return" not in window:
            continue

        # if !regexp.MustCompile("...").MatchString(data) { ... return }
        m_re = re.search(
            r'!\s*regexp\.MustCompile\s*\(\s*[`"]([^`"]+)[`"]\s*\)\.MatchString\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)(?:\.Hostname\(\))?\s*\)',
            window,
        )
        if m_re and _is_safe_pattern(m_re.group(1)):
            v = m_re.group(2)
            sanitized.add(v)
            if v in url_parse_sources:
                sanitized.add(url_parse_sources[v])

        # if !validPattern.MatchString(data) { ... return }
        m_re_var = re.search(
            r"!\s*([a-zA-Z_][a-zA-Z0-9_]*)\.MatchString\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)(?:\.Hostname\(\))?\s*\)",
            window,
        )
        if m_re_var and m_re_var.group(1) in safe_regex_vars:
            v = m_re_var.group(2)
            sanitized.add(v)
            if v in url_parse_sources:
                sanitized.add(url_parse_sources[v])

        # if !allowed[data] { ... return }
        m_map = re.search(
            r"!\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\[\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\]",
            window,
        )
        if m_map:
            sanitized.add(m_map.group(1))

        # !strings.HasPrefix(cleaned, base)
        m_pref = re.search(
            r"!\s*strings\.HasPrefix\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*,",
            window,
        )
        if m_pref:
            sanitized.add(m_pref.group(1))

    # 4. Propagate variable aliases and template.Execute(&buf, sanitizedVar) (2 passes)
    for _ in range(3):
        for m in re.finditer(
            r'\b([a-zA-Z_][a-zA-Z0-9_]*)\s*:?=\s*(?:"[^"]*"\s*\+\s*)?([a-zA-Z_][a-zA-Z0-9_]*)\b',
            code,
        ):
            if m.group(2) in sanitized:
                sanitized.add(m.group(1))
        for m in re.finditer(
            r"\.Execute\s*\(\s*&\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*,\s*(?:template\.HTML\s*\(\s*)?([a-zA-Z_][a-zA-Z0-9_]*)",
            code,
        ):
            if m.group(2) in sanitized:
                sanitized.add(m.group(1))
        for m in re.finditer(
            r"\bmdhtml\.New\(\)\.Render\s*\(\s*&\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*,",
            code,
        ):
            sanitized.add(m.group(1))
        for m in re.finditer(
            r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*:?=\s*([a-zA-Z_][a-zA-Z0-9_]*)\.String\(\)",
            code,
        ):
            if m.group(2) in sanitized:
                sanitized.add(m.group(1))

    return sanitized


_SAFE_GO_TABLE_FIELD_RE = re.compile(
    r"^[a-zA-Z_][a-zA-Z0-9_]*\.(?:(?:cfg|config|opts|options)\.)?(?:tables|tableNames|schema)\.[a-zA-Z_][a-zA-Z0-9_]*$"
)
_SAFE_GO_TABLE_HELPER_RE = re.compile(
    r"^(?:[a-zA-Z_][a-zA-Z0-9_]*\.)?(?:quoted[A-Z][a-zA-Z0-9_]*|quote[A-Z][a-zA-Z0-9_]*|managedTables?|tableNames?)\s*\((.*)\)$"
)
_GO_TAINTED_ARG_RE = re.compile(
    r"\b(?:r\.URL\.Query|r\.FormValue|r\.PostFormValue|c\.Query|c\.Param|c\.PostForm|userInput|req\.)"
)


def _split_top_level_args(arg_str: str) -> List[str]:
    args: List[str] = []
    cur: List[str] = []
    depth = 0
    in_quote = ""
    i = 0
    while i < len(arg_str):
        ch = arg_str[i]
        if in_quote:
            cur.append(ch)
            if ch == "\\" and in_quote != "`" and i + 1 < len(arg_str):
                i += 1
                cur.append(arg_str[i])
            elif ch == in_quote:
                in_quote = ""
        elif ch in ('"', "'", "`"):
            in_quote = ch
            cur.append(ch)
        elif ch in ("(", "[", "{"):
            depth += 1
            cur.append(ch)
        elif ch in (")", "]", "}"):
            if depth > 0:
                depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        args.append(tail)
    return args


def _extract_balanced_call(text: str, start_idx: int) -> str:
    """Extract a full balanced call expression starting from text[start_idx:]."""
    open_idx = text.find("(", start_idx)
    if open_idx == -1:
        return text[start_idx:]
    depth = 0
    in_quote = ""
    i = open_idx
    while i < len(text):
        ch = text[i]
        if in_quote:
            if ch == "\\" and in_quote != "`" and i + 1 < len(text):
                i += 2
                continue
            if ch == in_quote:
                in_quote = ""
        elif ch in ('"', "'", "`"):
            in_quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[start_idx : i + 1]
        i += 1
    return text[start_idx:]


def _is_safe_go_sql_ident_expr(expr: str, safe_ident_vars: Set[str]) -> bool:
    e = expr.strip()
    if not e:
        return False
    if e in safe_ident_vars:
        return True
    if _SAFE_GO_TABLE_FIELD_RE.match(e):
        return True
    m_helper = _SAFE_GO_TABLE_HELPER_RE.match(e)
    if m_helper and not _GO_TAINTED_ARG_RE.search(m_helper.group(1)):
        return True
    return False


def _extract_safe_go_table_vars(code: str) -> Set[str]:
    safe_vars: Set[str] = set()
    for _ in range(2):
        for m in re.finditer(
            r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*:?=\s*([^\n;]+)",
            code,
        ):
            lhs = m.group(1)
            rhs = m.group(2).strip()
            if _is_safe_go_sql_ident_expr(rhs, safe_vars):
                safe_vars.add(lhs)
    return safe_vars


def _is_safe_go_internal_table_sql(full_call: str, safe_ident_vars: Set[str]) -> bool:
    """
    Return True for Go VACUUM / CREATE TABLE / SELECT statements whose only
    interpolated identifier(s) come from internal helpers like
    quotedManagedTables(...) or internal struct config fields like s.tables.state.
    """
    if not re.search(r"(?i)\b(?:VACUUM|CREATE\s+TABLE|SELECT)\b", full_call):
        return False

    # Case 1: fmt.Sprintf(formatStr, args...)
    m_sp = re.search(r"\bfmt\.Sprintf\s*\(", full_call)
    if m_sp:
        sp_call = _extract_balanced_call(full_call, m_sp.start())
        inner = sp_call[sp_call.find("(") + 1 : -1]
        parts = _split_top_level_args(inner)
        if len(parts) < 2:
            return False
        fmt_str = parts[0]
        # Never allow quoted string value interpolation like WHERE name = '%s'
        if re.search(r"'\s*%[a-zA-Z]", fmt_str):
            return False
        return all(_is_safe_go_sql_ident_expr(arg, safe_ident_vars) for arg in parts[1:])

    # Case 2: String concatenation with '+' inside db.Query/Exec(...)
    open_p = full_call.find("(")
    if open_p == -1 or not full_call.endswith(")"):
        return False
    outer_args = _split_top_level_args(full_call[open_p + 1 : -1])
    if not outer_args:
        return False
    # Choose the SQL argument (skip ctx when QueryContext/ExecContext/etc.)
    sql_arg = outer_args[1] if (len(outer_args) >= 2 and "+" in outer_args[1] and "+" not in outer_args[0]) else outer_args[0]
    if "+" not in sql_arg:
        return False
    segments = [seg.strip() for seg in sql_arg.split("+")]
    non_lit = [seg for seg in segments if not re.fullmatch(r'(?s)(?:`[^`]*`|"[^"\n]*"|\'[^\'\n]*\')', seg)]
    if not non_lit:
        return False
    # Reject concat wrapped right after an opening single quote
    if re.search(r"'\s*\+\s*", sql_arg):
        return False
    return all(_is_safe_go_sql_ident_expr(seg, safe_ident_vars) for seg in non_lit)


def _go_expr_sanitized(expr: str, sanitized: Set[str]) -> bool:
    s = re.sub(r"^\s*[a-zA-Z0-9_,\s]+:?=\s*", "", expr)
    inline_go_san = re.compile(
        r"\b(?:strconv\.(?:Atoi|ParseInt|ParseFloat|FormatInt|Itoa)|filepath\.Base|html\.EscapeString|template\.HTMLEscapeString|url\.QueryEscape|ldap\.EscapeFilter)\s*\([^()]*\)"
    )
    s = inline_go_san.sub(" __SANITIZED__ ", s)
    s = re.sub(r'`[^`]*`|"[^"]*"', " ", s)
    s = re.sub(r"\.[a-zA-Z_][a-zA-Z0-9_]*\s*\(\s*\)", "", s)
    s = re.sub(r"(?:[a-zA-Z_][a-zA-Z0-9_]*\.)+[a-zA-Z_][a-zA-Z0-9_]*\s*\(", "(", s)
    s = re.sub(r"\.[a-zA-Z_][a-zA-Z0-9_]*", " ", s)
    idents = re.findall(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\b", s)
    ignore = {
        "fmt", "Sprintf", "Fprintf", "exec", "Command", "CommandContext",
        "db", "tx", "gormDB", "os", "filepath", "ioutil", "http", "ldap", "html", "template", "strconv",
        "c", "w", "r", "req", "res", "ctx", "context", "err", "nil", "true", "false",
        "byte", "string", "int", "int64", "uint", "float64",
    }
    vars_used = [i for i in idents if i not in ignore and not (len(i) > 1 and i.isupper() and i != "__SANITIZED__")]
    return bool(vars_used) and all((v in sanitized or v == "__SANITIZED__") for v in vars_used)


class GoScanner:
    """
    Sub-16ms Static Analyzer for Go codebases.
    """

    SQLI_PATTERNS = [
        re.compile(
            r"""(?:db|tx|gormDB)\.(?:Query|Exec|QueryRow|QueryContext|ExecContext|QueryRowContext|Raw)\s*\(\s*(?:[a-zA-Z0-9_.]+\s*,\s*)?fmt\.Sprintf\s*\(\s*(?:`[^`]*`|"[^"\n]*"|'[^'\n]*')\s*,\s*[^)]+\)\s*\)""",
            re.DOTALL,
        ),
        re.compile(
            r"""(?:db|tx|gormDB)\.(?:Query|Exec|QueryRow|QueryContext|ExecContext|QueryRowContext|Raw)\s*\(\s*(?:[a-zA-Z0-9_.]+\s*,\s*)?(?:`[^`]*`|"[^"\n]*"|'[^'\n]*')\s*\+\s*([a-zA-Z0-9_]+)""",
            re.DOTALL,
        ),
    ]

    CMD_INJ_PATTERNS = [
        re.compile(r"""exec\.Command(?:Context)?\s*\(\s*["'`]?(sh|bash|cmd)["'`]?\s*,\s*["'`]?-c["'`]?\s*,\s*([^\)]+)\)""", re.DOTALL),
        re.compile(r"""exec\.Command(?:Context)?\s*\(\s*["'`]?(sh|bash)["'`]?\s*,\s*fmt\.Sprintf\s*\([^\)]+\)\)""", re.DOTALL),
    ]

    PATH_TRAV_PATTERNS = [
        re.compile(r"""\b(?:os\.(?:Open|ReadFile|Create|WriteFile)|ioutil\.ReadFile)\s*\(\s*([^)]+)\)"""),
        re.compile(r"""\bhttp\.ServeFile\s*\(\s*[^,]+,\s*[^,]+,\s*([^)]+)\)"""),
    ]

    REDIRECT_PATTERNS = [
        re.compile(r"""\bhttp\.Redirect\s*\(\s*[^,]+,\s*[^,]+,\s*([^,]+),"""),
        re.compile(r"""\bc\.Redirect\s*\(\s*[^,]+,\s*([^)]+)\)"""),
    ]

    SSRF_PATTERNS = [
        re.compile(r"""\bhttp\.(?:Get|Post|Head)\s*\(\s*([^,)]+)"""),
        re.compile(r"""\bhttp\.NewRequest(?:WithContext)?\s*\(\s*[^,]+,\s*([^,)]+)"""),
    ]

    XSS_PATTERNS = [
        re.compile(r"""\bc\.Data\s*\(\s*\d+\s*,\s*["']text/html[^"']*["']\s*,\s*(.+)\)"""),
        re.compile(r"""\bfmt\.Fprintf\s*\(\s*w\s*,\s*["'`][^"'`]*<[^"'`]*["'`]\s*,\s*(.+)\)"""),
    ]

    SECRET_PATTERNS = [
        (re.compile(r"""["'`]((?:sk_(?:live|test)_[0-9a-zA-Z]{24,}))["'`]"""), "Stripe Secret Key"),
        (re.compile(r"""["'`]((?:gh[pousr]_[0-9a-zA-Z]{36,}))["'`]"""), "GitHub Personal Access Token"),
        (re.compile(r"""["'`]((?:AKIA[0-9A-Z]{16}))["'`]"""), "AWS Access Key ID"),
        (re.compile(r"""["'`]((?:xox[baprs]-[0-9a-zA-Z-]{24,}))["'`]"""), "Slack API Token"),
    ]

    def scan_code(self, code: str, file_path: str = "main.go") -> List[GoFinding]:
        findings: List[GoFinding] = []
        lines = code.splitlines()
        sanitized = extract_go_sanitized_vars(code)
        uses_math_rand = '"math/rand"' in code or '"math/rand/v2"' in code

        flagged_lines: Set[int] = set()

        def _add(line_no: int, sev: str, cat: str, cwe: str, expl: str, patch: str):
            if line_no in flagged_lines:
                return
            snip = lines[line_no - 1].strip() if 0 < line_no <= len(lines) else ""
            findings.append(GoFinding(
                severity=sev,
                category=cat,
                file_path=file_path,
                line_number=line_no,
                cwe_id=cwe,
                explanation=expl,
                vulnerable_snippet=snip,
                remediation_patch=patch,
            ))
            flagged_lines.add(line_no)

        for idx, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("//") or not stripped:
                continue

            # Secrets (CWE-798)
            for pat, sec_name in self.SECRET_PATTERNS:
                if pat.search(line):
                    sec_fix = synthesize_secret_replacement(line, language="go") or 'os.Getenv("SECRET_KEY")'
                    _add(idx, "CRITICAL", "HARDCODED_SECRET", "CWE-798",
                         f"Hardcoded {sec_name} in Go source code.", sec_fix.strip())
                    break

            # Weak Hash (CWE-328)
            if re.search(r"\b(?:md5|sha1)\.(?:New|Sum)\s*\(", line):
                _add(idx, "MEDIUM", "WEAK_HASH", "CWE-328",
                     "Use of cryptographically weak hash (MD5/SHA-1).", "sha256.New()")

            # Weak Cipher (CWE-327)
            if re.search(r"\b(?:des\.NewCipher|des\.NewTripleDESCipher|rc4\.NewCipher)\s*\(", line):
                _add(idx, "HIGH", "WEAK_CIPHER", "CWE-327",
                     "Use of weak or broken cipher (DES/3DES/RC4).", "aes.NewCipher(key)")

            # Weak Randomness (CWE-330)
            if uses_math_rand and re.search(r"\brand\.(?:Intn|Int|Int63|Float64|Read)\s*\(", line):
                _add(idx, "MEDIUM", "WEAK_RANDOM", "CWE-330",
                     "Use of non-cryptographic math/rand.", "crypto/rand")

            # Insecure Cookie (CWE-614)
            if "c.SetCookie(" in line:
                # Gin: c.SetCookie(name, val, maxAge, path, domain, secure, httpOnly)
                if re.search(r",\s*false\s*,\s*(?:true|false)\s*\)", line):
                    _add(idx, "MEDIUM", "INSECURE_COOKIE", "CWE-614",
                         "Cookie set with Secure=false.", "c.SetCookie(..., true, true)")
            elif "http.Cookie{" in line:
                window = " ".join(lines[idx - 1 : min(len(lines), idx + 8)])
                if "Secure: true" not in window and "Secure:true" not in window:
                    _add(idx, "MEDIUM", "INSECURE_COOKIE", "CWE-614",
                         "http.Cookie created without Secure: true.", "Secure: true")

            # Path Traversal (CWE-22)
            for pat in self.PATH_TRAV_PATTERNS:
                m = pat.search(line)
                if m:
                    arg = m.group(1).strip()
                    if not (arg.startswith('"') and arg.endswith('"')) and not _go_expr_sanitized(arg, sanitized):
                        _add(idx, "HIGH", "PATH_TRAVERSAL", "CWE-22",
                             "Path traversal via unsanitized file path.", "filepath.Base(userInput)")
                        break

            # Open Redirect (CWE-601)
            for pat in self.REDIRECT_PATTERNS:
                m = pat.search(line)
                if m:
                    arg = m.group(1).strip()
                    if not (arg.startswith('"') and arg.endswith('"')) and not _go_expr_sanitized(arg, sanitized):
                        _add(idx, "MEDIUM", "OPEN_REDIRECT", "CWE-601",
                             "Open redirect via unvalidated target URL.", "Validate redirect URL against allowlist.")
                        break

            # SSRF (CWE-918)
            for pat in self.SSRF_PATTERNS:
                m = pat.search(line)
                if m:
                    arg = m.group(1).strip()
                    # Re-extract full balanced URL arg so calls like os.Getenv("API_URL") aren't truncated
                    full_ssrf_call = _extract_balanced_call(line, m.start())
                    open_p = full_ssrf_call.find("(")
                    if open_p != -1 and full_ssrf_call.endswith(")"):
                        call_args = _split_top_level_args(full_ssrf_call[open_p + 1 : -1])
                        if "NewRequestWithContext(" in full_ssrf_call:
                            url_idx = 2
                        elif "NewRequest(" in full_ssrf_call:
                            url_idx = 1
                        else:
                            url_idx = 0
                        if url_idx < len(call_args) and call_args[url_idx]:
                            arg = call_args[url_idx].strip()
                    if is_hardcoded_loopback_go(arg) or is_docker_unix_socket_url(arg):
                        break
                    if not (arg.startswith('"') and arg.endswith('"')) and not _go_expr_sanitized(arg, sanitized):
                        sev = "LOW" if is_config_only_go_url(arg) else "HIGH"
                        _add(idx, sev, "SSRF", "CWE-918",
                             "SSRF via unvalidated outbound HTTP request URL.", "Validate URL host against allowlist.")
                        break

            # XSS (CWE-79)
            for pat in self.XSS_PATTERNS:
                m = pat.search(line)
                if m and not _go_expr_sanitized(m.group(1), sanitized):
                    _add(idx, "HIGH", "CROSS_SITE_SCRIPTING", "CWE-79",
                         "Cross-Site Scripting via unescaped HTML response.", "html.EscapeString(userInput)")
                    break

            # LDAP Injection (CWE-90)
            if "ldap.NewSearchRequest" in line:
                window = " ".join(lines[idx - 1 : min(len(lines), idx + 4)])
                flt_part = re.search(r'(?:"[^"]*"\s*\+\s*[a-zA-Z_][a-zA-Z0-9_]*[^,)]*|fmt\.Sprintf\s*\([^)]+\))', window)
                if flt_part and not _go_expr_sanitized(flt_part.group(0), sanitized):
                    _add(idx, "HIGH", "LDAP_INJECTION", "CWE-90",
                         "LDAP Injection via unescaped filter.", "ldap.EscapeFilter(userInput)")

        # Multi-line SQLi (CWE-89)
        safe_table_vars = _extract_safe_go_table_vars(code)
        for pat in self.SQLI_PATTERNS:
            for m in pat.finditer(code):
                full_call = _extract_balanced_call(code, m.start())
                if _go_expr_sanitized(m.group(0), sanitized) or _is_safe_go_internal_table_sql(full_call, safe_table_vars):
                    continue
                line_no = code[:m.start()].count("\n") + 1
                snip = m.group(0).strip()
                ctx_patch = synthesize_go_sqli_fix(code, snip) or 'db.Query("SELECT * FROM table WHERE id = ?", param)'
                _add(line_no, "CRITICAL", "SQL_INJECTION", "CWE-89",
                     "Unmitigated SQL Injection via dynamic string formatting in Go database query.",
                     ctx_patch.strip())

        # Multi-line Command Injection (CWE-78)
        for pat in self.CMD_INJ_PATTERNS:
            for m in pat.finditer(code):
                if _go_expr_sanitized(m.group(0), sanitized):
                    continue
                if pat is self.CMD_INJ_PATTERNS[0] and m.lastindex and m.lastindex >= 2:
                    cmd_arg = m.group(2).strip()
                    if re.fullmatch(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|`[^`]*`', cmd_arg):
                        continue
                line_no = code[:m.start()].count("\n") + 1
                _add(line_no, "CRITICAL", "COMMAND_INJECTION", "CWE-78",
                     "Command Injection via shell interpreter (sh -c / bash -c).",
                     'exec.Command("binary", arg1, arg2)')

        return sorted(findings, key=lambda f: f.line_number)
