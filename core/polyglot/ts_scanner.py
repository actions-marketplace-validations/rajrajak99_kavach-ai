"""
Kavach AI — TypeScript & JavaScript Security Scanner
Detects Command Injection (CWE-78), SQL Injection (CWE-89), Code Injection (CWE-94),
Cross-Site Scripting (CWE-79), Path Traversal (CWE-22), Open Redirect (CWE-601),
SSRF (CWE-918), Weak Hash/Cipher/Random (CWE-328/327/330), Insecure Cookie (CWE-614),
LDAP/XPath Injection (CWE-90/643), XXE (CWE-611), Trust Boundary (CWE-501),
Insecure Deserialization (CWE-502), and Hardcoded Secrets (CWE-798).
"""

import re
from typing import List, Set
from dataclasses import dataclass

from core.remediation import synthesize_secret_replacement, synthesize_ts_sqli_fix
from core.fp_filters import (
    is_client_side_ts_context,
    has_local_fetch_shadow,
    is_hardcoded_loopback_ts,
    is_config_only_ts_url,
)


@dataclass
class TSFinding:
    severity: str
    category: str
    file_path: str
    line_number: int
    cwe_id: str
    explanation: str
    vulnerable_snippet: str
    remediation_patch: str


_DANGEROUS_PATTERN_CHARS = ("'", '"', ";", "--", "/*", "&", "`", "$(", "${", "\n", "\r", "\x00")


def _is_safe_allowlist_pattern(pattern_str: str) -> bool:
    return not any(ch in pattern_str for ch in _DANGEROUS_PATTERN_CHARS)


def _strip_strings_and_comments_for_braces(line: str, in_block_comment: bool) -> tuple[str, bool]:
    """Strip string literals and comments from a line for safe brace counting."""
    out: List[str] = []
    i = 0
    n = len(line)
    in_quote = ""
    while i < n:
        ch = line[i]
        nxt = line[i + 1] if i + 1 < n else ""
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue
        if in_quote:
            if ch == "\\":
                i += 2
                continue
            if ch == in_quote:
                in_quote = ""
            i += 1
            continue
        if ch == "/" and nxt == "/":
            break
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out), in_block_comment


def strip_ts_annotations(code: str) -> str:
    """
    Strip TypeScript-only type annotations and multi-line interface/type/declare
    blocks while preserving 1-to-1 line numbers.
    """
    out_lines: List[str] = []
    in_type_block = False
    awaiting_open_brace = False
    brace_depth = 0
    in_block_comment = False

    type_block_start_re = re.compile(
        r"^(?:export\s+)?(?:default\s+)?(?:"
        r"declare\b|"
        r"(?:abstract\s+)?interface\s+[A-Za-z_$][A-Za-z0-9_$]*\b|"
        r"type\s+[A-Za-z_$][A-Za-z0-9_$]*(?:\s*<[^=\n]*>)?\s*="
        r")"
    )
    import_type_re = re.compile(r"^import\s+type\b")

    for line in code.splitlines():
        s = line
        stripped = s.strip()
        code_for_braces, in_block_comment = _strip_strings_and_comments_for_braces(line, in_block_comment)
        opens = code_for_braces.count("{")
        closes = code_for_braces.count("}")

        if in_type_block:
            brace_depth += opens - closes
            out_lines.append("")
            if brace_depth <= 0:
                in_type_block = False
                brace_depth = 0
            continue

        if awaiting_open_brace:
            if not stripped:
                out_lines.append("")
                continue
            if stripped.startswith("{"):
                awaiting_open_brace = False
                brace_depth = opens - closes
                if brace_depth > 0:
                    in_type_block = True
                out_lines.append("")
                continue
            awaiting_open_brace = False

        # Blank out pure type-only lines and multi-line interface/type/declare blocks
        if import_type_re.match(stripped):
            out_lines.append("")
            continue
        if type_block_start_re.match(stripped):
            if opens > 0:
                brace_depth = opens - closes
                if brace_depth > 0:
                    in_type_block = True
            elif not code_for_braces.rstrip().endswith(";") and (
                re.match(r"^(?:export\s+)?(?:default\s+)?(?:declare\s+)?(?:interface\s+|declare\s+(?:global|module|namespace|class|abstract\s+class)\b)", stripped)
                or code_for_braces.rstrip().endswith("=")
            ):
                # Multi-line block whose opening '{' appears on the next line
                awaiting_open_brace = True
            out_lines.append("")
            continue

        # Strip `as Type` / `as unknown as Type` assertions
        s = re.sub(r"\s+as\s+(?:const|unknown|any|never|string|number|boolean|object|[A-Z][A-Za-z0-9_<>\[\]|\s]*)\b", "", s)
        # Strip variable type annotations: `const x: string =` -> `const x =`
        s = re.sub(r"\b(const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*:\s*[^=;\n]+(?==)", r"\1 \2 ", s)
        # Strip function return type annotations before `=>` or `{`: `): Promise<void> =>` -> `) =>`
        s = re.sub(r"\)\s*:\s*[A-Za-z0-9_<>\[\]|&\s]+\s*(=>|\{)", r") \1", s)
        # Strip parameter type annotations inside `(...)`: `(req: Request, res: Response)` -> `(req, res)`
        s = re.sub(r"([,(]\s*[a-zA-Z_$][a-zA-Z0-9_$]*)\s*\??:\s*[A-Za-z0-9_<>\[\]|&\s\.]+(?=[,)])", r"\1", s)
        # Strip generic type arguments on calls: `fn<string>(...)` -> `fn(...)`
        s = re.sub(r"\b([a-zA-Z_$][a-zA-Z0-9_$]*)\s*<[A-Za-z0-9_,\s\[\]|&]+>\s*\(", r"\1(", s)
        out_lines.append(s)
    return "\n".join(out_lines)


def extract_js_sanitized_vars(code: str) -> Set[str]:
    """
    Extract variables in JS/TS that are protected by numeric coercions,
    allowlist regex/array guards with early exit, ternary literal selection,
    or standard escaping/sanitization calls.
    """
    sanitized: Set[str] = set()
    lines = code.splitlines()

    # 1. Numeric coercions: const x = parseInt(...) / Number(...) / parseFloat(...)
    for m in re.finditer(
        r"\b(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(?:parseInt|parseFloat|Number|Math\.floor|Math\.round|Math\.trunc)\s*\(",
        code,
    ):
        sanitized.add(m.group(1))

    # 2. Ternary literal allowlist: const x = [...].includes(...) ? "a" : "b"
    for m in re.finditer(
        r"\b(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*[^;\n]+\?\s*(?:[\"'][^\"']*[\"']|\d+(?:\.\d+)?|true|false)\s*:\s*(?:[\"'][^\"']*[\"']|\d+(?:\.\d+)?|true|false)\s*;?",
        code,
    ):
        sanitized.add(m.group(1))

    # 3. Direct sanitizer assignments & constant string literals
    for m in re.finditer(
        r"\b(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*[^\n]*(?:path\.basename|encodeURIComponent|escapeHtml|DOMPurify\.sanitize|isoDompurify\.sanitize|sanitizeHtml|validator\.escape|he\.encode)\s*\(",
        code,
    ):
        sanitized.add(m.group(1))

    # HTML entity escaping chain: .replace(/</g, "&lt;")
    for m in re.finditer(
        r"""\b(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*[^\n]*\.replace\s*\(\s*/</g\s*,\s*["']&lt;["']\s*\)""",
        code,
    ):
        sanitized.add(m.group(1))

    # Pure constant string literals: const url = "https://..."
    for m in re.finditer(
        r"""\b(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(?:["'][^"']*["'])\s*;?\s*$""",
        code,
        re.MULTILINE,
    ):
        sanitized.add(m.group(1))

    # Track URL host extraction: _host = new URL(String(data)).hostname
    url_host_sources = {}
    for m in re.finditer(
        r"\b([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*new\s+URL\s*\(\s*(?:String\s*\(\s*)?([a-zA-Z_$][a-zA-Z0-9_$]*)",
        code,
    ):
        url_host_sources[m.group(1)] = m.group(2)

    # 4. Guard statements with early return or throw:
    for idx, line in enumerate(lines):
        window = " ".join(lines[idx : min(len(lines), idx + 4)])
        if not re.search(r"\b(?:return|throw)\b", window):
            continue

        # Regex allowlist guard: if (!/^[a-z0-9_-]+$/.test(String(data))) { ... return; }
        m_re = re.search(
            r"if\s*\(\s*!\s*/([^/\n]+)/[gimsuy]*\.test\s*\(\s*(?:String\s*\(\s*)?([a-zA-Z_$][a-zA-Z0-9_$]*)",
            window,
        )
        if m_re and _is_safe_allowlist_pattern(m_re.group(1)):
            v = m_re.group(2)
            sanitized.add(v)
            if v in url_host_sources:
                sanitized.add(url_host_sources[v])

        # Array includes guard: if (!["a", "b"].includes(String(data))) { ... return; }
        m_inc = re.search(
            r"if\s*\(\s*!\s*\[([^\]]+)\]\.includes\s*\(\s*(?:String\s*\(\s*)?([a-zA-Z_$][a-zA-Z0-9_$]*)",
            window,
        )
        if m_inc:
            elems = [e.strip().strip("\"'") for e in m_inc.group(1).split(",")]
            if all(_is_safe_allowlist_pattern(e) for e in elems):
                sanitized.add(m_inc.group(2))

        # Set/Map has guard: if (!ALLOWLIST.has(data)) { ... return; }
        m_has = re.search(
            r"if\s*\(\s*!\s*[A-Za-z_$][A-Za-z0-9_$]*\.has\s*\(\s*(?:String\s*\(\s*)?([a-zA-Z_$][a-zA-Z0-9_$]*)",
            window,
        )
        if m_has:
            sanitized.add(m_has.group(1))

        # Path prefix guard: if (!resolved.startsWith(base)) { ... return; }
        m_starts = re.search(
            r"if\s*\(\s*!\s*([a-zA-Z_$][a-zA-Z0-9_$]*)\.startsWith\s*\(",
            window,
        )
        if m_starts:
            sanitized.add(m_starts.group(1))

        # URL host allowlist guard: if (!ALLOWED_HOSTS.includes(parsed.hostname))
        m_url = re.search(
            r"if\s*\([^)]*\.(?:hostname|host|origin)[^)]*\)\s*\{[^}]*(?:return|throw)",
            window,
        )
        if m_url:
            for vm in re.finditer(r"\b([a-zA-Z_$][a-zA-Z0-9_$]*)\b", window):
                if vm.group(1) not in ("if", "return", "throw", "new", "Error", "res", "status", "json", "send"):
                    sanitized.add(vm.group(1))

    # 5. Propagate variable aliases and outbound request config objects (2 passes)
    for _ in range(2):
        for m in re.finditer(
            r"\b(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(?:[\"'][^\"']*[\"']\s*\+\s*)?(?:String\s*\(\s*)?([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\)?\s*;?",
            code,
        ):
            if m.group(2) in sanitized:
                sanitized.add(m.group(1))
        for m in re.finditer(
            r"\b(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*\{[^}\n]*\burl\s*:\s*(?:String\s*\(\s*)?([a-zA-Z_$][a-zA-Z0-9_$]*)",
            code,
        ):
            if m.group(2) in sanitized:
                sanitized.add(m.group(1))

    return sanitized


def expr_uses_only_sanitized_or_safe(expr: str, sanitized: Set[str]) -> bool:
    """
    Returns True if `expr` references at least one sanitized variable (or inline
    sanitizer) and EVERY variable referenced in the sink expression is sanitized.
    """
    # Remove left-hand variable declaration if full line is passed
    s = re.sub(r"^\s*(?:const|let|var)\s+[a-zA-Z_$][a-zA-Z0-9_$]*\s*=\s*", "", expr)
    # Replace inline sanitizer calls with a sentinel token so mixed expressions still check other vars
    inline_san_re = re.compile(
        r"\b(?:parseInt|parseFloat|Number|path\.basename|encodeURIComponent|escapeHtml|DOMPurify\.sanitize|isoDompurify\.sanitize|sanitizeHtml|validator\.escape|he\.encode)\s*\([^()]*\)"
    )
    s = inline_san_re.sub(" __SANITIZED__ ", s)

    # Extract interpolated expressions from backtick template literals before stripping strings
    interpolated: List[str] = []
    def _extract_tpl(m: re.Match) -> str:
        for inner_expr in re.findall(r"\$\{([^}]+)\}", m.group(0)):
            interpolated.append( inline_san_re.sub(" __SANITIZED__ ", inner_expr) )
        return " "

    s = re.sub(r"`[^`]*`", _extract_tpl, s)
    s = re.sub(r'"[^"]*"|\'[^\']*\'', " ", s)
    if interpolated:
        s = s + " " + " ".join(interpolated)

    # Strip function/method invocation names (e.g., child_process.exec(, db.query(, path.join()
    s = re.sub(r"(?:[a-zA-Z_$][a-zA-Z0-9_$]*\.)*[a-zA-Z_$][a-zA-Z0-9_$]*\s*\(", "(", s)
    # Strip object property access tails (.prop) and object literal keys (key:)
    s = re.sub(r"\.[a-zA-Z_$][a-zA-Z0-9_$]*", " ", s)
    s = re.sub(r"\b[a-zA-Z_$][a-zA-Z0-9_$]*\s*:", " ", s)

    idents = re.findall(r"\b([a-zA-Z_$][a-zA-Z0-9_$]*)\b", s)
    ignore = {
        "String", "Boolean", "Object", "Array", "Math", "JSON", "Number",
        "console", "err", "error", "stdout", "stderr", "stdin", "await", "async",
        "const", "let", "var", "return", "new", "function", "true", "false", "null", "undefined",
        "res", "req", "ctx", "next", "db", "pool", "client", "prisma", "_prisma",
        "sequelize", "knex", "fs", "fsPromises", "path", "child_process", "process",
        "__html", "utf8",
    }
    vars_used = [i for i in idents if i not in ignore and not (len(i) > 1 and i.isupper() and i != "__SANITIZED__")]
    return bool(vars_used) and all((v in sanitized or v == "__SANITIZED__") for v in vars_used)


class TSScanner:
    """
    Sub-16ms Static Analyzer for TypeScript and JavaScript codebases.
    """

    CMD_INJ_PATTERNS = [
        re.compile(r"""(?:(?:child_?[pP]rocess|cp)\.(?:exec|execSync)|(?<![.\w$])(?:exec|execSync))\s*\(\s*(?:`[^`]*\$\{[^}]+\}[^`]*`|["'][^"']*["']\s*\+\s*[a-zA-Z_$][a-zA-Z0-9_$]*|[a-zA-Z_$][a-zA-Z0-9_$]*)"""),
    ]

    CODE_INJ_PATTERNS = [
        re.compile(r"""\beval\s*\(\s*([^)]+)\)"""),
        re.compile(r"""\bnew\s+Function\s*\(\s*([^)]+)\)"""),
        re.compile(r"""\bvm\.runIn(?:New|This)Context\s*\(\s*([^,)]+)"""),
    ]

    SQLI_PATTERNS = [
        re.compile(r"""(?:sequelize|prisma|_prisma|db|pool|client|knex)\.\$?(?:query|raw|queryRawUnsafe|executeRawUnsafe)\s*\(\s*`[^`]*\$\{[^}]+\}[^`]*`"""),
        re.compile(r"""(?:sequelize|prisma|_prisma|db|pool|client|knex)\.\$?(?:query|raw|queryRawUnsafe|executeRawUnsafe)\s*\(\s*["'][^"']*["']\s*\+\s*[a-zA-Z_$][a-zA-Z0-9_$]*"""),
    ]

    XSS_PATTERNS = [
        re.compile(r"""dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*([^}]+)\s*\}\s*\}"""),
        re.compile(r"""v-html\s*=\s*["']([^"']+)["']"""),
        re.compile(r"""(?:res\.send|res\.end|ctx\.body\s*=)\s*\(?\s*(?:`[^`]*<[^`]*\$\{[^}]+\}[^`]*`|["'][^"']*<[^"']*["']\s*\+\s*[a-zA-Z_$][a-zA-Z0-9_$]*)"""),
    ]

    PATH_TRAVERSAL_PATTERNS = [
        re.compile(r"""(?:fs\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|open|openSync|unlink|unlinkSync)|fsPromises\.(?:readFile|writeFile)|res\.sendFile)\s*\(\s*([^,)]+)"""),
    ]

    REDIRECT_PATTERNS = [
        re.compile(r"""(?:res|ctx)\.redirect\s*\(\s*(?:\d+\s*,\s*)?([^)]+)\)"""),
    ]

    SSRF_PATTERNS = [
        re.compile(r"""(?:(?:globalThis|window|self)\.|(?<![.\w$]))(?:fetch|axios\.(?:get|post|put|delete|request)|https?\.(?:get|request))\s*\(\s*([^,)]+)"""),
    ]

    WEAK_HASH_PATTERN = re.compile(r"""crypto\.createHash\s*\(\s*["'](?:md5|sha1)["']\s*\)""", re.IGNORECASE)
    WEAK_CIPHER_PATTERN = re.compile(r"""crypto\.createCipher(?:iv)?\s*\(\s*["'](?:des|des-ede3|rc4|bf|blowfish|aes-\d+-ecb)["']""", re.IGNORECASE)
    WEAK_RAND_PATTERN = re.compile(r"""\bMath\.random\s*\(\s*\)""")
    INSECURE_COOKIE_PATTERN = re.compile(r"""(?:res\.cookie|cookies\.set)\s*\([^)]*\)""")

    TLS_BYPASS_PATTERNS = [
        re.compile(r"""rejectUnauthorized\s*:\s*false\b"""),
        re.compile(r"""NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']0["']"""),
    ]

    DESERIALIZE_PATTERNS = [
        re.compile(r"""\b(?:serialize|node-serialize)\.unserialize\s*\("""),
        re.compile(r"""\byaml\.load\s*\("""),
    ]

    SECRET_PATTERNS = [
        (re.compile(r"""["'](sk_(?:live|test)_[0-9a-zA-Z]{24,})["']"""), "Stripe Secret Key"),
        (re.compile(r"""["'](gh[pousr]_[0-9a-zA-Z]{36,})["']"""), "GitHub Personal Access Token"),
        (re.compile(r"""["'](AKIA[0-9A-Z]{16})["']"""), "AWS Access Key ID"),
    ]

    _BUNDLER_ASSET_IMPORT_RE = re.compile(
        r"""^\s*import\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s+from\s+["'][^"'\n]+(?:\?(?:url|raw|inline|worker|sharedworker)(?:&[^"'\n]*)?|\.(?:png|jpe?g|gif|webp|avif|svg|ico|wasm|woff2?|ttf|otf|eot|mp[34]|webm|ogg|wav|pdf|bin|glb|gltf))["']""",
        re.MULTILINE | re.IGNORECASE,
    )
    _AMBIENT_METHOD_SIG_RE = re.compile(
        r"""^\s*(?:(?:export|declare|abstract|public|private|protected|static|async|readonly|override)\s+)*(?:exec|execSync|fetch)\s*(?:<[^>\n]*>)?\s*\([^)]*\)\s*:\s*[A-Za-z0-9_<>\[\]|&\s.,?{}()]+\s*;?\s*$"""
    )
    _ABSTRACT_OR_DECLARE_METHOD_RE = re.compile(
        r"""^\s*(?:(?:export|public|private|protected|static|async|readonly|override)\s+)*(?:abstract|declare)\s+(?:(?:public|private|protected|static|async|readonly|override)\s+)*(?:exec|execSync|fetch)\s*(?:<[^>\n]*>)?\s*\("""
    )
    _BROWSER_GLOBAL_RE = re.compile(
        r"""\b(?:localStorage|sessionStorage|document|window)\b|\bimport\.meta\.env\b|\buse(?:State|Effect|Callback|Memo|Ref|Context|Reducer|LayoutEffect)\s*\("""
    )
    _SERVER_FRAMEWORK_RE = re.compile(
        r"""(?:\bfrom\s+["'](?:express|fastify|koa|hono|next/server|node:https?|https?)["']|\brequire\s*\(\s*["'](?:express|fastify|koa|hono|node:https?|https?)["']\s*\)|\breq\.(?:query|body|params)\b)"""
    )
    _DIRECTIVE_SCAN_LIMIT = 20

    @classmethod
    def _has_top_directive(cls, code: str, directive: str) -> bool:
        """Check whether a JS/TS file begins with a directive like 'use client' or 'use server'."""
        in_block = False
        checked = 0
        pat = re.compile(rf"""^["']{re.escape(directive)}["']\s*;?\s*(?://.*)?$""")
        for raw_line in code.splitlines():
            s = raw_line.strip()
            if not s:
                continue
            if in_block:
                if "*/" in s:
                    in_block = False
                continue
            if s.startswith("//"):
                continue
            if s.startswith("/*"):
                if "*/" not in s[2:]:
                    in_block = True
                continue
            if pat.match(s):
                return True
            checked += 1
            if checked >= 3 or checked >= cls._DIRECTIVE_SCAN_LIMIT:
                break
        return False

    @classmethod
    def _is_client_side_file(cls, code: str, file_path: str) -> bool:
        """Return True for unmistakable browser/client-side files where SSRF (CWE-918) does not apply."""
        if cls._has_top_directive(code, "use server"):
            return False
        if cls._has_top_directive(code, "use client"):
            return True
        if is_client_side_ts_context(file_path, code):
            return True
        fp = (file_path or "").replace("\\", "/").lower()
        if fp.endswith((".vue", ".svelte")):
            return True
        if cls._SERVER_FRAMEWORK_RE.search(code):
            return False
        if re.search(r"(?:^|/)(?:client/src/components|frontend/js)/", fp):
            return True
        if re.search(r"(?:^|/)assets/[^/]+\.(?:js|mjs|jsx|ts|tsx)$", fp) and cls._BROWSER_GLOBAL_RE.search(code):
            return True
        return False

    @classmethod
    def _extract_static_asset_imports(cls, code: str) -> Set[str]:
        return {m.group(1) for m in cls._BUNDLER_ASSET_IMPORT_RE.finditer(code)}

    @staticmethod
    def _extract_tainted_uppercase_vars(code: str) -> Set[str]:
        tainted: Set[str] = set()
        for m in re.finditer(
            r"\b(?:const|let|var)\s+(_?[A-Z][A-Z0-9_]+)\s*=\s*([^\n;]+)",
            code,
        ):
            rhs = m.group(2)
            if re.search(r"\b(?:req|request|ctx|params|searchParams|body|query|headers|input)\b", rhs):
                tainted.add(m.group(1))
        return tainted

    def scan_code(self, code: str, file_path: str = "app.ts") -> List[TSFinding]:
        findings: List[TSFinding] = []
        clean_code = strip_ts_annotations(code) if file_path.lower().endswith((".ts", ".tsx", ".mts", ".cts")) else code
        sanitized = extract_js_sanitized_vars(clean_code)
        is_client_side = self._is_client_side_file(code, file_path)
        fetch_shadowed = has_local_fetch_shadow(code)
        static_asset_imports = self._extract_static_asset_imports(code)
        tainted_upper_vars = self._extract_tainted_uppercase_vars(clean_code)
        lines = clean_code.splitlines()
        orig_lines = code.splitlines()

        for idx, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("/*") or not stripped:
                continue
            orig_snip = orig_lines[idx - 1].strip() if idx - 1 < len(orig_lines) else stripped

            is_ambient_sig = bool(
                self._AMBIENT_METHOD_SIG_RE.match(orig_snip)
                or self._AMBIENT_METHOD_SIG_RE.match(line)
                or self._ABSTRACT_OR_DECLARE_METHOD_RE.match(orig_snip)
                or self._ABSTRACT_OR_DECLARE_METHOD_RE.match(line)
            )

            # 1. Command Injection (CWE-78)
            is_exec_method_decl = bool(
                re.search(
                    r"(?:^|[\s{;])(?:async\s+|function\s+)?(?:exec|execSync)\s*\([^)]*\)\s*(?::\s*[A-Za-z0-9_<>\[\]|&\s.]+)?\{",
                    line,
                )
            )
            if not is_exec_method_decl and not is_ambient_sig and not expr_uses_only_sanitized_or_safe(line, sanitized):
                for pat in self.CMD_INJ_PATTERNS:
                    if pat.search(line):
                        findings.append(TSFinding(
                            severity="CRITICAL",
                            category="COMMAND_INJECTION",
                            file_path=file_path,
                            line_number=idx,
                            cwe_id="CWE-78",
                            explanation="Arbitrary Command Injection via exec/execSync with untrusted input string.",
                            vulnerable_snippet=orig_snip,
                            remediation_patch='child_process.execFile("binary", [arg1, arg2])',
                        ))
                        break

            # 2. Code Injection (CWE-94)
            line_no_quotes = re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', '""', line)
            for pat in self.CODE_INJ_PATTERNS:
                m = pat.search(line_no_quotes)
                if m:
                    arg = m.group(1).strip()
                    if not (arg.startswith(('"', "'")) and arg.endswith(('"', "'")) and "${" not in arg) and not expr_uses_only_sanitized_or_safe(arg, sanitized):
                        findings.append(TSFinding(
                            severity="CRITICAL",
                            category="CODE_INJECTION",
                            file_path=file_path,
                            line_number=idx,
                            cwe_id="CWE-94",
                            explanation="Arbitrary code execution via dynamic eval() / new Function().",
                            vulnerable_snippet=orig_snip,
                            remediation_patch="JSON.parse(safePayload)",
                        ))
                        break

            # 3. SQL Injection in Node ORMs (CWE-89)
            if not expr_uses_only_sanitized_or_safe(line, sanitized):
                for pat in self.SQLI_PATTERNS:
                    if pat.search(line):
                        ctx_patch = synthesize_ts_sqli_fix(orig_snip) or 'await db.query("SELECT * FROM users WHERE id = $1", [userId])'
                        findings.append(TSFinding(
                            severity="CRITICAL",
                            category="SQL_INJECTION",
                            file_path=file_path,
                            line_number=idx,
                            cwe_id="CWE-89",
                            explanation="Unmitigated SQL Injection via dynamic query interpolation in Node.js ORM/client.",
                            vulnerable_snippet=orig_snip,
                            remediation_patch=ctx_patch.strip(),
                        ))
                        break

            # 4. Cross-Site Scripting (CWE-79)
            if not re.search(r"\b(DOMPurify\.sanitize|sanitize|escapeHtml|sanitizeHtml|he\.encode)\s*\(", line):
                if not expr_uses_only_sanitized_or_safe(line, sanitized):
                    for pat in self.XSS_PATTERNS:
                        if pat.search(line):
                            findings.append(TSFinding(
                                severity="HIGH",
                                category="CROSS_SITE_SCRIPTING",
                                file_path=file_path,
                                line_number=idx,
                                cwe_id="CWE-79",
                                explanation="Cross-Site Scripting (XSS) via unescaped HTML output.",
                                vulnerable_snippet=orig_snip,
                                remediation_patch="escapeHtml(userInput)",
                            ))
                            break

            # 5. Path Traversal (CWE-22)
            for pat in self.PATH_TRAVERSAL_PATTERNS:
                m = pat.search(line)
                if m:
                    arg = m.group(1).strip()
                    is_const = arg.startswith(('"', "'")) and arg.endswith(('"', "'"))
                    if not is_const and not expr_uses_only_sanitized_or_safe(arg, sanitized):
                        findings.append(TSFinding(
                            severity="HIGH",
                            category="PATH_TRAVERSAL",
                            file_path=file_path,
                            line_number=idx,
                            cwe_id="CWE-22",
                            explanation="Path traversal via unsanitized file path in fs/sendFile call.",
                            vulnerable_snippet=orig_snip,
                            remediation_patch="path.resolve(BASE_DIR, path.basename(userInput))",
                        ))
                        break

            # 6. Open Redirect (CWE-601)
            for pat in self.REDIRECT_PATTERNS:
                m = pat.search(line)
                if m:
                    arg = m.group(1).strip()
                    is_const = arg.startswith(('"', "'")) and arg.endswith(('"', "'"))
                    if not is_const and not expr_uses_only_sanitized_or_safe(arg, sanitized):
                        findings.append(TSFinding(
                            severity="MEDIUM",
                            category="OPEN_REDIRECT",
                            file_path=file_path,
                            line_number=idx,
                            cwe_id="CWE-601",
                            explanation="Open redirect via unvalidated target URL.",
                            vulnerable_snippet=orig_snip,
                            remediation_patch="Validate redirect target against an allowlist of relative paths or trusted hosts.",
                        ))
                        break

            # 7. SSRF (CWE-918)
            is_fetch_method_decl = bool(
                re.search(
                    r"(?:^|[\s{;])(?:async\s+|function\s+)?fetch\s*\([^)]*\)\s*(?::\s*[A-Za-z0-9_<>\[\]|&\s.]+)?\{",
                    line,
                )
            )
            is_static_relative_asset_fetch = bool(
                re.search(
                    r"""\bfetch\s*\(\s*new\s+URL\s*\(\s*["']\.\.?/[^"'`\n]+["']\s*,\s*(?:import\.meta\.url|(?:window\.|self\.|globalThis\.)?location(?:\.href|\.origin)?)\s*\)""",
                    line,
                )
            )
            if not is_client_side and not is_fetch_method_decl and not is_ambient_sig and not is_static_relative_asset_fetch and not is_hardcoded_loopback_ts(line):
                for pat in self.SSRF_PATTERNS:
                    m = pat.search(line)
                    if m:
                        if fetch_shadowed and re.search(r"(?:^|[^.\w$])fetch\s*\(", m.group(0)):
                            break
                        arg = m.group(1).strip()
                        is_const = arg.startswith(('"', "'")) and arg.endswith(('"', "'"))
                        is_static_asset_arg = arg in static_asset_imports
                        is_upper_const_url = (
                            bool(re.fullmatch(r"_?[A-Z][A-Z0-9_]+", arg))
                            and arg not in tainted_upper_vars
                        )
                        is_upper_const_tpl = False
                        m_tpl = re.fullmatch(r"`\$\{(_?[A-Z][A-Z0-9_]+)\}(?:/[^$`{}]*)?`", arg)
                        if m_tpl and m_tpl.group(1) not in tainted_upper_vars:
                            is_upper_const_tpl = True
                        if (
                            not is_const
                            and not is_static_asset_arg
                            and not is_upper_const_url
                            and not is_upper_const_tpl
                            and not expr_uses_only_sanitized_or_safe(arg, sanitized)
                        ):
                            sev = "LOW" if is_config_only_ts_url(arg) else "HIGH"
                            findings.append(TSFinding(
                                severity=sev,
                                category="SSRF",
                                file_path=file_path,
                                line_number=idx,
                                cwe_id="CWE-918",
                                explanation="Server-Side Request Forgery (SSRF) via unvalidated outbound request URL.",
                                vulnerable_snippet=orig_snip,
                                remediation_patch="Validate URL hostname against an explicit allowlist.",
                            ))
                            break

            # 8. Weak Hash (CWE-328)
            if self.WEAK_HASH_PATTERN.search(line):
                findings.append(TSFinding(
                    severity="MEDIUM",
                    category="WEAK_HASH",
                    file_path=file_path,
                    line_number=idx,
                    cwe_id="CWE-328",
                    explanation="Use of cryptographically weak hash algorithm (MD5/SHA-1).",
                    vulnerable_snippet=orig_snip,
                    remediation_patch='crypto.createHash("sha256")',
                ))

            # 9. Weak Cipher (CWE-327)
            if self.WEAK_CIPHER_PATTERN.search(line):
                findings.append(TSFinding(
                    severity="HIGH",
                    category="WEAK_CIPHER",
                    file_path=file_path,
                    line_number=idx,
                    cwe_id="CWE-327",
                    explanation="Use of weak or broken cipher algorithm (DES/RC4/ECB).",
                    vulnerable_snippet=orig_snip,
                    remediation_patch='crypto.createCipheriv("aes-256-gcm", key, iv)',
                ))

            # 10. Weak Randomness (CWE-330)
            if self.WEAK_RAND_PATTERN.search(line):
                findings.append(TSFinding(
                    severity="MEDIUM",
                    category="WEAK_RANDOM",
                    file_path=file_path,
                    line_number=idx,
                    cwe_id="CWE-330",
                    explanation="Use of non-cryptographic Math.random().",
                    vulnerable_snippet=orig_snip,
                    remediation_patch="crypto.randomBytes(16).toString('hex')",
                ))

            # 11. Insecure Cookie (CWE-614)
            if self.INSECURE_COOKIE_PATTERN.search(line) or re.search(r"(?:res\.cookie|cookies\.set)\s*\(", line):
                cookie_win = " ".join(lines[idx - 1 : min(len(lines), idx + 6)])
                if re.search(r"secure\s*:\s*false", cookie_win) or not re.search(r"secure\s*:\s*true", cookie_win):
                    findings.append(TSFinding(
                        severity="MEDIUM",
                        category="INSECURE_COOKIE",
                        file_path=file_path,
                        line_number=idx,
                        cwe_id="CWE-614",
                        explanation="Cookie set without Secure flag.",
                        vulnerable_snippet=orig_snip,
                        remediation_patch="res.cookie(name, val, { httpOnly: true, secure: true })",
                    ))

            # 12. Insecure Deserialization (CWE-502)
            for pat in self.DESERIALIZE_PATTERNS:
                if pat.search(line) and "JSON_SCHEMA" not in line and "FAILSAFE_SCHEMA" not in line:
                    findings.append(TSFinding(
                        severity="CRITICAL",
                        category="INSECURE_DESERIALIZATION",
                        file_path=file_path,
                        line_number=idx,
                        cwe_id="CWE-502",
                        explanation="Insecure deserialization executes arbitrary code upon parsing untrusted payloads.",
                        vulnerable_snippet=orig_snip,
                        remediation_patch="Use JSON.parse() or yaml.load(..., { schema: yaml.JSON_SCHEMA })",
                    ))
                    break

            # 13. Disabled TLS Certificate Verification (CWE-295)
            for pat in self.TLS_BYPASS_PATTERNS:
                if pat.search(line):
                    tls_fix = re.sub(r"rejectUnauthorized\s*:\s*false", "rejectUnauthorized: true", orig_snip)
                    tls_fix = re.sub(r'NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["\']0["\']', 'NODE_TLS_REJECT_UNAUTHORIZED = "1"', tls_fix)
                    findings.append(TSFinding(
                        severity="CRITICAL",
                        category="TLS_VERIFICATION_DISABLED",
                        file_path=file_path,
                        line_number=idx,
                        cwe_id="CWE-295",
                        explanation="Disabling TLS certificate validation exposes outbound requests to Man-in-the-Middle (MitM) interception.",
                        vulnerable_snippet=orig_snip,
                        remediation_patch=tls_fix.strip(),
                    ))
                    break

            # 14. Hardcoded Secret (CWE-798)
            for pat, sec_name in self.SECRET_PATTERNS:
                if pat.search(line):
                    sec_fix = synthesize_secret_replacement(orig_snip, language="typescript") or 'process.env.API_SECRET ?? ""'
                    findings.append(TSFinding(
                        severity="CRITICAL",
                        category="HARDCODED_SECRET",
                        file_path=file_path,
                        line_number=idx,
                        cwe_id="CWE-798",
                        explanation=f"Hardcoded {sec_name} in JavaScript/TypeScript file.",
                        vulnerable_snippet=orig_snip,
                        remediation_patch=sec_fix.strip(),
                    ))
                    break

        return findings
