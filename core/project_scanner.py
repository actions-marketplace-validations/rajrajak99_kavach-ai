"""
Kavach AI — Inter-Procedural Cross-File AST Taint Analyzer
Builds project-wide symbol tables, tracks cross-file imports, and traces
data flows across modules (e.g. routes.py -> service.py -> db/queries.py).
"""

import os
import ast
import re
import zipfile
import tempfile
from pathlib import Path
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional, Set, Tuple

from core.diff_parser import DiffParser, ParsedFileDiff
from core.surgical_analyzer import SurgicalAnalyzer, PatchFinding
from core.polyglot.go_scanner import GoScanner, extract_go_sanitized_vars, _go_expr_sanitized
from core.polyglot.ts_scanner import TSScanner
from core.polyglot.terraform_scanner import TerraformScanner

@dataclass
class CrossFileTaintFinding:
    severity: str
    category: str
    source_file: str
    source_line: int
    call_file: str
    call_line: int
    sink_file: str
    sink_line: int
    sink_function: str
    tainted_param: str
    cwe_id: str
    explanation: str
    source_snippet: str
    sink_snippet: str
    remediation_patch: str

@dataclass
class FunctionSinkSignature:
    func_name: str
    file_path: str
    line_number: int
    params: List[str]
    sink_type: str        # 'SQL', 'SUBPROCESS', 'YAML', 'PICKLE'
    sink_line: int
    sink_param: str
    sink_snippet: str
    cwe_id: str

class ProjectASTScanner:
    """
    Project-wide static analyzer that builds cross-file call graphs and
    traces untrusted user input across multiple Python modules and polyglot files.
    """

    SUPPORTED_EXTS = {'.py', '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.go', '.tf'}

    def __init__(self):
        self.analyzer = SurgicalAnalyzer()
        self.diff_parser = DiffParser()
        self.go_scanner = GoScanner()
        self.ts_scanner = TSScanner()
        self.tf_scanner = TerraformScanner()

    def scan_project_directory(self, project_dir: str) -> Dict[str, Any]:
        """
        Recursively inspects a directory, running both intra-file surgical checks
        and inter-procedural cross-file taint analysis.
        """
        root_path = Path(project_dir).resolve()
        if not root_path.exists():
            return {
                "success": False,
                "error": f"Directory '{project_dir}' does not exist.",
                "files_scanned": 0,
                "file_findings": {},
                "cross_file_findings": [],
                "metrics": {"critical": 0, "security": 0, "cross_file": 0, "total": 0}
            }

        file_contents: Dict[str, str] = {}
        for p in root_path.rglob("*"):
            if p.is_file():
                ext = p.suffix.lower()
                is_manifest = any(m in p.name.lower() for m in ("requirements", "pyproject.toml", "package.json"))
                if ext in self.SUPPORTED_EXTS or is_manifest:
                    rel = str(p.relative_to(root_path)).replace("\\", "/")
                    if not self.diff_parser.is_noise_file(rel):
                        try:
                            with open(p, "r", encoding="utf-8", errors="ignore") as f:
                                file_contents[rel] = f.read()
                        except Exception:
                            pass

        return self.analyze_file_bundle(file_contents, project_name=root_path.name)

    def scan_zip_archive(self, zip_bytes: bytes, project_name: str = "uploaded_repo") -> Dict[str, Any]:
        """
        Extracts an in-memory zip archive and analyzes its files.
        """
        file_contents: Dict[str, str] = {}
        with tempfile.TemporaryDirectory() as tmpdir:
            zip_path = Path(tmpdir) / "project.zip"
            with open(zip_path, "wb") as f:
                f.write(zip_bytes)
            
            try:
                MAX_FILE_SIZE = 15 * 1024 * 1024     # 15 MB per file
                MAX_TOTAL_SIZE = 100 * 1024 * 1024  # 100 MB total uncompressed
                total_uncompressed = 0

                with zipfile.ZipFile(zip_path, 'r') as z:
                    for info in z.infolist():
                        if info.file_size > MAX_FILE_SIZE:
                            raise ValueError(f"Zip entry '{info.filename}' exceeds maximum allowed size (15MB).")
                        total_uncompressed += info.file_size
                        if total_uncompressed > MAX_TOTAL_SIZE:
                            raise ValueError("Total uncompressed zip archive exceeds maximum allowed size (100MB).")

                        norm_name = info.filename.replace("\\", "/")
                        ext = Path(norm_name).suffix.lower()
                        is_manifest = any(m in norm_name.lower() for m in ("requirements", "pyproject.toml", "package.json"))
                        if (ext in self.SUPPORTED_EXTS or is_manifest) and not self.diff_parser.is_noise_file(norm_name):
                            try:
                                content = z.read(info.filename).decode('utf-8', errors='ignore')
                                file_contents[norm_name] = content
                            except Exception:
                                pass
            except Exception as e:
                return {
                    "success": False,
                    "error": f"Invalid zip archive: {str(e)}",
                    "files_scanned": 0,
                    "file_findings": {},
                    "cross_file_findings": [],
                    "metrics": {"critical": 0, "security": 0, "cross_file": 0, "total": 0}
                }

        return self.analyze_file_bundle(file_contents, project_name=project_name)

    def analyze_file_bundle(self, file_contents: Dict[str, str], project_name: str = "project") -> Dict[str, Any]:
        """
        Executes Pass 1 (Function Sink Indexing) and Pass 2 (Cross-File Taint Tracking)
        alongside intra-file inspections.
        """
        file_findings: Dict[str, List[PatchFinding]] = {}
        total_crit = 0
        total_sec = 0
        total_perf = 0

        # Run intra-file analysis on all code files
        for fpath, code in file_contents.items():
            if not any(fpath.endswith(ext) for ext in self.SUPPORTED_EXTS):
                continue
            diff = self.diff_parser.parse_raw_snippet(fpath, code)
            res = self.analyzer.generate_pull_request_review([diff])
            findings = res.get('findings', [])

            if findings:
                file_findings[fpath] = findings
                total_crit += sum(1 for f in findings if f.severity == 'CRITICAL')
                total_sec += sum(1 for f in findings if f.severity in ('SECURITY', 'HIGH', 'MEDIUM'))
                total_perf += sum(1 for f in findings if f.severity == 'PERFORMANCE')

        # ---------------- PASS 1: BUILD FUNCTION SINK SIGNATURES (DIRECT + TRANSITIVE) ----------------
        function_signatures: Dict[str, FunctionSinkSignature] = {}
        parsed_trees: Dict[str, ast.AST] = {}
        file_imports: Dict[str, Dict[str, str]] = {}
        # Track (fpath, func_name) -> FunctionSinkSignature for transitive wrapper detection
        func_sig_by_node: Dict[Tuple[str, str], FunctionSinkSignature] = {}

        def _collect_imports(tree: ast.AST) -> Dict[str, str]:
            imp: Dict[str, str] = {}
            for n in ast.walk(tree):
                if isinstance(n, ast.ImportFrom):
                    mod = (n.module or "").strip(".")
                    for alias in n.names:
                        local_name = alias.asname or alias.name
                        imp[local_name] = f"{mod}.{alias.name}" if mod else alias.name
                elif isinstance(n, ast.Import):
                    for alias in n.names:
                        local_name = alias.asname or alias.name
                        imp[local_name] = alias.name
            return imp

        def _register_sig(fpath: str, func_name: str, sig: FunctionSinkSignature) -> None:
            func_sig_by_node[(fpath, func_name)] = sig
            function_signatures[func_name] = sig
            stem_key = Path(fpath).stem + "." + func_name
            function_signatures[stem_key] = sig
            mod_dotted = fpath.rsplit(".", 1)[0].replace("/", ".") + "." + func_name
            function_signatures[mod_dotted] = sig

        def _resolve_callee(callee: str, imp: Dict[str, str]) -> Optional[FunctionSinkSignature]:
            candidates = [imp.get(callee, callee), callee]
            if "." in callee:
                base, attr = callee.split(".", 1)
                if base in imp:
                    candidates.insert(0, f"{imp[base]}.{attr}")
            for c in candidates:
                if c in function_signatures:
                    return function_signatures[c]
                # Fallback to suffix match when package prefix differs
                short = c.split(".")[-1]
                if short in function_signatures and "." not in c:
                    return function_signatures[short]
                if "." in c:
                    tail = ".".join(c.split(".")[-2:])
                    if tail in function_signatures:
                        return function_signatures[tail]
            return None

        # Pass 1a: Direct sinks in Python functions (sync & async)
        for fpath, code in file_contents.items():
            if not fpath.endswith(".py"):
                continue
            try:
                tree = ast.parse(code)
                parsed_trees[fpath] = tree
                file_imports[fpath] = _collect_imports(tree)
                lines = code.splitlines()

                for node in ast.walk(tree):
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        func_params = [arg.arg for arg in node.args.args]
                        for sub in ast.walk(node):
                            if isinstance(sub, ast.Call):
                                sink_info = self._detect_sink_param(sub, func_params, lines)
                                if sink_info:
                                    stype, sline, sparam, ssnippet, cwe = sink_info
                                    sig = FunctionSinkSignature(
                                        func_name=node.name,
                                        file_path=fpath,
                                        line_number=node.lineno,
                                        params=func_params,
                                        sink_type=stype,
                                        sink_line=sline,
                                        sink_param=sparam,
                                        sink_snippet=ssnippet,
                                        cwe_id=cwe,
                                    )
                                    _register_sig(fpath, node.name, sig)
                                    break
            except Exception:
                continue

        # Pass 1b: Transitive multi-hop propagation (e.g. routes.py -> services/auth.py -> db/repo.py)
        for _ in range(3):
            added = False
            for fpath, tree in parsed_trees.items():
                imp = file_imports.get(fpath, {})
                for node in ast.walk(tree):
                    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        continue
                    if (fpath, node.name) in func_sig_by_node:
                        continue
                    func_params = [arg.arg for arg in node.args.args]
                    if not func_params:
                        continue
                    for sub in ast.walk(node):
                        if not isinstance(sub, ast.Call):
                            continue
                        callee_name = None
                        if isinstance(sub.func, ast.Name):
                            callee_name = sub.func.id
                        elif isinstance(sub.func, ast.Attribute) and isinstance(sub.func.value, ast.Name):
                            callee_name = f"{sub.func.value.id}.{sub.func.attr}"
                        if not callee_name:
                            continue
                        target_sig = _resolve_callee(callee_name, imp)
                        if target_sig and target_sig.file_path != fpath:
                            # Check if any parameter of this wrapper flows into target_sig's sink_param
                            passed_arg = self._get_passed_arg_for_param(sub, target_sig)
                            if passed_arg is not None:
                                matching_param = next(
                                    (p for p in func_params if any(isinstance(s, ast.Name) and s.id == p for s in ast.walk(passed_arg))),
                                    None,
                                )
                                if matching_param:
                                    sig = FunctionSinkSignature(
                                        func_name=node.name,
                                        file_path=fpath,
                                        line_number=node.lineno,
                                        params=func_params,
                                        sink_type=target_sig.sink_type,
                                        sink_line=target_sig.sink_line,
                                        sink_param=matching_param,
                                        sink_snippet=target_sig.sink_snippet,
                                        cwe_id=target_sig.cwe_id,
                                    )
                                    sig.ultimate_sink_file = getattr(target_sig, "ultimate_sink_file", target_sig.file_path)  # type: ignore[attr-defined]
                                    sig.ultimate_sink_func = getattr(target_sig, "ultimate_sink_func", target_sig.func_name)  # type: ignore[attr-defined]
                                    _register_sig(fpath, node.name, sig)
                                    added = True
                                    break
            if not added:
                break

        # ---------------- PASS 2: CALL GRAPH & CROSS-FILE TAINT TRACE ----------------
        cross_file_findings: List[CrossFileTaintFinding] = []
        seen_cross_keys: Set[Tuple[str, int, str, int]] = set()

        for fpath, tree in parsed_trees.items():
            lines = file_contents[fpath].splitlines()
            imported_functions = file_imports.get(fpath, {})

            # Collect pure constant variable assignments in this module to avoid false-positive cross-file taint
            const_vars: Set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
                    for t in node.targets:
                        if isinstance(t, ast.Name):
                            const_vars.add(t.id)

            # Track which lines belong to pure forwarding wrappers already registered in func_sig_by_node
            wrapper_lines: Set[int] = set()
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and (fpath, node.name) in func_sig_by_node:
                    # Only treat as intermediate wrapper if its body has NO request/input source call
                    fn_src = "\n".join(lines[node.lineno - 1 : getattr(node, "end_lineno", node.lineno)])
                    if not re.search(r"\b(request|req|input|environ|query_params|args|form|body|headers|params)\b", fn_src):
                        for sub in ast.walk(node):
                            if hasattr(sub, "lineno"):
                                wrapper_lines.add(sub.lineno)

            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    if node.lineno in wrapper_lines:
                        continue
                    callee_name = None
                    if isinstance(node.func, ast.Name):
                        callee_name = node.func.id
                    elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                        callee_name = f"{node.func.value.id}.{node.func.attr}"

                    if callee_name:
                        sig = _resolve_callee(callee_name, imported_functions)
                        if sig and sig.file_path != fpath:
                            ultimate_sink_file = getattr(sig, "ultimate_sink_file", sig.file_path)
                            ultimate_sink_func = getattr(sig, "ultimate_sink_func", sig.func_name)
                            passed_arg = self._get_passed_arg_for_param(node, sig)
                            is_tainted = (
                                self._is_argument_tainted(passed_arg, const_vars)
                                if passed_arg is not None
                                else any(
                                    self._is_argument_tainted(a, const_vars)
                                    for a in list(node.args) + [kw.value for kw in node.keywords]
                                )
                            )

                            if is_tainted:
                                call_line = node.lineno
                                key = (fpath, call_line, ultimate_sink_file, sig.sink_line)
                                if key in seen_cross_keys:
                                    continue
                                seen_cross_keys.add(key)
                                call_snippet = lines[call_line - 1].strip() if 0 < call_line <= len(lines) else f"{callee_name}(...)"
                                via_note = (
                                    f" via wrapper '{sig.func_name}()' in '{sig.file_path}'"
                                    if ultimate_sink_file != sig.file_path
                                    else f" into imported function '{sig.func_name}()'"
                                )

                                finding = CrossFileTaintFinding(
                                    severity="CRITICAL",
                                    category=f"Cross-File Inter-Procedural {sig.sink_type} Injection (Taint Trace)",
                                    source_file=fpath,
                                    source_line=call_line,
                                    call_file=fpath,
                                    call_line=call_line,
                                    sink_file=ultimate_sink_file,
                                    sink_line=sig.sink_line,
                                    sink_function=ultimate_sink_func,
                                    tainted_param=sig.sink_param,
                                    cwe_id=sig.cwe_id,
                                    explanation=(
                                        f"Untrusted input originating in '{fpath}' at line {call_line} flows{via_note} "
                                        f"and reaches an unparameterized {sig.sink_type} sink in '{ultimate_sink_file}' at line {sig.sink_line}."
                                    ),
                                    source_snippet=call_snippet,
                                    sink_snippet=sig.sink_snippet,
                                    remediation_patch=(
                                        f"# In {fpath}: Validate or pass clean bound parameters instead of raw tainted string\n"
                                        f"# In {ultimate_sink_file}: Parameterize or sanitize sink before execution"
                                    ),
                                )
                                cross_file_findings.append(finding)

        # ---------------- PASS 3: JS / TS CROSS-FILE TAINT TRACE ----------------
        cross_file_findings.extend(self._scan_js_ts_cross_file(file_contents))

        # ---------------- PASS 4: GO CROSS-FILE TAINT TRACE ----------------
        cross_file_findings.extend(self._scan_go_cross_file(file_contents))

        total_crit += len(cross_file_findings)
        total_issues = total_crit + total_sec + total_perf

        return {
            "success": True,
            "project_name": project_name,
            "files_scanned": len(file_contents),
            "file_findings": file_findings,
            "cross_file_findings": cross_file_findings,
            "file_contents": file_contents,
            "metrics": {
                "critical": total_crit,
                "security": total_sec,
                "performance": total_perf,
                "cross_file": len(cross_file_findings),
                "total": total_issues
            }
        }

    def _detect_sink_param(self, call_node: ast.Call, func_params: List[str], lines: List[str]) -> Optional[Tuple[str, int, str, str, str]]:
        """
        Determines if a Call node acts as an unparameterized sink for any function parameter.
        """
        # SQL sinks (cursor.execute, session.execute, raw)
        if isinstance(call_node.func, ast.Attribute) and call_node.func.attr in ("execute", "executemany", "raw", "text"):
            if call_node.args:
                arg0 = call_node.args[0]
                # Static string constants are 100% safe (e.g. cursor.execute("SELECT 1"))
                if isinstance(arg0, ast.Constant):
                    return None
                # SQLAlchemy text("SELECT 1") with static literal is safe
                if isinstance(arg0, ast.Call) and getattr(arg0.func, "id", getattr(arg0.func, "attr", None)) in ("text", "literal_column"):
                    if arg0.args and isinstance(arg0.args[0], ast.Constant):
                        return None

                for p in func_params:
                    # Exclude database connection/session handles
                    if p.lower() in ("db", "session", "conn", "connection", "cursor", "engine", "self", "cls"):
                        continue
                    # Parameter passed directly as SQL string without tuple
                    if (isinstance(arg0, ast.Name) and arg0.id == p) or any(isinstance(sub, ast.Name) and sub.id == p for sub in ast.walk(arg0)):
                        ln = call_node.lineno
                        snip = lines[ln - 1].strip() if 0 < ln <= len(lines) else f"execute({p})"
                        return ("SQL", ln, p, snip, "CWE-89")

        # Subprocess / OS command sinks
        if isinstance(call_node.func, ast.Attribute) and call_node.func.attr in ("system", "popen"):
            if call_node.args:
                for p in func_params:
                    if any(isinstance(sub, ast.Name) and sub.id == p for sub in ast.walk(call_node.args[0])):
                        ln = call_node.lineno
                        snip = lines[ln - 1].strip() if 0 < ln <= len(lines) else f"system({p})"
                        return ("Command", ln, p, snip, "CWE-78")

        if isinstance(call_node.func, ast.Attribute) and call_node.func.attr in ("run", "Popen", "call"):
            has_shell = any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in call_node.keywords)
            if has_shell and call_node.args:
                for p in func_params:
                    if any(isinstance(sub, ast.Name) and sub.id == p for sub in ast.walk(call_node.args[0])):
                        ln = call_node.lineno
                        snip = lines[ln - 1].strip() if 0 < ln <= len(lines) else f"subprocess.{call_node.func.attr}({p}, ...)"
                        return ("Command", ln, p, snip, "CWE-78")

        # Insecure Deserialization sinks
        if isinstance(call_node.func, ast.Attribute) and call_node.func.attr in ("load", "loads"):
            is_deser = False
            if isinstance(call_node.func.value, ast.Name) and call_node.func.value.id in ("pickle", "yaml", "_pickle"):
                is_deser = True
            if is_deser and call_node.args:
                for p in func_params:
                    if any(isinstance(sub, ast.Name) and sub.id == p for sub in ast.walk(call_node.args[0])):
                        ln = call_node.lineno
                        snip = lines[ln - 1].strip() if 0 < ln <= len(lines) else f"deserialize({p})"
                        return ("Deserialization", ln, p, snip, "CWE-502")

        # Dynamic eval/exec sinks (CWE-95)
        if isinstance(call_node.func, ast.Name) and call_node.func.id in ("eval", "exec") and call_node.args:
            arg0 = call_node.args[0]
            if not isinstance(arg0, ast.Constant):
                for p in func_params:
                    if any(isinstance(sub, ast.Name) and sub.id == p for sub in ast.walk(arg0)):
                        ln = call_node.lineno
                        snip = lines[ln - 1].strip() if 0 < ln <= len(lines) else f"{call_node.func.id}({p})"
                        return ("Code Execution", ln, p, snip, "CWE-95")

        # SSRF sinks (CWE-918)
        if isinstance(call_node.func, ast.Attribute) and call_node.func.attr in ("get", "post", "put", "delete", "request", "urlopen"):
            if isinstance(call_node.func.value, ast.Name) and call_node.func.value.id in ("requests", "httpx", "urllib"):
                url_arg = call_node.args[0] if call_node.args else next((kw.value for kw in call_node.keywords if kw.arg == "url"), None)
                if url_arg is not None and not isinstance(url_arg, ast.Constant):
                    for p in func_params:
                        if any(isinstance(sub, ast.Name) and sub.id == p for sub in ast.walk(url_arg)):
                            ln = call_node.lineno
                            snip = lines[ln - 1].strip() if 0 < ln <= len(lines) else f"requests.{call_node.func.attr}({p})"
                            return ("SSRF", ln, p, snip, "CWE-918")

        # Path Traversal sinks (CWE-22)
        if isinstance(call_node.func, ast.Name) and call_node.func.id in ("open", "send_file", "FileResponse") and call_node.args:
            path_arg = call_node.args[0]
            if not isinstance(path_arg, ast.Constant):
                for p in func_params:
                    if any(isinstance(sub, ast.Name) and sub.id == p for sub in ast.walk(path_arg)):
                        ln = call_node.lineno
                        snip = lines[ln - 1].strip() if 0 < ln <= len(lines) else f"open({p})"
                        return ("Path Traversal", ln, p, snip, "CWE-22")

        return None

    def _get_passed_arg_for_param(self, call_node: ast.Call, sig: FunctionSinkSignature) -> Optional[ast.AST]:
        """Returns the AST expression passed to `sig.sink_param` at `call_node`."""
        for kw in call_node.keywords:
            if kw.arg == sig.sink_param:
                return kw.value
        try:
            idx = sig.params.index(sig.sink_param)
        except ValueError:
            return None
        if 0 <= idx < len(call_node.args):
            return call_node.args[idx]
        # Account for `self`/`cls` method calls
        if sig.params and sig.params[0] in ("self", "cls") and 0 <= idx - 1 < len(call_node.args):
            return call_node.args[idx - 1]
        return None

    @staticmethod
    def _extract_call_args(text: str, open_paren_idx: int) -> Optional[List[str]]:
        """Extracts top-level comma-separated arguments starting at '('."""
        if open_paren_idx < 0 or open_paren_idx >= len(text) or text[open_paren_idx] != "(":
            return None
        depth = 0
        in_quote: Optional[str] = None
        escaped = False
        cur: List[str] = []
        args: List[str] = []
        for ch in text[open_paren_idx + 1 :]:
            if escaped:
                cur.append(ch)
                escaped = False
                continue
            if ch == "\\" and in_quote in ('"', "'", "`"):
                cur.append(ch)
                escaped = True
                continue
            if in_quote:
                cur.append(ch)
                if ch == in_quote:
                    in_quote = None
                continue
            if ch in ('"', "'", "`"):
                in_quote = ch
                cur.append(ch)
                continue
            if ch in ("(", "[", "{"):
                depth += 1
                cur.append(ch)
            elif ch in (")", "]", "}"):
                if depth == 0 and ch == ")":
                    arg_str = "".join(cur).strip()
                    if arg_str:
                        args.append(arg_str)
                    return args
                if depth > 0:
                    depth -= 1
                cur.append(ch)
            elif ch == "," and depth == 0:
                args.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
        return None

    @staticmethod
    def _resolve_relative_module(caller_path: str, import_spec: str, all_paths: Set[str], exts: Tuple[str, ...]) -> Optional[str]:
        """Resolves a relative JS/TS import specifier to a file path in the bundle."""
        if not import_spec.startswith("."):
            return None
        caller_dir = Path(caller_path).parent
        base = (caller_dir / import_spec).as_posix()
        # Normalize '..' segments manually on POSIX paths
        parts: List[str] = []
        for seg in base.split("/"):
            if seg in ("", "."):
                continue
            if seg == "..":
                if parts:
                    parts.pop()
            else:
                parts.append(seg)
        norm_base = "/".join(parts)
        candidates = [norm_base] + [norm_base + ext for ext in exts] + [norm_base + "/index" + ext for ext in exts]
        for cand in candidates:
            if cand in all_paths:
                return cand
        return None

    def _scan_js_ts_cross_file(self, file_contents: Dict[str, str]) -> List[CrossFileTaintFinding]:
        """Inter-procedural sink indexer & multi-hop caller tracer for JS/TS modules."""
        js_exts = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
        all_js_paths = {p for p in file_contents if p.lower().endswith(js_exts)}
        # (fpath, func_name) -> sink metadata dict
        js_sinks: Dict[Tuple[str, str], Dict[str, Any]] = {}
        js_funcs: Dict[Tuple[str, str], Tuple[int, int, List[str], str]] = {}
        findings: List[CrossFileTaintFinding] = []

        fn_re = re.compile(
            r"^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\(([^)]*)\)"
        )
        arrow_re = re.compile(
            r"^\s*(?:export\s+)?(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(?:async\s+)?\(([^)]*)\)\s*(?::[^=]+)?=>"
        )

        def _parse_js_params(raw: str) -> List[str]:
            return [p.strip().split(":")[0].split("=")[0].strip() for p in raw.split(",") if p.strip()]

        # Pass 1a: Collect functions and direct sinks
        for fpath in sorted(all_js_paths):
            code = file_contents[fpath]
            lines = code.splitlines()
            is_exported_module = "export " in code or "module.exports" in code
            for idx, line in enumerate(lines):
                m = fn_re.match(line) or arrow_re.match(line)
                if not m:
                    continue
                fname = m.group(1)
                raw_params = _parse_js_params(m.group(2))
                if not raw_params:
                    continue
                end_idx = min(len(lines), idx + 40)
                body_lines = lines[idx:end_idx]
                body_text = "\n".join(body_lines)
                js_funcs[(fpath, fname)] = (idx + 1, end_idx, raw_params, body_text)
                if not (is_exported_module or "export " in line):
                    continue
                has_child_process = "child_process" in code
                for p in raw_params:
                    sink_match = None
                    p_re = re.compile(rf"\b{re.escape(p)}\b")
                    for offset, bline in enumerate(body_lines):
                        if not p_re.search(bline):
                            continue
                        if re.search(r"(?:query|raw|queryRawUnsafe|executeRawUnsafe)\s*\(", bline) and re.search(r"(\$\{|\+)", bline):
                            sink_match = (idx + offset + 1, "SQL", "CWE-89", bline.strip(), p)
                            break
                        m_cmd = re.search(r"(?:child_?[pP]rocess\.(?:exec|execSync)|(?<!\.)\b(?:exec|execSync))\s*\(", bline)
                        if m_cmd and has_child_process:
                            cmd_args = self._extract_call_args(bline, m_cmd.end() - 1) or []
                            if cmd_args and p_re.search(cmd_args[0]):
                                sink_match = (idx + offset + 1, "Command", "CWE-78", bline.strip(), p)
                                break
                        m_fetch = re.search(r"(?<!\.)\bfetch\s*\(|\baxios\.(?:get|post|request)\s*\(", bline)
                        if m_fetch:
                            f_args = self._extract_call_args(bline, m_fetch.end() - 1) or []
                            if f_args and p_re.search(f_args[0]) and not re.match(r"^[`\"']/", f_args[0].strip()):
                                sink_match = (idx + offset + 1, "SSRF", "CWE-918", bline.strip(), p)
                                break
                        m_fs = re.search(r"\bfs\.(?:readFile|readFileSync|writeFile|writeFileSync)\s*\(", bline)
                        if m_fs:
                            fs_args = self._extract_call_args(bline, m_fs.end() - 1) or []
                            if fs_args and p_re.search(fs_args[0]):
                                sink_match = (idx + offset + 1, "Path Traversal", "CWE-22", bline.strip(), p)
                                break
                    if sink_match:
                        js_sinks[(fpath, fname)] = {
                            "file": fpath,
                            "func": fname,
                            "sink_line": sink_match[0],
                            "sink_type": sink_match[1],
                            "cwe_id": sink_match[2],
                            "sink_snippet": sink_match[3],
                            "sink_param": sink_match[4],
                            "params": raw_params,
                            "ultimate_file": fpath,
                            "ultimate_func": fname,
                        }
                        break

        if not js_sinks:
            return findings

        def _collect_js_imports(caller_path: str, code: str) -> Tuple[Dict[str, Optional[str]], Dict[str, Optional[str]]]:
            named: Dict[str, Optional[str]] = {}
            namespaces: Dict[str, Optional[str]] = {}
            # Named ES imports: import { a, b as c } from './mod'
            for m in re.finditer(r"import\s*\{([^}]+)\}\s*from\s*[\"']([^\"']+)[\"']", code):
                target_file = self._resolve_relative_module(caller_path, m.group(2), all_js_paths, js_exts)
                for item in m.group(1).split(","):
                    parts = [x.strip() for x in item.strip().split(" as ")]
                    orig = parts[0]
                    alias = parts[-1] if parts else orig
                    if alias:
                        named[alias] = target_file
            # Namespace or default ES imports: import * as ns from './mod' | import ns from './mod'
            for m in re.finditer(r"import\s+(?:\*\s+as\s+)?([a-zA-Z_$][a-zA-Z0-9_$]*)\s+from\s*[\"']([^\"']+)[\"']", code):
                target_file = self._resolve_relative_module(caller_path, m.group(2), all_js_paths, js_exts)
                namespaces[m.group(1)] = target_file
            # CommonJS require: const { a } = require('./mod') or const ns = require('./mod')
            for m in re.finditer(r"(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\s*\(\s*[\"']([^\"']+)[\"']\s*\)", code):
                target_file = self._resolve_relative_module(caller_path, m.group(2), all_js_paths, js_exts)
                for item in m.group(1).split(","):
                    name = item.strip().split(":")[-1].strip()
                    if name:
                        named[name] = target_file
            for m in re.finditer(r"(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*require\s*\(\s*[\"']([^\"']+)[\"']\s*\)", code):
                target_file = self._resolve_relative_module(caller_path, m.group(2), all_js_paths, js_exts)
                namespaces[m.group(1)] = target_file
            return named, namespaces

        def _match_js_sink(fname: str, target_file: Optional[str], caller_file: str) -> Optional[Dict[str, Any]]:
            if target_file and (target_file, fname) in js_sinks:
                return js_sinks[(target_file, fname)]
            for (sfile, sfname), meta in js_sinks.items():
                if sfname == fname and sfile != caller_file and target_file is None:
                    return meta
            return None

        # Pass 1b: Transitive JS/TS forwarding wrappers (up to 2 hops)
        wrapper_fn_lines: Dict[str, Set[int]] = {}
        for _ in range(2):
            added = False
            for (fpath, fname), (start_ln, end_ln, params, body_text) in js_funcs.items():
                if (fpath, fname) in js_sinks:
                    continue
                named_imp, ns_imp = _collect_js_imports(fpath, file_contents[fpath])
                for offset, bline in enumerate(body_text.splitlines()):
                    for m in re.finditer(r"(?:([a-zA-Z_$][a-zA-Z0-9_$]*)\.)?([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\(", bline):
                        ns_name, call_name = m.group(1), m.group(2)
                        target_file = ns_imp.get(ns_name) if ns_name else named_imp.get(call_name)
                        if ns_name and ns_name not in ns_imp:
                            continue
                        if not ns_name and call_name not in named_imp:
                            continue
                        target_sink = _match_js_sink(call_name, target_file, fpath)
                        if not target_sink:
                            continue
                        args = self._extract_call_args(bline, m.end() - 1)
                        if not args:
                            continue
                        p_idx = target_sink["params"].index(target_sink["sink_param"]) if target_sink["sink_param"] in target_sink["params"] else 0
                        if p_idx < len(args):
                            arg_expr = args[p_idx]
                            matched_p = next((p for p in params if re.search(rf"\b{re.escape(p)}\b", arg_expr)), None)
                            if matched_p:
                                js_sinks[(fpath, fname)] = {
                                    "file": fpath,
                                    "func": fname,
                                    "sink_line": target_sink["sink_line"],
                                    "sink_type": target_sink["sink_type"],
                                    "cwe_id": target_sink["cwe_id"],
                                    "sink_snippet": target_sink["sink_snippet"],
                                    "sink_param": matched_p,
                                    "params": params,
                                    "ultimate_file": target_sink["ultimate_file"],
                                    "ultimate_func": target_sink["ultimate_func"],
                                }
                                if not re.search(r"\b(?:req|request|params|searchParams|body|query)\b", body_text):
                                    wrapper_fn_lines.setdefault(fpath, set()).update(range(start_ln, end_ln + 1))
                                added = True
                                break
                    if (fpath, fname) in js_sinks:
                        break
            if not added:
                break

        # Pass 2: Caller trace across JS/TS files
        seen_keys: Set[Tuple[str, int, str, int]] = set()
        for fpath in sorted(all_js_paths):
            code = file_contents[fpath]
            lines = code.splitlines()
            named_imp, ns_imp = _collect_js_imports(fpath, code)
            if not named_imp and not ns_imp:
                continue
            const_literals: Set[str] = set()
            for m in re.finditer(r"\b(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(?:[\"'][^\"']*[\"']|\d+|true|false|null|undefined)\s*;?", code):
                const_literals.add(m.group(1))
            skip_lines = wrapper_fn_lines.get(fpath, set())

            for idx, line in enumerate(lines, 1):
                if idx in skip_lines:
                    continue
                for m in re.finditer(r"(?:([a-zA-Z_$][a-zA-Z0-9_$]*)\.)?([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\(", line):
                    ns_name, call_name = m.group(1), m.group(2)
                    if ns_name:
                        if ns_name not in ns_imp:
                            continue
                        target_file = ns_imp[ns_name]
                    else:
                        if call_name not in named_imp:
                            continue
                        target_file = named_imp[call_name]

                    meta = _match_js_sink(call_name, target_file, fpath)
                    if not meta:
                        continue
                    args = self._extract_call_args(line, m.end() - 1)
                    if not args:
                        continue
                    p_idx = meta["params"].index(meta["sink_param"]) if meta["sink_param"] in meta["params"] else 0
                    if p_idx >= len(args):
                        continue
                    arg_expr = args[p_idx].strip()
                    if (
                        re.match(r"^(?:[\"'][^\"']*[\"']|`[^`$]*`|\d+|true|false|null|undefined)$", arg_expr)
                        or arg_expr in const_literals
                        or re.match(r"^(?:Number|parseInt|parseFloat|Boolean|encodeURIComponent|DOMPurify\.sanitize)\s*\(", arg_expr)
                    ):
                        continue

                    u_file = meta["ultimate_file"]
                    u_line = meta["sink_line"]
                    key = (fpath, idx, u_file, u_line)
                    if key in seen_keys:
                        continue
                    seen_keys.add(key)
                    via = f" via wrapper '{call_name}()' in '{meta['file']}'" if u_file != meta["file"] else f" into imported function '{call_name}()'"
                    findings.append(CrossFileTaintFinding(
                        severity="CRITICAL",
                        category=f"Cross-File Inter-Procedural {meta['sink_type']} Injection (JS/TS Taint Trace)",
                        source_file=fpath,
                        source_line=idx,
                        call_file=fpath,
                        call_line=idx,
                        sink_file=u_file,
                        sink_line=u_line,
                        sink_function=meta["ultimate_func"],
                        tainted_param=meta["sink_param"],
                        cwe_id=meta["cwe_id"],
                        explanation=(
                            f"Untrusted argument '{arg_expr}' in '{fpath}:{idx}' flows{via} "
                            f"and reaches a {meta['sink_type']} sink in '{u_file}:{u_line}'."
                        ),
                        source_snippet=line.strip(),
                        sink_snippet=meta["sink_snippet"],
                        remediation_patch=(
                            f"// In {fpath}: Validate input before calling {call_name}()\n"
                            f"// In {u_file}: Use parameterized or sanitized sink API"
                        ),
                    ))
        return findings

    def _scan_go_cross_file(self, file_contents: Dict[str, str]) -> List[CrossFileTaintFinding]:
        """Inter-procedural cross-file & multi-hop taint analyzer for Go packages."""
        go_paths = sorted(p for p in file_contents if p.lower().endswith(".go"))
        if len(go_paths) < 2:
            return []

        ignore_params = {"db", "tx", "gormDB", "ctx", "w", "r", "c", "req", "res", "logger", "log"}
        pkg_by_file: Dict[str, str] = {}
        imports_by_file: Dict[str, Dict[str, str]] = {}
        consts_by_file: Dict[str, Set[str]] = {}
        sanitized_by_file: Dict[str, Set[str]] = {}
        # (fpath, func_name) -> (start_line, end_line, params, body_lines)
        go_funcs: Dict[Tuple[str, str], Tuple[int, int, List[str], List[str]]] = {}
        # (fpath, func_name) -> sink metadata
        go_sinks: Dict[Tuple[str, str], Dict[str, Any]] = {}

        def _parse_go_params(raw: str) -> List[str]:
            names: List[str] = []
            pending: List[str] = []
            for part in raw.split(","):
                tokens = part.strip().split()
                if not tokens:
                    continue
                if len(tokens) == 1:
                    pending.append(tokens[0])
                else:
                    pending.append(tokens[0])
                    names.extend(pending)
                    pending = []
            if pending:
                names.extend(pending)
            return [n.lstrip("*") for n in names if n and n != "_"]

        def _parse_go_imports(code: str) -> Dict[str, str]:
            imps: Dict[str, str] = {}
            for m in re.finditer(r'^\s*import\s+(?:([a-zA-Z_][a-zA-Z0-9_]*|\.)\s+)?"([^"]+)"', code, re.MULTILINE):
                path = m.group(2)
                alias = m.group(1) or path.rsplit("/", 1)[-1]
                imps[alias] = path
            for blk in re.finditer(r'import\s*\((.*?)\)', code, re.DOTALL):
                for line in blk.group(1).splitlines():
                    lm = re.match(r'^\s*(?:([a-zA-Z_][a-zA-Z0-9_]*|\.)\s+)?"([^"]+)"', line)
                    if lm:
                        path = lm.group(2)
                        alias = lm.group(1) or path.rsplit("/", 1)[-1]
                        imps[alias] = path
            return imps

        def _extract_go_functions(code: str) -> List[Tuple[str, int, int, List[str], List[str]]]:
            lines = code.splitlines()
            results: List[Tuple[str, int, int, List[str], List[str]]] = []
            fn_hdr = re.compile(r'^\s*func\s+(?:\([^)]+\)\s*)?([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]*)\)')
            i = 0
            while i < len(lines):
                m = fn_hdr.match(lines[i])
                if not m:
                    i += 1
                    continue
                fname = m.group(1)
                params = _parse_go_params(m.group(2))
                depth = 0
                opened = False
                end_i = i
                for j in range(i, len(lines)):
                    depth += lines[j].count("{") - lines[j].count("}")
                    if "{" in lines[j]:
                        opened = True
                    if opened and depth <= 0:
                        end_i = j
                        break
                    end_i = j
                results.append((fname, i + 1, end_i + 1, params, lines[i : end_i + 1]))
                i = end_i + 1
            return results

        # Pass 1a: Index Go packages, imports, constants, sanitizers, and direct sinks
        for fpath in go_paths:
            code = file_contents[fpath]
            pm = re.search(r'^\s*package\s+([a-zA-Z_][a-zA-Z0-9_]*)', code, re.MULTILINE)
            pkg_by_file[fpath] = pm.group(1) if pm else Path(fpath).parent.name
            imports_by_file[fpath] = _parse_go_imports(code)
            sanitized_by_file[fpath] = extract_go_sanitized_vars(code)
            consts: Set[str] = set()
            for cm in re.finditer(r'^\s*const\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=', code, re.MULTILINE):
                consts.add(cm.group(1))
            consts_by_file[fpath] = consts

            for fname, start_ln, end_ln, params, body_lines in _extract_go_functions(code):
                go_funcs[(fpath, fname)] = (start_ln, end_ln, params, body_lines)
                body_code = "\n".join(body_lines)
                fn_sanitized = extract_go_sanitized_vars(body_code)
                candidate_params = [p for p in params if p not in ignore_params and p not in fn_sanitized]
                if not candidate_params:
                    continue

                for p in candidate_params:
                    sink_hit = None
                    for offset, bline in enumerate(body_lines):
                        if bline.strip().startswith("//") or not re.search(rf"\b{re.escape(p)}\b", bline):
                            continue
                        if _go_expr_sanitized(bline, fn_sanitized):
                            continue
                        ln = start_ln + offset
                        if re.search(r"\.(?:Query|Exec|QueryRow|QueryContext|ExecContext|QueryRowContext|Raw)\s*\(", bline) and (
                            "fmt.Sprintf" in bline or "+" in bline
                        ):
                            sink_hit = (ln, "SQL", "CWE-89", bline.strip())
                            break
                        if re.search(r"\bexec\.Command(?:Context)?\s*\(", bline) and (
                            re.search(r'["`\'](?:-c|sh|bash|cmd)["`\']', bline) or "fmt.Sprintf" in bline
                        ):
                            sink_hit = (ln, "Command", "CWE-78", bline.strip())
                            break
                        if re.search(r"\bhttp\.(?:Get|Post|Head|NewRequest(?:WithContext)?)\s*\(", bline):
                            sink_hit = (ln, "SSRF", "CWE-918", bline.strip())
                            break
                        if re.search(r"\b(?:os\.(?:Open|ReadFile|Create|WriteFile)|ioutil\.ReadFile|http\.ServeFile)\s*\(", bline):
                            sink_hit = (ln, "Path Traversal", "CWE-22", bline.strip())
                            break
                    if sink_hit:
                        go_sinks[(fpath, fname)] = {
                            "file": fpath,
                            "pkg": pkg_by_file[fpath],
                            "func": fname,
                            "sink_line": sink_hit[0],
                            "sink_type": sink_hit[1],
                            "cwe_id": sink_hit[2],
                            "sink_snippet": sink_hit[3],
                            "sink_param": p,
                            "params": params,
                            "ultimate_file": fpath,
                            "ultimate_func": fname,
                        }
                        break

        if not go_sinks:
            return []

        def _resolve_go_sink(caller_file: str, pkg_alias: Optional[str], fname: str) -> Optional[Dict[str, Any]]:
            caller_pkg = pkg_by_file.get(caller_file, "")
            caller_imps = imports_by_file.get(caller_file, {})
            if pkg_alias:
                imp_path = caller_imps.get(pkg_alias)
                for (sfile, sfname), meta in go_sinks.items():
                    if sfname != fname or sfile == caller_file:
                        continue
                    sdir = Path(sfile).parent.as_posix()
                    spkg = meta["pkg"]
                    if imp_path and (imp_path == sdir or imp_path.endswith("/" + sdir) or imp_path.rsplit("/", 1)[-1] == spkg):
                        return meta
                    if pkg_alias == spkg:
                        return meta
                return None
            # Same-package or dot-imported call
            for (sfile, sfname), meta in go_sinks.items():
                if sfname == fname and sfile != caller_file:
                    if meta["pkg"] == caller_pkg or "." in caller_imps:
                        return meta
            return None

        # Pass 1b: Transitive Go wrappers (e.g. handler -> service -> repo)
        wrapper_lines_by_file: Dict[str, Set[int]] = {}
        for _ in range(3):
            added = False
            for (fpath, fname), (start_ln, end_ln, params, body_lines) in go_funcs.items():
                if (fpath, fname) in go_sinks or not params:
                    continue
                body_code = "\n".join(body_lines)
                for offset, bline in enumerate(body_lines):
                    for m in re.finditer(r"\b(?:([a-zA-Z_][a-zA-Z0-9_]*)\.)?([A-Z][a-zA-Z0-9_]*)\s*\(", bline):
                        pkg_alias, callee = m.group(1), m.group(2)
                        target = _resolve_go_sink(fpath, pkg_alias, callee)
                        if not target:
                            continue
                        args = self._extract_call_args(bline, m.end() - 1)
                        if not args:
                            continue
                        p_idx = target["params"].index(target["sink_param"]) if target["sink_param"] in target["params"] else 0
                        if p_idx < len(args):
                            arg_expr = args[p_idx]
                            matched_p = next(
                                (p for p in params if p not in ignore_params and re.search(rf"\b{re.escape(p)}\b", arg_expr)),
                                None,
                            )
                            if matched_p:
                                go_sinks[(fpath, fname)] = {
                                    "file": fpath,
                                    "pkg": pkg_by_file[fpath],
                                    "func": fname,
                                    "sink_line": target["sink_line"],
                                    "sink_type": target["sink_type"],
                                    "cwe_id": target["cwe_id"],
                                    "sink_snippet": target["sink_snippet"],
                                    "sink_param": matched_p,
                                    "params": params,
                                    "ultimate_file": target["ultimate_file"],
                                    "ultimate_func": target["ultimate_func"],
                                }
                                if not re.search(r"\.(?:Query|Param|FormValue|PostFormValue|URL\.Query|Header\.Get|BindJSON)\b", body_code):
                                    wrapper_lines_by_file.setdefault(fpath, set()).update(range(start_ln, end_ln + 1))
                                added = True
                                break
                    if (fpath, fname) in go_sinks:
                        break
            if not added:
                break

        # Pass 2: Caller trace across Go files
        findings: List[CrossFileTaintFinding] = []
        seen_keys: Set[Tuple[str, int, str, int]] = set()
        for fpath in go_paths:
            code = file_contents[fpath]
            lines = code.splitlines()
            consts = consts_by_file.get(fpath, set())
            sanitized = sanitized_by_file.get(fpath, set())
            skip_lines = wrapper_lines_by_file.get(fpath, set())

            for idx, line in enumerate(lines, 1):
                if idx in skip_lines or line.strip().startswith("//"):
                    continue
                for m in re.finditer(r"\b(?:([a-zA-Z_][a-zA-Z0-9_]*)\.)?([A-Z][a-zA-Z0-9_]*)\s*\(", line):
                    pkg_alias, callee = m.group(1), m.group(2)
                    meta = _resolve_go_sink(fpath, pkg_alias, callee)
                    if not meta:
                        continue
                    args = self._extract_call_args(line, m.end() - 1)
                    if not args:
                        continue
                    p_idx = meta["params"].index(meta["sink_param"]) if meta["sink_param"] in meta["params"] else 0
                    if p_idx >= len(args):
                        continue
                    arg_expr = args[p_idx].strip()
                    if (
                        re.match(r'^(?:"[^"]*"|`[^`]*`|\d+|true|false|nil)$', arg_expr)
                        or arg_expr in consts
                        or _go_expr_sanitized(arg_expr, sanitized)
                    ):
                        continue

                    u_file = meta["ultimate_file"]
                    u_line = meta["sink_line"]
                    key = (fpath, idx, u_file, u_line)
                    if key in seen_keys:
                        continue
                    seen_keys.add(key)
                    via = (
                        f" via wrapper '{callee}()' in '{meta['file']}'"
                        if u_file != meta["file"]
                        else f" into '{meta['pkg']}.{callee}()'"
                    )
                    findings.append(CrossFileTaintFinding(
                        severity="CRITICAL",
                        category=f"Cross-File Inter-Procedural {meta['sink_type']} Injection (Go Taint Trace)",
                        source_file=fpath,
                        source_line=idx,
                        call_file=fpath,
                        call_line=idx,
                        sink_file=u_file,
                        sink_line=u_line,
                        sink_function=meta["ultimate_func"],
                        tainted_param=meta["sink_param"],
                        cwe_id=meta["cwe_id"],
                        explanation=(
                            f"Untrusted argument '{arg_expr}' in '{fpath}:{idx}' flows{via} "
                            f"and reaches a {meta['sink_type']} sink in '{u_file}:{u_line}'."
                        ),
                        source_snippet=line.strip(),
                        sink_snippet=meta["sink_snippet"],
                        remediation_patch=(
                            f"// In {fpath}: Validate or sanitize input before calling {callee}()\n"
                            f"// In {u_file}: Use parameterized SQL placeholders ($1/?) or allowlisted URLs"
                        ),
                    ))
        return findings

    def _is_argument_tainted(self, arg_node: ast.AST, const_vars: Optional[Set[str]] = None) -> bool:
        """
        Determines whether a call argument carries dynamic/tainted user input
        (f-strings, string concatenations, function calls like request.args.get(), or non-constant variables).
        """
        if isinstance(arg_node, ast.Constant):
            return False
        # Dynamic f-string or concatenation
        if isinstance(arg_node, (ast.JoinedStr, ast.BinOp)):
            return True
        # Request object or input function call
        if isinstance(arg_node, ast.Call):
            return True
        # Attribute access like request.POST, req.body
        if isinstance(arg_node, ast.Attribute):
            return True
        # Variable name (exclude ALL_CAPS constants and variables assigned static literals)
        if isinstance(arg_node, ast.Name):
            if arg_node.id.isupper() or (arg_node.id.startswith("_") and arg_node.id[1:].isupper()):
                return False
            if const_vars and arg_node.id in const_vars:
                return False
            return True
        return False
