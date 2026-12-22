import os
import sys
import json
import difflib
import argparse
from pathlib import Path
from typing import List, Dict, Any, Optional, Union, Tuple

KAVACH_VERSION = "1.6.1"

_STARTER_KAVACH_YML = """# Kavach AI Policy & Custom Rules Configuration
# Docs: https://github.com/rajrajak99/kavach-ai

exclude_paths:
  - generated/
  - migrations/

severity_overrides:
  CWE-775: PERFORMANCE

rules:
  - id: forbid-pdb-breakpoint
    pattern: '\\bpdb\\.set_trace\\s*\\('
    severity: SECURITY
    cwe_id: CWE-489
    message: "Leftover interactive debugger breakpoint detected."
    languages: [python]
    suggestion: "# Remove debugger breakpoint before committing"
"""

_STARTER_WORKFLOW_YML = """name: 🛡️ Kavach AI Security Gate

on:
  pull_request:
    branches: [ main ]
  push:
    branches: [ main ]

permissions:
  contents: read
  pull-requests: write

jobs:
  kavach-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: rajrajak99/kavach-ai@v1.6.1
        with:
          github-token: ${{ secrets.GITHUB_TOKEN }}
          fail-on: 'CRITICAL'
          heal: 'true'
"""


def init_workspace_config(
    target_dir: str = ".",
    with_workflow: bool = False,
    force: bool = False,
) -> int:
    """Scaffold starter .kavach.yml policy (and optional GitHub Actions workflow)."""
    root = Path(target_dir).resolve()
    cfg_path = root / ".kavach.yml"
    wrote_any = False

    if cfg_path.exists() and not force:
        print(f"[i] Policy file already exists (use --force to overwrite): {cfg_path}")
    else:
        cfg_path.write_text(_STARTER_KAVACH_YML, encoding="utf-8")
        print(f"[+] Created Kavach AI policy file: {cfg_path}")
        wrote_any = True

    if with_workflow:
        wf_dir = root / ".github" / "workflows"
        wf_dir.mkdir(parents=True, exist_ok=True)
        wf_path = wf_dir / "kavach.yml"
        if wf_path.exists() and not force:
            print(f"[i] Workflow already exists (use --force to overwrite): {wf_path}")
        else:
            wf_path.write_text(_STARTER_WORKFLOW_YML, encoding="utf-8")
            print(f"[+] Created GitHub Actions workflow: {wf_path}")
            wrote_any = True

    if wrote_any:
        print(f"[+] Run next: kavach . --config {cfg_path.name}")
    return 0

if sys.platform == "win32":
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from core.diff_parser import DiffParser
from core.surgical_analyzer import SurgicalAnalyzer, PatchFinding
from core.custom_rules import load_custom_policy
from core.ai_reasoner import AIReasoner, triage_finding
from core.self_healing import SelfHealingTestRunner
from core.license_manager import LicenseManager, PlanTier, verify_signed_license
from core.project_scanner import ProjectASTScanner
from core.sca_scanner import SCAScanner

CREDS_FILE = Path.home() / ".kavach" / "credentials.json"

def save_credentials(license_key: str, email: str, tier: str, expires: str) -> bool:
    """Persists authenticated credentials locally for zero-friction future scans."""
    try:
        CREDS_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(CREDS_FILE, "w", encoding="utf-8") as f:
            json.dump({
                "license_key": license_key,
                "email": email,
                "tier": tier,
                "expires": expires
            }, f, indent=2)
        if sys.platform != "win32":
            os.chmod(CREDS_FILE, 0o600)
        return True
    except Exception as e:
        print(f"Warning: Failed to save credentials to {CREDS_FILE}: {e}")
        return False

def load_persisted_license() -> Optional[str]:
    """Loads saved license key from local credentials file if present."""
    try:
        if CREDS_FILE.exists():
            with open(CREDS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data.get("license_key")
    except Exception:
        pass
    return None

def clear_credentials() -> bool:
    """Deletes local credentials file upon user logout."""
    try:
        if CREDS_FILE.exists():
            CREDS_FILE.unlink()
            return True
    except Exception:
        pass
    return False

IGNORE_DIRS = {
    'node_modules', '.git', 'venv', 'env', '.env', '__pycache__',
    '.pytest_cache', 'dist', 'build', '.idea', '.vscode', '.next', 'out', 'kavach-web'
}

SUPPORTED_EXTS = {
    '.py', '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs',
    '.cpp', '.cc', '.cxx', '.h', '.hpp', '.c',
    '.go', '.tf', '.tfvars'
}

def safe_str(text: str) -> str:
    """Strip characters incompatible with Windows console encoding."""
    return text.encode('ascii', errors='ignore').decode('ascii')

def _should_exclude_rel(candidate: Path, base_dir: Path, policy) -> bool:
    if not policy.exclude_paths:
        return False
    try:
        norm_rel = str(candidate.resolve().relative_to(base_dir.resolve())).replace("\\", "/").lower()
    except Exception:
        norm_rel = str(candidate).replace("\\", "/").lower()
    return any(ex.lower().strip("/") in norm_rel for ex in policy.exclude_paths)


def scan_path(
    target_path: Union[str, List[str]],
    output_patch: Optional[str] = None,
    explain: bool = False,
    heal: bool = False,
    test_cmd: str = "pytest",
    as_json: bool = False,
    as_sarif: bool = False,
    license_key: Optional[str] = None,
    config_path: Optional[str] = None,
    apply_fixes: bool = False,
    ai_triage: bool = False,
) -> int:
    quiet_mode = as_json or as_sarif
    is_auth, active_tier, auth_msg = LicenseManager.validate_execution_policy(license_key=license_key)
    if not is_auth:
        if quiet_mode:
            print(json.dumps({
                "error": "LICENSE_POLICY_VIOLATION",
                "tier": active_tier.value,
                "message": auth_msg,
                "upgrade_url": "https://kavach-ai.streamlit.app"
            }, indent=2))
        else:
            print("\n=======================================================")
            print(f"  [+] Kavach AI - Autonomous Security Inspector (v{KAVACH_VERSION})")
            print("=======================================================")
            print(f"[!] ACCESS BLOCKED: {auth_msg}")
            print("[+] Upgrade or activate license at: https://kavach-ai.streamlit.app\n")
        return 1

    raw_targets = [target_path] if isinstance(target_path, str) else list(target_path or ["."])
    target_objs = [Path(t) for t in raw_targets]
    missing = [str(p) for p in target_objs if not p.exists()]
    if missing:
        msg = f"Target path '{missing[0]}' does not exist."
        if quiet_mode:
            print(json.dumps({"error": msg}))
        else:
            print(f"Error: {msg}")
        return 2

    path = target_objs[0]
    policy_anchor = path if len(target_objs) == 1 else Path(".")
    policy = load_custom_policy(config_path, start_path=policy_anchor)

    files_to_scan: List[Path] = []
    seen_resolved = set()
    base_for_rel = path if (len(target_objs) == 1 and path.is_dir()) else Path.cwd()
    for t_obj in target_objs:
        if t_obj.is_file():
            ext = t_obj.suffix.lower()
            if ext in SUPPORTED_EXTS and not DiffParser.is_noise_file(t_obj.name) and not _should_exclude_rel(t_obj, base_for_rel, policy):
                res_p = t_obj.resolve()
                if res_p not in seen_resolved:
                    seen_resolved.add(res_p)
                    files_to_scan.append(t_obj)
        else:
            for root, dirs, files in os.walk(t_obj):
                dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]
                for f in files:
                    ext = Path(f).suffix.lower()
                    if ext in SUPPORTED_EXTS and not DiffParser.is_noise_file(f):
                        cand = Path(root) / f
                        if _should_exclude_rel(cand, t_obj, policy):
                            continue
                        res_p = cand.resolve()
                        if res_p not in seen_resolved:
                            seen_resolved.add(res_p)
                            files_to_scan.append(cand)

    target_display = str(path.resolve()) if len(target_objs) == 1 else f"{len(target_objs)} path(s)"
    if not quiet_mode:
        print("\n=======================================================")
        print(f"  [+] Kavach AI - Autonomous Security Inspector (v{KAVACH_VERSION})")
        print(f"  Plan: {active_tier.value} - {auth_msg}")
        print("=======================================================")
        print(f"Target: {target_display}")
        print(f"Files to inspect: {len(files_to_scan)}")
        if policy.source_path:
            print(f"Custom Policy: {policy.source_path} ({len(policy.rules)} rule(s))")
        if explain:
            print("AI Threat Intelligence Mode: ACTIVE")
        if ai_triage:
            print("Stage 2 AI Triage Judge: ACTIVE")
        if apply_fixes and not heal:
            print("In-Place Auto-Fix Mode: ACTIVE (Syntax-verified patches)")
        if heal:
            print(f"Self-Healing Mode: ACTIVE (Verification Command: '{test_cmd}')")
        print()

    parser = DiffParser()
    analyzer = SurgicalAnalyzer(policy=policy)
    reasoner = AIReasoner() if explain else None
    patch_runner = SelfHealingTestRunner(default_test_cmd=test_cmd)
    healing_runner = patch_runner if heal else None

    total_findings = []
    triage_by_finding: Dict[int, Any] = {}
    unified_patches = []
    file_findings_map = {}
    healing_results = []
    diff_base = path.resolve() if (len(target_objs) == 1 and path.is_dir()) else (
        path.resolve().parent if len(target_objs) == 1 else Path.cwd().resolve()
    )

    for file_p in files_to_scan:
        try:
            with open(file_p, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()

            f_str = str(file_p)
            diff = parser.parse_raw_snippet(f_str, content)
            res = analyzer.generate_pull_request_review([diff])
            current_findings = res.get('findings', [])

            if ai_triage and current_findings:
                kept_findings = []
                for finding in current_findings:
                    tr = triage_finding(finding, content, f_str)
                    if tr.verdict == "FALSE_POSITIVE" and tr.confidence >= 0.75:
                        if not quiet_mode:
                            print(f"    [~] [AI Triage] Dropped FALSE_POSITIVE ({tr.confidence:.2f}) at {file_p}:{finding.line_number} — {safe_str(tr.reason)}")
                        continue
                    triage_by_finding[id(finding)] = tr
                    kept_findings.append(finding)
                current_findings = kept_findings

            if current_findings:
                file_findings_map[file_p] = current_findings
                if not quiet_mode:
                    print(f"[-] {file_p}: {len(current_findings)} issue(s) detected")

                if output_patch:
                    try:
                        rel_patch_path = file_p.resolve().relative_to(diff_base).as_posix()
                    except Exception:
                        rel_patch_path = file_p.name
                    orig_lines = [l.rstrip("\r\n") + "\n" for l in content.splitlines()]
                    patched_raw, applied_cnt = patch_runner.build_patched_lines(
                        orig_lines,
                        current_findings,
                        is_python=f_str.lower().endswith(".py"),
                    )
                    if applied_cnt > 0:
                        patched_lines = [l.rstrip("\r\n") + "\n" for l in "".join(patched_raw).splitlines()]
                        u_diff = "".join(
                            difflib.unified_diff(
                                orig_lines,
                                patched_lines,
                                fromfile=f"a/{rel_patch_path}",
                                tofile=f"b/{rel_patch_path}",
                                n=3,
                            )
                        )
                        if u_diff:
                            unified_patches.append(u_diff)

                for finding in current_findings:
                    total_findings.append((file_p, finding))
                    if not quiet_mode:
                        cat_safe = safe_str(finding.category)
                        prob_safe = safe_str(finding.problem_code)
                        fix_safe = safe_str(finding.fixed_code)
                        print(f"    Line {finding.line_number} [{finding.severity}] {cat_safe} ({finding.cwe_id or 'HIGH'})")
                        print(f"      Current: {prob_safe}")
                        print(f"      Fix:     {fix_safe}")
                        
                        if ai_triage and id(finding) in triage_by_finding:
                            tr = triage_by_finding[id(finding)]
                            print(f"      [AI Triage] {tr.verdict} ({tr.confidence:.2f}, {tr.input_source}) - {safe_str(tr.reason)}")
                        if explain and reasoner:
                            intel = reasoner.analyze_threat(
                                category=finding.category,
                                problem_code=finding.problem_code,
                                fixed_code=finding.fixed_code,
                                cwe_id=finding.cwe_id,
                                language=finding.language
                            )
                            print(f"      [AI Threat Intel] CVSS {intel.cvss_score} | {intel.attack_vector[:90]}...")
                            print(f"      [Exploit Scenario] {intel.exploit_scenario.replace(chr(10), ' | ')[:100]}...")
                        print()

                # Execute Self-Healing or In-Place Patch Application if requested
                if heal and healing_runner:
                    h_res = healing_runner.heal_file(
                        str(file_p),
                        current_findings,
                        test_command=test_cmd,
                    )
                    healing_results.append(h_res)
                    if not quiet_mode:
                        if h_res.status in ("VERIFIED_PASSED", "VERIFIED_SYNTAX"):
                            print(f"    [+] [SELF-HEALING] VERIFIED & LOCKED: {h_res.message}")
                        elif "ROLLBACK" in h_res.status:
                            print(f"    [!] [SELF-HEALING] ATOMIC ROLLBACK: {h_res.message}")
                        print()
                elif apply_fixes:
                    h_res = patch_runner.apply_file_patches(str(file_p), current_findings)
                    healing_results.append(h_res)
                    if not quiet_mode:
                        if h_res.status == "APPLIED_VERIFIED":
                            print(f"    [+] [AUTO-FIX] APPLIED IN-PLACE: {h_res.message}")
                        elif "ROLLBACK" in h_res.status:
                            print(f"    [!] [AUTO-FIX] ROLLED BACK: {h_res.message}")
                        print()

        except Exception as e:
            if not quiet_mode:
                print(f"[!] Error scanning {file_p}: {e}")

    cross_file_findings = []
    sca_findings = []
    if len(target_objs) == 1 and path.is_dir():
        try:
            proj_scanner = ProjectASTScanner()
            proj_res = proj_scanner.scan_project_directory(str(path))
            cross_file_findings = proj_res.get("cross_file_findings", [])
        except Exception as e:
            if not quiet_mode:
                print(f"[!] Warning: Cross-file AST analysis encountered an issue: {e}")

        try:
            sca_scanner = SCAScanner()
            sca_findings = sca_scanner.scan_directory(str(path))
        except Exception as e:
            if not quiet_mode:
                print(f"[!] Warning: Dependency SCA analysis encountered an issue: {e}")

    crit_count = sum(1 for _, f in total_findings if f.severity == 'CRITICAL') + len(cross_file_findings)
    sec_count = sum(1 for _, f in total_findings if f.severity in ('SECURITY', 'HIGH', 'MEDIUM'))
    perf_count = sum(1 for _, f in total_findings if f.severity == 'PERFORMANCE')
    reachable_cves = sum(1 for s in sca_findings if s.is_reachable)

    # When --apply or --heal modified files in-place, compute post-patch remaining blocking counts honestly
    remaining_crit_count, remaining_sec_count = crit_count, sec_count
    if apply_fixes or heal:
        modified_paths = {
            Path(hr.target_file).resolve()
            for hr in healing_results
            if hr.status in ("APPLIED_VERIFIED", "VERIFIED_PASSED", "VERIFIED_SYNTAX")
        }
        if modified_paths:
            remaining_crit_count = len(cross_file_findings)
            remaining_sec_count = 0
            for fp_orig, f_orig in total_findings:
                if fp_orig.resolve() not in modified_paths:
                    if f_orig.severity == "CRITICAL":
                        remaining_crit_count += 1
                    elif f_orig.severity in ("SECURITY", "HIGH", "MEDIUM"):
                        remaining_sec_count += 1
            for mod_p in modified_paths:
                try:
                    mod_text = mod_p.read_text(encoding="utf-8", errors="ignore")
                    mod_res = analyzer.generate_pull_request_review([parser.parse_raw_snippet(str(mod_p), mod_text)])
                    for rem_f in mod_res.get("findings", []):
                        if rem_f.severity == "CRITICAL":
                            remaining_crit_count += 1
                        elif rem_f.severity in ("SECURITY", "HIGH", "MEDIUM"):
                            remaining_sec_count += 1
                except Exception:
                    pass

    if as_json:
        output_data = {
            "target": str(path.resolve()),
            "license": {
                "tier": active_tier.value,
                "authorized": is_auth,
                "status": auth_msg
            },
            "total_files": len(files_to_scan),
            "total_findings": len(total_findings) + len(cross_file_findings),
            "summary": {
                "critical": crit_count,
                "security": sec_count,
                "performance": perf_count,
                "cross_file": len(cross_file_findings),
                "reachable_cves": reachable_cves
            },
            "findings": [
                {
                    "file": str(file_p),
                    "line": finding.line_number,
                    "severity": finding.severity,
                    "category": finding.category,
                    "cwe_id": finding.cwe_id,
                    "language": finding.language,
                    "problem_code": finding.problem_code,
                    "fixed_code": finding.fixed_code,
                    "explanation": finding.explanation,
                    **(
                        {
                            "ai_triage": {
                                "verdict": triage_by_finding[id(finding)].verdict,
                                "confidence": triage_by_finding[id(finding)].confidence,
                                "input_source": triage_by_finding[id(finding)].input_source,
                                "reason": triage_by_finding[id(finding)].reason,
                                "verified_fix": triage_by_finding[id(finding)].verified_fix,
                                "provider": triage_by_finding[id(finding)].provider_used,
                            }
                        }
                        if id(finding) in triage_by_finding
                        else {}
                    ),
                }
                for file_p, finding in total_findings
            ],
            "cross_file_findings": [
                {
                    "severity": cf.severity,
                    "category": cf.category,
                    "cwe_id": cf.cwe_id,
                    "source_file": cf.source_file,
                    "source_line": cf.source_line,
                    "sink_file": cf.sink_file,
                    "sink_line": cf.sink_line,
                    "sink_function": cf.sink_function,
                    "sink_snippet": cf.sink_snippet,
                    "remediation": cf.remediation_patch
                }
                for cf in cross_file_findings
            ],
            "sca_findings": [
                {
                    "package": s.package_name,
                    "installed_version": s.installed_version,
                    "fixed_version": s.fixed_version,
                    "cve_id": s.cve_id,
                    "severity": s.severity,
                    "is_reachable": s.is_reachable,
                    "status": s.reachability_status,
                    "advisory": s.advisory_title,
                    "callers": s.imported_files
                }
                for s in sca_findings
            ],
            "healing": [
                {
                    "file": h.target_file,
                    "status": h.status,
                    "patches_applied": h.patches_applied,
                    "message": h.message,
                    "duration_seconds": round(h.duration_seconds, 3)
                }
                for h in healing_results
            ] if heal else []
        }
        print(json.dumps(output_data, indent=2))
        return 0 if (crit_count == 0 and sec_count == 0 and reachable_cves == 0) else 1

    if as_sarif:
        base_root = path.resolve() if path.is_dir() else path.resolve().parent
        rules_map: Dict[str, Dict[str, Any]] = {}
        sarif_results: List[Dict[str, Any]] = []

        def _rel_uri(fp: str) -> str:
            try:
                return Path(fp).resolve().relative_to(base_root).as_posix()
            except Exception:
                return Path(fp).as_posix()

        for file_p, finding in total_findings:
            cwe = finding.cwe_id or "KAVACH-SEC"
            rule_id = f"kavach/{cwe}"
            if rule_id not in rules_map:
                rules_map[rule_id] = {
                    "id": rule_id,
                    "name": finding.category,
                    "shortDescription": {"text": finding.category},
                    "properties": {"tags": ["security", f"external/cwe/{cwe.lower()}"]}
                }
            level = "error" if finding.severity in ("CRITICAL", "HIGH", "SECURITY") else "warning"
            sarif_results.append({
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"[{finding.cwe_id or 'SEC'}] {finding.category}: {finding.explanation}"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": _rel_uri(str(file_p))},
                        "region": {"startLine": max(1, int(finding.line_number or 1))}
                    }
                }],
                "properties": {"cwe": cwe, "severity": finding.severity}
            })

        for cf in cross_file_findings:
            cwe = cf.cwe_id or "CWE-89"
            rule_id = f"kavach/{cwe}"
            if rule_id not in rules_map:
                rules_map[rule_id] = {
                    "id": rule_id,
                    "name": cf.category,
                    "shortDescription": {"text": cf.category},
                    "properties": {"tags": ["security", f"external/cwe/{cwe.lower()}"]}
                }
            sarif_results.append({
                "ruleId": rule_id,
                "level": "error",
                "message": {"text": f"[{cwe}] {cf.category} (cross-file taint to {cf.sink_function})"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": _rel_uri(cf.sink_file)},
                        "region": {"startLine": max(1, int(cf.sink_line or 1))}
                    }
                }],
                "properties": {"cwe": cwe, "severity": cf.severity}
            })

        sarif_doc = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "Kavach AI",
                        "version": KAVACH_VERSION,
                        "informationUri": "https://github.com/rajrajak99/kavach-ai",
                        "rules": list(rules_map.values())
                    }
                },
                "results": sarif_results
            }]
        }
        print(json.dumps(sarif_doc, indent=2))
        return 0 if (crit_count == 0 and sec_count == 0 and reachable_cves == 0) else 1

    if cross_file_findings:
        print("\n-------------------------------------------------------")
        print(f"  [!] INTER-PROCEDURAL CROSS-FILE TAINT TRACES ({len(cross_file_findings)})")
        print("-------------------------------------------------------")
        for idx, cf in enumerate(cross_file_findings, 1):
            print(f"  Trace #{idx:02d} [{cf.severity}] {safe_str(cf.category)} ({cf.cwe_id})")
            print(f"    Caller Origin:  {cf.source_file}:{cf.source_line}")
            print(f"    Call Bridge:    {cf.call_file}:{cf.call_line}")
            print(f"    Sink Execution: {cf.sink_file}:{cf.sink_line} ({cf.sink_function})")
            print(f"    Sink Snippet:   {safe_str(cf.sink_snippet)}")
            print(f"    Remediation:    {safe_str(cf.remediation_patch)}")
            print()

    if sca_findings:
        print("\n-------------------------------------------------------")
        print(f"  [!] SOFTWARE COMPOSITION ANALYSIS (SCA) & REACHABILITY ({len(sca_findings)})")
        print("-------------------------------------------------------")
        for s in sca_findings:
            icon = "[!]" if s.is_reachable else "[i]"
            print(f"  {icon} {s.package_name} ({s.installed_version}) -> {s.cve_id} [{s.severity}]")
            print(f"      Status:     {safe_str(s.reachability_status)}")
            print(f"      Safe Vers:  {s.fixed_version}")
            print(f"      Advisory:   {safe_str(s.advisory_title)}")
            if s.imported_files:
                print(f"      Callers:    {', '.join(s.imported_files[:3])}")
            print()

    print("-------------------------------------------------------")
    total_all_issues = len(total_findings) + len(cross_file_findings)
    print(f"SUMMARY: {total_all_issues} Total Issues Detected across {len(files_to_scan)} files.")
    print(f"  Critical Crashes:      {crit_count}")
    print(f"  Security Hazards:      {sec_count}")
    print(f"  Performance Leaks:     {perf_count}")
    if sca_findings:
        print(f"  Reachable Supply CVEs: {reachable_cves}")

    if (heal or apply_fixes) and healing_results:
        label = "Self-Healing Verification" if heal else "In-Place Auto-Fix Summary"
        print(f"  {label}:")
        for hr in healing_results:
            print(f"    - {Path(hr.target_file).name}: {hr.status} ({hr.patches_applied} patches applied)")
        if remaining_crit_count != crit_count or remaining_sec_count != sec_count:
            print(f"    - Remaining blocking hazards after patch: {remaining_crit_count} Critical, {remaining_sec_count} Security")

    if output_patch and unified_patches:
        with open(output_patch, "w", encoding="utf-8", newline="\n") as pf:
            pf.write("".join(unified_patches))
        print(f"\n[+] Unified patch exported to: {output_patch}")
        print(f"    Apply locally with: git apply {output_patch}")

    print("=======================================================\n")

    if remaining_crit_count > 0 or remaining_sec_count > 0 or reachable_cves > 0:
        print("Status: FAILED (Merge Blocked due to Critical/Security hazards or Reachable CVEs)\n")
        return 1
    elif apply_fixes and total_findings and healing_results:
        print("Status: FIXED (All blocking hazards remediated & syntax-verified on disk)\n")
        return 0
    elif perf_count > 0:
        print("Status: PASSED WITH WARNINGS\n")
        return 0
    else:
        print("Status: PASSED (Clean repository)\n")
        return 0

def main():
    p = argparse.ArgumentParser(description="Kavach AI Enterprise CLI Code Reviewer & Auto-Patcher")
    p.add_argument("-v", "--version", action="version", version=f"kavach-ai {KAVACH_VERSION}")
    p.add_argument("paths", nargs="*", default=["."], help="File/directory path(s) to inspect, or 'init' to scaffold .kavach.yml")
    p.add_argument("-c", "--config", dest="config_path", default=None, help="Path to .kavach.yml custom rules/policy file")
    p.add_argument("--patch", dest="patch_file", default=None, help="Output .patch file destination (default: autopatch.patch when scanning)")
    p.add_argument("--no-patch", dest="no_patch", action="store_true", help="Do not write a .patch file to disk")
    p.add_argument("--apply", dest="apply_fixes", action="store_true", help="Apply syntax-verified surgical remediations in-place")
    p.add_argument("--workflow", dest="with_workflow", action="store_true", help="With 'init': also create .github/workflows/kavach.yml")
    p.add_argument("--force", dest="force_init", action="store_true", help="With 'init': overwrite existing generated config files")
    p.add_argument("--explain", "--ai", dest="explain", action="store_true", help="Generate deep threat intelligence and exploit attack vectors")
    p.add_argument("--ai-triage", dest="ai_triage", action="store_true", help="Run Stage 2 AI triage judge to verify findings and drop high-confidence false positives")
    p.add_argument("--heal", "--self-heal", dest="heal", action="store_true", help="Enable autonomous patch application with test verification & atomic rollback")
    p.add_argument("--test-cmd", dest="test_cmd", default="pytest", help="Test runner command for self-healing verification (default: 'pytest')")
    p.add_argument("--license-key", dest="license_key", default=os.getenv("KAVACH_LICENSE_KEY"), help="Kavach AI License Key (Pro / Team)")
    p.add_argument("--login", "--activate", dest="login_key", help="Log in and persist your Kavach AI License Key locally")
    p.add_argument("--logout", dest="logout", action="store_true", help="Log out and remove persisted Kavach AI credentials")
    p.add_argument("--json", dest="as_json", action="store_true", help="Output results in JSON format for IDE/CI integrations")
    p.add_argument("--sarif", dest="as_sarif", action="store_true", help="Output results in SARIF 2.1.0 format for GitHub Code Scanning & benchmarks")
    args = p.parse_args()

    if args.logout:
        if clear_credentials():
            print("\n[+] Successfully logged out and removed local credentials from ~/.kavach/credentials.json\n")
        else:
            print("\n[!] No active credentials found to remove.\n")
        sys.exit(0)

    if args.login_key:
        clean_key = args.login_key.strip()
        v_res = verify_signed_license(clean_key)
        tier_obj = LicenseManager.get_tier_for_key(clean_key)
        if v_res.get("valid") or tier_obj:
            tier_name = v_res.get("tier") or (tier_obj.value if tier_obj else "PRO")
            email = v_res.get("email", "developer@kavach.ai")
            expires = v_res.get("expires", "Permanent (10y)")
            save_credentials(clean_key, email=email, tier=tier_name, expires=expires)
            print("\n=======================================================")
            print("  [+] Kavach AI - Authentication Successful")
            print("=======================================================")
            print(f"  Plan:     {tier_name} Active")
            print(f"  Account:  {email}")
            print(f"  Expires:  {expires}")
            print(f"  Persisted: {CREDS_FILE}")
            print("\nAll future CLI scans and git pre-commit hooks will automatically use this license.\n")
            sys.exit(0)
        else:
            print("\n[!] Activation Failed: Invalid or expired license key.")
            print(f"    Reason: {v_res.get('error', 'Signature verification failed')}")
            print("    Visit https://kavach-ai.streamlit.app to get a valid license.\n")
            sys.exit(1)

    effective_license_key = args.license_key or load_persisted_license()

    if len(args.paths) == 1 and args.paths[0] == "init" and not Path("init").exists():
        sys.exit(init_workspace_config(".", with_workflow=args.with_workflow, force=args.force_init))

    if args.no_patch:
        effective_patch = None
    elif args.patch_file is not None:
        effective_patch = args.patch_file
    elif args.apply_fixes:
        effective_patch = None
    else:
        effective_patch = "autopatch.patch"

    scan_target: Union[str, List[str]] = args.paths[0] if len(args.paths) == 1 else args.paths

    exit_code = scan_path(
        scan_target,
        output_patch=effective_patch,
        explain=args.explain,
        heal=args.heal,
        test_cmd=args.test_cmd,
        as_json=args.as_json,
        as_sarif=args.as_sarif,
        license_key=effective_license_key,
        config_path=args.config_path,
        apply_fixes=args.apply_fixes,
        ai_triage=args.ai_triage,
    )
    sys.exit(exit_code)

if __name__ == "__main__":
    main()
