import pytest
from core.polyglot.go_scanner import GoScanner
from core.polyglot.ts_scanner import TSScanner
from core.polyglot.terraform_scanner import TerraformScanner
from core.project_scanner import ProjectASTScanner

def test_go_scanner_sqli():
    scanner = GoScanner()
    code = """package main
import "fmt"
func getUser(id string) {
    db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", id))
}
"""
    findings = scanner.scan_code(code, "db.go")
    assert len(findings) == 1
    assert findings[0].cwe_id == "CWE-89"
    assert "SQL_INJECTION" in findings[0].category

def test_go_scanner_command_injection():
    scanner = GoScanner()
    code = """package main
import "os/exec"
func run(cmd string) {
    exec.Command("sh", "-c", cmd)
}
"""
    findings = scanner.scan_code(code, "exec.go")
    assert len(findings) == 1
    assert findings[0].cwe_id == "CWE-78"

def test_go_scanner_secret():
    scanner = GoScanner()
    dummy_key = "sk_test_" + "0" * 24
    code = f'const key = "{dummy_key}"'
    findings = scanner.scan_code(code, "config.go")
    assert len(findings) == 1
    assert findings[0].cwe_id == "CWE-798"


def test_ts_scanner_command_injection():
    scanner = TSScanner()
    code = """import child_process from 'child_process';
function execute(input) {
    child_process.exec(`ping -c 1 ${input}`);
}
"""
    findings = scanner.scan_code(code, "api.ts")
    assert len(findings) == 1
    assert findings[0].cwe_id == "CWE-78"

def test_ts_scanner_dom_xss():
    scanner = TSScanner()
    code = '<div dangerouslySetInnerHTML={{ __html: userInput }} />'
    findings = scanner.scan_code(code, "component.tsx")
    assert len(findings) == 1
    assert findings[0].cwe_id == "CWE-79"

def test_terraform_open_s3_and_sg():
    scanner = TerraformScanner()
    code = """resource "aws_s3_bucket" "b" {
  bucket = "my-bucket"
  acl    = "public-read"
}
resource "aws_security_group" "allow_all" {
  ingress {
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"""
    findings = scanner.scan_code(code, "infra.tf")
    assert len(findings) == 2
    cwes = {f.cwe_id for f in findings}
    assert "CWE-732" in cwes
    assert "CWE-284" in cwes

def test_project_scanner_polyglot_integration():
    scanner = ProjectASTScanner()
    bundle = {
        "service.py": "def get_user(db, user_id):\n    cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')\n",
        "handler.go": 'package main\nfunc q(s string) { db.Query(fmt.Sprintf("SELECT %s", s)) }\n',
        "view.tsx": '<div dangerouslySetInnerHTML={{ __html: payload }} />\n',
        "main.tf": 'resource "aws_s3_bucket" "b" { acl = "public-read" }\n'
    }
    result = scanner.analyze_file_bundle(bundle, project_name="polyglot-test")
    assert len(result["file_findings"]) == 4
    assert result["metrics"]["critical"] >= 2

def test_polyglot_safe_code_negative_cases():
    """Verify that safe idiomatic code in Go, TS, and Terraform generates 0 false positives."""
    go_scanner = GoScanner()
    safe_go = """package main
import "database/sql"
func getUser(id string) {
    db.Query("SELECT * FROM users WHERE id = $1", id)
}
"""
    assert len(go_scanner.scan_code(safe_go, "safe.go")) == 0

    ts_scanner = TSScanner()
    safe_ts = """import DOMPurify from 'dompurify';
export function SafeBox({ input }: { input: string }) {
    return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(input) }} />;
}
"""
    assert len(ts_scanner.scan_code(safe_ts, "safe.tsx")) == 0

    tf_scanner = TerraformScanner()
    safe_tf = """resource "aws_s3_bucket" "private_b" {
  bucket = "corp-private-logs"
  acl    = "private"
}
resource "aws_security_group" "outbound_only" {
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"""
    assert len(tf_scanner.scan_code(safe_tf, "safe.tf")) == 0


def test_go_scanner_cwe_coverage_and_sanitizers():
    """Verify positive detection and sanitizer allowlists for Go CWE-22/78/79/89/918."""
    go_scanner = GoScanner()

    safe_sqli = """package main
import "database/sql"
func safeQuery(db *sql.DB, id string) {
    db.Query("SELECT name FROM users WHERE id = $1", id)
}
"""
    assert go_scanner.scan_code(safe_sqli, "safe_db.go") == []

    safe_go = """package main
import (
    "html"
    "net/http"
    "os"
    "os/exec"
    "path/filepath"
    "github.com/gin-gonic/gin"
)

func safeHandlers(c *gin.Context) {
    cmd := c.Query("cmd")
    allowed := map[string]bool{"status": true, "uptime": true}
    if !allowed[cmd] {
        return
    }
    exec.Command("sh", "-c", cmd)

    cleanPath := filepath.Base(c.Query("file"))
    os.ReadFile(filepath.Join("/var/data", cleanPath))

    targetURL := c.Query("url")
    allowlist := map[string]bool{"https://api.example.com/health": true}
    if !allowlist[targetURL] {
        return
    }
    http.NewRequest("GET", targetURL, nil)

    escaped := html.EscapeString(c.Query("name"))
    htmlOut := "<div>" + escaped + "</div>"
    c.Data(200, "text/html", []byte(htmlOut))
}
"""
    assert go_scanner.scan_code(safe_go, "safe_handlers.go") == []

    unsafe_go = """package main
import (
    "bytes"
    "database/sql"
    "net/http"
    "os"
    "os/exec"
    "path/filepath"
    "text/template"
    "github.com/gin-gonic/gin"
)

func unsafeHandlers(c *gin.Context, db *sql.DB) {
    raw := c.Query("q")
    db.Query("SELECT * FROM users WHERE name = '" + raw + "'")
    exec.Command("sh", "-c", raw)
    os.ReadFile(filepath.Join("/var/data", raw))
    http.NewRequest("GET", raw, nil)

    htmlOut := "<div>" + raw + "</div>"
    c.Data(200, "text/html", []byte(htmlOut))

    var bioPage bytes.Buffer
    tpl, _ := template.New("raw").Parse("<div>" + raw + "</div>")
    tpl.Execute(&bioPage, nil)
    c.Data(200, "text/html", bioPage.Bytes())
}
"""
    unsafe_findings = go_scanner.scan_code(unsafe_go, "unsafe_handlers.go")
    cwes = {f.cwe_id for f in unsafe_findings}
    assert "CWE-89" in cwes
    assert "CWE-78" in cwes
    assert "CWE-22" in cwes
    assert "CWE-918" in cwes
    assert "CWE-79" in cwes


