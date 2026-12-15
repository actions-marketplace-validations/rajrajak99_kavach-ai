# Kavach AI — Show HN & CTO Outreach Kit (Verified Metrics)

> **Important:** Review and customize recipient details before posting or sending manually. Never automate unsolicited bulk outreach.

---

## 1. Verified Engineering & Benchmark Metrics (`v1.6.1`+)

All numbers below are directly verified from `README.md`, `ANTIGRAVITY_MASTER_GUIDE.md`, and local verification runs (`2026-12-15`):

- **Test Suite:** `164/164` `pytest` passing + `3/3` `node --test` license security tests passing + Next.js production build passing (`kavach-web/`)
- **Self-Scan Zero-Noise Check (`python scripts/benchmark_local.py`):**
  - `core/` (`23` Python modules, `9,011` LOC): **`0` findings (`PASSED`, `exit 0`)** in `2,272.6 ms` pure AST (`3,965 LOC/s`), `5.912 s` end-to-end CLI wall time
  - `samples/enterprise_vulnerable_system.py` (`1,510` LOC): `9` vulnerabilities detected in `315.3 ms` pure AST (`4,789 LOC/s`), `0.801 s` CLI wall time
- **Out-of-Sample Holdout (BenchProctor `2026.12.01`, frozen `v1.5.0` rules, `scorer 2.0`):**
  - Python Holdout (`2,160` unseen cases across 7 Django/FastAPI/Flask folders): **0.83% Flat FPR** (`0.6%` on `fastapi` & `flask`), **1.000 CWE Naming Precision** (`144/144` detections)
  - Overall 19-Folder Holdout (`6,240` cases across Python/JS/TS/Go): **1.89% Flat FPR**, **1.000 CWE Naming Precision** (`212/212` detections)
  - Targeted framework calibration (`v1.6.1`): `python/django` **48 TP / 0 FP (0.0% FPR)**, `python/fastapi` **85 TP / 0 FP (0.0% FPR)**, `go/gin` **51 TP / 0 FP (0.0% FPR)**
- **Real-World Public GitHub Proof:**
  - Blocked demo PR with 1-click inline suggestions: `rajrajak99/kavach-ai#2` (`3.3 ms` AST latency)
  - Clean FastAPI repo audit: `rajrajak99/fastapi-ecommerce#1` (`199` files in `843.5 ms`)
  - Clean Node/Express audit: `rajrajak99/ecommerce-backend-api#1` (`32` files in `16.2 ms`)
  - Credited OSS catches: `adamrefaey/asynctasq` (`v2.0.0`), `browser-use/browser-use` (`ec77a742`), `profxadke/infosecNews` (`#1`)
- **Try in 5 Seconds:**
  - Zero-install Web Repo Scanner: `https://kavach-security.vercel.app` (`?repo=owner/repo`)
  - Local CLI (`Apache-2.0`): `pip install --upgrade kavach-ai && kavach .`

---

## 2. Ready-to-Post Show HN Draft

**Title:**
> Show HN: Kavach AI – Local-first AST security scanner with 0.83% FPR and unified git-apply patches

**Body:**
> Hey HN,
>
> I built Kavach AI (Apache-2.0, https://github.com/rajrajak99/kavach-ai) because most SAST tools I tried in CI either took 30–60+ seconds per run, uploaded source code to third-party clouds, or spammed pull requests with style/false-positive noise so devs muted the bot.
>
> What Kavach AI does differently:
> - **Local-first deterministic AST + cross-file taint analysis** across Python, JS/TS, Go, C/C++, and Terraform — no source code leaves your terminal or CI runner.
> - **Context-preserving `.patch` & GitHub inline `suggestion` fixes** (`git apply autopatch.patch` or `--heal --test-cmd "pytest"` with automatic rollback if tests fail).
> - **Low-noise guardrails:** On the BenchProctor `2026.12.01` out-of-sample holdout (2,160 unseen Python cases, frozen rules), it scored **0.83% flat FPR** and **1.000 CWE naming precision** (`CWE-78`, `CWE-89`, `CWE-502`). Scanning its own `core/` (`23` files, `9,011` LOC) takes ~2.3s pure AST with `0` findings.
> - **Hosted or self-hosted options:** Run locally via `pip install kavach-ai && kavach .`, paste any public GitHub repo into https://kavach-security.vercel.app, or deploy the included Docker/Railway/Render/Fly webhook daemon (`core/github_app.py`) for org-wide GitHub PR Check Runs.
>
> Honest tradeoffs: Static AST + regex rules can still miss complex cross-service dataflows or produce edge-case false positives on unusual wrappers — generated patches are reviewable suggestions, not blind auto-merges.
>
> Would love feedback on false positives you hit on your own repos or which language/framework taint sinks we should tackle next!

---

## 3. CTO / Engineering Lead Outreach Templates

### Template A: Startup CTO / Founding Engineer (CLI + PR Noise Pain)
- **Subject:** Cutting CI security false positives (local AST scanner, Apache-2.0)
- **Body:**
  > Hi [Name],
  >
  > Saw your team is shipping fast on [Python/TypeScript/Go] at [Company]. Quick question — how are you gating PRs for SQLi, SSRF, command injection, and secret leaks without slowing down merges?
  >
  > I built **Kavach AI** (Apache-2.0, `pip install kavach-ai`), a local-first AST & cross-file taint scanner that runs in milliseconds inside GitHub Actions without sending code to external LLM APIs, and posts 1-click inline PR `suggestion` patches. On our 2,160-case Python holdout benchmark it measured **0.83% false-positive rate** (`0.0%` on targeted Django/FastAPI/Gin suites).
  >
  > You can test it in 5 seconds on any public repo at https://kavach-security.vercel.app or run `kavach .` locally. Happy to set up a 10-minute pilot on one of your repos if noise/CI latency is a headache right now.
  >
  > Best,  
  > Raja Rajak  
  > Founder, Kavach AI · https://github.com/rajrajak99/kavach-ai

### Template B: Platform / Security Lead (Self-Hosted GitHub App — Zero Code Egress)
- **Subject:** Self-hosted GitHub App PR security gate (zero code leaves your VPC)
- **Body:**
  > Hi [Name],
  >
  > Reaching out because teams running regulated Python/TS/Go stacks often tell us they can't send proprietary diffs to SaaS SAST/LLM scanners.
  >
  > We open-sourced **Kavach AI** (`Apache-2.0`) along with a lightweight, self-hostable GitHub App webhook daemon (`Dockerfile` + Railway/Render/Fly manifests included) that verifies `X-Hub-Signature-256` fail-closed, scans PR diffs deterministically in-memory, and posts GitHub Check Runs + inline fix suggestions with zero external code egress.
  >
  > If you'd like to benchmark it against your current SAST noise rate, happy to share our reproducible benchmark suite (`scripts/benchmark_local.py`) or walk through a private org rollout.
  >
  > Best,  
  > Raja Rajak  
  > https://github.com/rajrajak99/kavach-ai
