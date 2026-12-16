# ANTIGRAVITY_MASTER_GUIDE.md — Kavach AI Autonomous Engineering & Unicorn-Track Operating System

> **How to use this file:** Save this file in the root of `rajrajak99/kavach-ai` as `ANTIGRAVITY_MASTER_GUIDE.md`. Each day, trigger it (or schedule it via Antigravity `/schedule`):\
> `"Read ANTIGRAVITY_MASTER_GUIDE.md and execute today's highest-priority incomplete sprint task."`

---

## 1. Mission & Verified Baseline (`v1.6.1` — Commit `cab8a96`)

* **Product:** Kavach AI (`https://github.com/rajrajak99/kavach-ai`) — Local-first AST pre-merge security scanner, 1-click GitHub PR patcher, and DevSecOps platform (`https://kavach-security.vercel.app`).
* **North Star Goal:** Reach **First 10 Paying Customers (\$1K MRR) ➔ 50+ Real OSS Bugs Credited + Show HN Launch ➔ \$1M–\$5M ARR / Seed & Series A Unicorn Track**.
* **Current Verified Baseline:**
  * `v1.6.1` | **157/157 `pytest` tests passing** (`core/` self-scan = `0` findings across 23 files)
  * BenchProctor `v2026.12.01` Out-of-Sample Holdout (frozen `v1.5.0` rules): **0.83% Flat FPR** across 2,160 unseen Python cases, **1.000 CWE Naming Precision**
  * `v1.6.0` JS/TS Polyglot: **0.00% FPR** & **100% TPR** across 8 JS/TS folders; `v1.6.1` targeted check: `python/django` **48 TP / 0 FP (0.0% FPR)**, `python/fastapi` **85 TP / 0 FP (0.0% FPR)**, `go/gin` **51 TP / 0 FP (0.0% FPR)**
  * Live Web App (`https://kavach-security.vercel.app`): Midnight Cyber-Sapphire UI, `?repo=owner/repo` auto-scan (`/api/scan-repo`), Share link, and `.md` export live (`DiffViewer.tsx` has `overflow-x-auto`)
  * Credited OSS catches: `adamrefaey/asynctasq` (`v2.0.0`), `browser-use/browser-use` (`ec77a742`), `profxadke/infosecNews` (`#1`)

---

## 2. Execution Boundaries (Strict Safety Rules for Antigravity)

### Auto-Run Allowed (Safe Local Commands)

Antigravity may run these locally without waiting, as long as they stay inside the repo directory:

* `git status`, `git diff`, `git pull --rebase`
* `python -m pytest -o pythonpath=. tests/ -q`
* `python scripts/benchmark_local.py`
* `python cli.py <target> --json` / `--sarif`
* `python scripts/daily_radar.py --min-stars 500 --per-lang 1` (read-only bounded smoke test)
* `npm run build` / `npm run lint` / `node --test` inside `kavach-web/`
* Editing code, tests, docs, and writing `DAILY_REPORT.md`

### Always Require Founder Approval (Never Auto-Execute)

* **Never** run `git push`, `python -m twine upload dist/*` (keep gated on PyPI token availability), or `vercel --prod` without showing the diff/test summary to Raja first.
* **Never** open Pull Requests, comments, or issues on external third-party GitHub repositories automatically.
* **Never** send emails, LinkedIn messages, or Discord posts automatically.
* **Never** leave hardcoded fallback secrets in production paths, disable HMAC/Ed25519 checks, or weaken `0.0%–0.83%` FPR guardrails.

---

## 3. 24/7 Background Architecture (Cloud + Local)

1. **Cloud Background (`.github/workflows/daily_radar.yml` — Live on `main` at Commit `c183f40`):**

   * `scripts/daily_radar.py` queries active public repos (`stars:>=20 size:<50000 archived:false fork:false`), downloads bounded `codeload.github.com` tarballs (20 MB cap), and runs `DiffParser + SurgicalAnalyzer` in strictly read-only mode.
   * `daily_radar.yml` runs daily at `03:30 UTC` (`09:00 AM IST`) and opens a `[Daily Radar]` review issue on `rajrajak99/kavach-ai`.

2. **Local Background (Antigravity `/schedule` or Windows Task Scheduler):**

   * Use Antigravity's built-in `/schedule` command (or Windows Task Scheduler) for recurring local health checks (`pytest`, `benchmark_local.py`, and reading `DAILY_REPORT.md`).
   * *Windows Environment Note:* `gh` CLI may not be installed (`winget install GitHub.cli`). If `gh` is unavailable, fetch the latest `[Daily Radar]` issue via GitHub REST API or skip cleanly without failing the sprint.

---

## 4. Daily Execution Loop (Run Once Per Day)

### Step 1: Sync & Health Check

1. Run `git status` and `python -m pytest -o pythonpath=. tests/ -q`.
2. If any test fails, fix the regression **before** starting new feature work.
3. If `gh` CLI is installed (or via GitHub REST API), inspect the latest `[Daily Radar]` issue for any new candidate repos.

### Step 2: Zero-Noise Calibration (From Real-World Repos)

1. If Raja flagged any False Positive or False Negative from `[Daily Radar]` repos, inspect the exact AST/polyglot pattern.
2. Fix it in `core/surgical_analyzer.py` or `core/polyglot/` and add **both** a positive (vulnerable) and negative (safe sanitized) unit test in `tests/`.

### Step 3: Active Sprint Backlog (Execute Top Incomplete Item First)

* [x] **Priority 1 (Completed) — Fix `/api/license` Security & Parsing Bugs (`kavach-web/app/api/license/route.ts`, `kavach-web/lib/license.ts`):**
  1. Removed the hardcoded fallback `"kavach_master_hmac_secret_2026"` in `getMasterSecret()` when `NODE_ENV === "production"` (fails closed with HTTP 500 if `KAVACH_MASTER_SECRET` / `KAVACH_MASTER_SIGNING_KEY` is unset).
  2. Fixed the JavaScript Ed25519 parsing bug (`split("-", 3)`) using `indexOf` on the first two hyphens so `-` characters inside Base64URL payloads are preserved.
  3. Added `kavach-web/tests/license.test.mjs` (`node --test`) verifying production fail-closed behavior, Base64URL `-` payload parsing, fake-key rejection, and `claim_pilot` + `activate`.

* [x] **Priority 2 (Code Ready; Awaiting Hosted Checkout URLs) — Align Pricing & Live Checkout (`kavach-web/components/PricingView.tsx`, `app.py`):**
  * Aligned tier pricing cleanly across Next.js and Streamlit (`$19/mo` Pro Indie, `$49/mo` Founding Team, `$499/mo` Global Enterprise) and wired `NEXT_PUBLIC_CHECKOUT_PRO_URL`, `NEXT_PUBLIC_CHECKOUT_TEAM_URL` / `NEXT_PUBLIC_CHECKOUT_GROWTH_URL`, and `NEXT_PUBLIC_CHECKOUT_ENTERPRISE_URL` in `PricingView.tsx` (matching `core/billing.py` in `app.py`) with 1-click email/invoice fallback only when unset. Once live Polar.sh / Dodo Payments / Razorpay URLs are generated, add them to Vercel Environment Variables and redeploy.

* [x] **Priority 3 (Completed) — Cross-File Taint Engine Expansion (`core/project_scanner.py`):**
  * Extended multi-hop taint tracking beyond Python + JS/TS (`ProjectASTScanner`) to **Go cross-file call tracking** (`_scan_go_cross_file`, package/import resolution, multi-hop wrappers, and `0.0%` FP sanitizer/constant filtering) and deeper JS/TS inter-module import resolution (`_scan_js_ts_cross_file` with relative module resolution, arrow exports, namespace/default imports, and balanced-paren arg extraction), verified in `tests/test_enterprise_upgrades.py`.

* [x] **Priority 4 (Completed) — Hosted GitHub App Deployment Prep (`core/github_app.py`):**
  * Added stdlib `ThreadingHTTPServer` webhook & health server (`create_webhook_server`, `_read_health_status`, `main` CLI entrypoint for `python -m core.github_app`) with `GET /health` (`/healthz`, `/`) and `POST /webhook` (`/api/github/webhook`, `/`) enforcing 5 MiB payload limits and fail-closed `X-Hub-Signature-256` HMAC verification before JSON parsing (`tests/test_github_app.py`), plus `Dockerfile`, `.dockerignore`, `railway.json`, `render.yaml`, `fly.toml`, `.env.github-app.example`, and `docs/GITHUB_APP_DEPLOYMENT.md` for 1-click external org onboarding.

* [x] **Priority 5 (Completed) — Weekly Quality, Benchmark & Distribution Check:**
  * Updated `README.md` (`164/164` tests badge, fresh `benchmark_local.py` table, `Wild-Bug Hall of Fame` for credited OSS catches, and GitHub App deployment docs index), verified `dist/` (`kavach_ai-1.6.1-py3-none-any.whl` + `kavach_ai-1.6.1.tar.gz`) readiness for `twine upload` (note: bump/rebuild recommended before PyPI upload to include Priority 3/4/calibration fixes), created `docs/SHOW_HN_OUTREACH.md`, and verified `scripts/benchmark_local.py` (`0` findings on `core/`).

### Phase 2: Step-1 Growth & Zero-Noise Loop (Active Daily Loop — Priorities 1–5 Complete)

Now that Priorities 1–5 are complete, each daily autonomous run executes this repeatable growth & precision loop:

1. **Daily Radar Inspection & Precision Calibration (`api.github.com`):**
   * Fetch the latest open `[Daily Radar]` GitHub issue on `rajrajak99/kavach-ai` via `https://api.github.com/repos/rajrajak99/kavach-ai/issues?state=open&per_page=5` (no `gh` CLI dependency required).
   * Triage surfaced candidates for any false positives (e.g., env-var name constants, test fixtures, or benign build/CLI scripts).
   * If a clear false-positive pattern appears, patch **one small, surgical precision rule** in `scripts/daily_radar.py` or `core/` and add both positive and negative unit tests in `tests/`.
2. **Rotating Distribution Post (`MARKETING_QUEUE.md`):**
   * Rotate and append/refresh **one ready-to-copy-paste distribution post** in `MARKETING_QUEUE.md`, cycling through:
     1. Hacker News (`Show HN` / launch update)
     2. Reddit (`r/SideProject`, `r/Python`, `r/golang`)
     3. `Dev.to` technical teardown
     4. LinkedIn founder post
   * Ground every post strictly in **verified metrics** (`172/172` `pytest` passing, `0.83%` BenchProctor Python FPR, `0.00%` targeted Django/FastAPI/Gin FPR, `0` findings on `core/`) and **real catches** (`adamrefaey/asynctasq` `v2.0.0`, `browser-use/browser-use` `ec77a742`, `profxadke/infosecNews` `#1`, plus verified open PRs such as `Roy3838/Observer#33`).
3. **Verification Gate & `DAILY_REPORT.md`:**
   * Run `python -m pytest -o pythonpath=. tests/ -q` and `python scripts/benchmark_local.py` (`core/` must remain `0` findings).
   * Summarize today's best verified radar leads (with B2B/contact context) and today's rotated marketing post in `DAILY_REPORT.md`.
   * **Strict Boundary:** Never run `git push`, `vercel deploy`, `twine upload`, or publish/send external posts, PRs, or emails without explicit founder approval.

#### Already Completed Baseline (v1.6.1)

* [x] Web `?repo=owner/repo` auto-scan (`/api/scan-repo`), Share link, `.md` export, and `DiffViewer.tsx` `overflow-x-auto`.
* [x] `core/github_app.py` RS256 JWTs, inline suggestions, Check Runs, and `test_github_app.py`.
* [x] Python (`django`, `fastapi`) & Go (`gin`) `0.0% FPR` upgrade + `test_zero_noise_regressions.py`.
* [x] `README.md` Quickstart (`pip install --upgrade kavach-ai && kavach .`) & `benchmark_local.py` (`0` findings on `core/`).

### Step 4: Mandatory Verification Gate

Before finishing any sprint task, run and confirm:

1. `python -m pytest -o pythonpath=. tests/ -q` -> **100% pass**
2. `node --test` + `npm run build` in `kavach-web/` -> **0 errors**
3. `python scripts/benchmark_local.py` -> **0 findings on `core/`**

### Step 5: Write `DAILY_REPORT.md` for Raja

Summarize in `DAILY_REPORT.md`:

* What was built/fixed today (files changed + exact test results).
* Top 2–3 `[Daily Radar]` candidate repos ready for Raja's manual review & PR/outreach.
* Exact `git push` / `vercel deploy --prod` / `twine upload` commands waiting for Raja's approval.
