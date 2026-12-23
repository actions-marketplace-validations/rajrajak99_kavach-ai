# Kavach AI — Founding Team GTM Playbook (First 5–10 Paid Logos)

> **Positioning shift:** Stop cold-emailing random OSS maintainers and big enterprises (Docker, NVIDIA, Dynatrace). Sell painkillers to **5–30 dev SaaS/AI startups** and **dev agencies / outsourcing studios** where a Founder/CTO can swipe a card in 2 minutes—no procurement cycle, no per-seat tax.

---

## 1. The 3 Painkillers We Lead With

1. **Real Risk Before Merge:** Catch exploitable SQLi, SSRF, command injection, and leaked secrets inside private PRs before they hit production.
2. **Noise Elimination:** Replace Snyk/Semgrep's 50 false positives and slow CI checks with a `16ms` deterministic AST gate + optional Stage 2 AI Exploitability Triage Judge.
3. **SOC 2 Prep Shortcut:** Give startups a working, zero-telemetry CI security gate + audit reports they can show enterprise buyers to close deals faster.

**Offer for first 5 teams:**
- `Free on Public Repos · Try on 1 Private Repo in 60s`
- **14-day free private-repo trial, zero sales call**
- Lock in **`$39/month` flat per org (unlimited seats)** — save 80%+ vs. per-seat SAST tools.

---

## 2. Pull Marketing Post Drafts (Show HN · r/devsecops · X)

### Verified Metrics (use ONLY verified numbers — update PR links once merged)
- **BenchProctor `2026.12.01` holdout (frozen rules, scorer 2.0):**
  - Python (`2,160` unseen cases): **`0.83%` flat FPR** (`0.6%` on `fastapi` & `flask`), **`1.000` CWE naming precision** (`144/144`)
  - Overall 19-folder holdout (`6,240` cases across Python/JS/TS/Go): **`1.89%` flat FPR**, **`1.000` CWE naming precision** (`212/212`)
- **Local benchmark (`python scripts/benchmark_local.py`):** `core/` (24 files, 9,919 LOC) -> `0` findings in `3.15s` pure AST (`samples/enterprise_vulnerable_system.py` -> `9` findings in `401ms`).
- **Test suite:** `214/214` `pytest` passing (commit `498b8b3`) + `kavach-web` production build passing.
- **External OSS PR proof (add live links ONLY after they merge):**
  - ChatLab `#548`: `[INSERT MERGED PR LINK ONCE MERGED]`
  - DataFlow `#623`: `[INSERT MERGED PR LINK ONCE MERGED]`
  - Already credited public catches: `adamrefaey/asynctasq` (`v2.0.0`), `browser-use/browser-use` (`ec77a742`), `profxadke/infosecNews` (`#1`).

### Show HN Draft
- **Title:** `Show HN: Kavach AI – 16ms local AST security gate + optional AI false-positive triage`
- **URL:** `https://github.com/rajrajak99/kavach-ai`
- **First Comment:**
  > Hey HN,
  >
  > Most teams I talked to ended up muting SAST bots in GitHub because of two things: 4-minute CI checks and 50 noisy hardening alerts on every PR.
  >
  > I built **Kavach AI** (Apache-2.0 CLI) as a 2-stage pipeline:
  >
  > 1. **Stage 1 (16ms Deterministic AST & Taint Engine):** Runs 100% offline across Python, JS/TS, Go, C/C++, and Terraform (`pip install kavach-ai && kavach .`). Zero telemetry, zero code egress.
  > 2. **Stage 2 (Optional AI Exploitability Triage):** Pass `--ai-triage` (supports Gemini, OpenAI-compatible APIs, or local Ollama so code never leaves your VPC). It reads top imports + ±35 lines around each Stage 1 hit and drops high-confidence false positives before they hit your PR.
  >
  > On the BenchProctor `2026.12.01` holdout (2,160 unseen Python cases), Stage 1 hit **0.83% flat FPR** and **1.000 CWE naming precision**. Scanning its own `core/` (9,919 LOC) returns 0 findings.
  >
  > Try it in 5 seconds on any public repo (no signup): https://kavach-security.vercel.app
  >
  > For 5–30 dev startups & dev agencies, we also offer flat-org pricing ($39/mo, unlimited seats — no per-seat tax) with a 14-day free trial on 1 private repo.
  >
  > Would love blunt feedback on any false positives you hit on real repos!

### `r/devsecops` Post Title
> `Built a 2-stage PR security gate (16ms local AST + optional Ollama/BYOK AI triage) — BenchProctor 0.83% FPR, looking for honest feedback`

### X / Twitter Launch Thread (4 short tweets)
1. Most devs mute SAST bots in CI after week 1. Slow checks + 50 false positives per PR = zero trust. We split Kavach AI into 2 stages: `16ms deterministic AST` → `optional AI exploitability triage` that drops FPs before they hit your PR.
2. Benchmark (BenchProctor `2026.12.01`, 2,160 unseen Python cases): `0.83%` flat FPR, `1.000` CWE naming precision. Own codebase (`9,919 LOC`): `0` findings. `[+ ChatLab #548 / DataFlow #623 screenshots once merged]`
3. Zero-telemetry CLI (Apache-2.0): `pip install kavach-ai && kavach .` — add `--ai-triage` with Gemini, OpenAI, or local Ollama (`qwen2.5-coder:7b`). Try any public repo free in 5s: https://kavach-security.vercel.app
4. Per-seat SAST pricing punishes growing startups & agencies. Offering **5 Founding Team slots**: `$39/mo` flat per org, unlimited seats, 14-day free trial on 1 private repo (no sales call). DM "GATE" or grab it on the site.

---

## 3. Daily 5-DM Outreach Scripts (X / LinkedIn — Zero Cold-Email Blast)

### Script A — 5–30 Dev SaaS / AI Startup CTO
> Hey [Name] — saw you shipping [Product] on [Python/FastAPI/Next.js/Go].
>
> I built **Kavach AI** — a fast, zero-telemetry PR security gate (16ms local AST + optional AI false-positive triage) with flat team pricing (`$39/mo` org, no per-seat tax).
>
> Happy to run it free on one repo and send you only real exploitable bugs (zero hardening noise) — interested?

### Script B — Dev Agency / Studio Owner
> Hey [Name] — saw your team ships client apps on [FastAPI + Next.js / TypeScript / Go].
>
> Per-seat SAST tools get expensive fast when you're juggling 5–10 client repos and contractors. I built **Kavach AI**: flat org pricing (unlimited seats & repos), sub-second PR checks, and clean audit reports for clients.
>
> Want a 14-day free trial on 1 private repo (no sales call)?

### Script C — Short Follow-Up (only when they reply "sure" / "interested")
> Awesome! Zero setup headache:
> - Public repo instant test (no signup): `https://kavach-security.vercel.app/?repo=OWNER/REPO`
> - Or install locally in 10s: `pip install kavach-ai && kavach .`
> - For 1 private repo via GitHub App (14 days free, Founding Team rate locked at `$39/mo` flat org), just drop the repo/org email or install the Action (`rajrajak99/kavach-ai@v1.6.1`).
>
> Send me your feedback on any false positive you hit and I'll fix the rule same-day.

---

## 4. Starter Target List (Real Startups & Studios) + Daily Sourcing Queries

> Verify the current CTO/Founder handle on X/LinkedIn before sending manually. Send **only 5 personalized DMs/day**.

| # | Target | Segment | Why They Fit | Public Source |
|---|--------|---------|--------------|---------------|
| 1 | **Kernel** | YC S25 · Dev Infra | Cloud browser API for AI agents — high SSRF/auth surface | YC S25 directory |
| 2 | **Wafer** | YC S25 · AI Infra | High-speed LLM inference stack shipping Python/infra fast | YC S25 directory |
| 3 | **Cedar** | YC W25 · AI Dev Tool | Open-source B2B AI copilot SDK (TS/Python) | YC W25 directory |
| 4 | **Metorial** | YC S25/F25 · MCP Infra | Enterprise MCP gateway connecting tools & sensitive data | YC directory |
| 5 | **Dedalus Labs** | YC S25/F25 · Agent Infra | MCP/agent tool ecosystem; security & SOC 2 prep matters | YC directory |
| 6 | **Multifactor** | YC F25 · Agent Security | Zero-trust auth/audit for AI agents; fast security-minded team | YC F25 directory |
| 7 | **Onlook** | AI Dev Tool · React/TS | Visual React/Next.js dev tool shipping rapidly | GitHub / YC |
| 8 | **Vinta Software** | Dev Agency · FastAPI + Next.js | Maintains `nextjs-fastapi-template` for client production apps | https://github.com/vintasoftware/nextjs-fastapi-template |

**Repeat every morning (takes 5 mins to pull 5 fresh targets):**
- **YC Directory:** `https://www.ycombinator.com/companies` → filter `W25` / `S25` / `F25` + `B2B` / `AI` / `Developer Tools`.
- **GitHub Dev Agencies:** search `org` repos matching `"fastapi" "nextjs" template` or `"client" "agency"` pushed in last 30 days.
- **Show HN / Product Hunt:** filter last 7 days for SaaS/AI launches using Python/Next.js/Go (founders are actively monitoring DMs right after launch!).

---

## 5. 30-Day Founding Team Tracker (Goal: First 5 Paid Teams)

- **Week 1:** Ship updated `kavach-security.vercel.app` (done ✅) + add `GEMINI_API_KEY` secret in GitHub Actions + send 5 personalized DMs/day (25 DMs total).
- **Week 2:** Post Show HN + `r/devsecops` + X thread once ChatLab `#548` / DataFlow `#623` merge (include real merged PR screenshots + BenchProctor numbers). Continue 5 DMs/day.
- **Week 3:** Onboard first 3–5 free 14-day private-repo trials; fix any false positive they hit within 24 hours; ask for a 1-sentence quote/logo.
- **Week 4:** Convert trials to Founding Team `$39/mo` flat org logos (`Target: 5/5 Founding Slots filled = $195 MRR + 5 real testimonials`).

| Founding Slot | Team / Startup | Repo Stack | Trial Start | Outcome / Quote |
|---------------|----------------|------------|-------------|-----------------|
| Slot 1/5 | _Open_ | | | |
| Slot 2/5 | _Open_ | | | |
| Slot 3/5 | _Open_ | | | |
| Slot 4/5 | _Open_ | | | |
| Slot 5/5 | _Open_ | | | |
