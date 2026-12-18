# Kavach AI — Distribution & Launch Queue (`MARKETING_QUEUE.md`)

> **Human-in-the-loop rule:** Review and post manually from your authenticated browser/community accounts. Never auto-post or spam multiple subreddits simultaneously with identical text.

---

## Status Check: Hacker News (`Show HN`)
- **Already Submitted (`2026-12-15`):** `https://news.ycombinator.com/item?id=50906837`
- **Action:** Do **not** re-submit `https://github.com/rajrajak99/kavach-ai` to `news.ycombinator.com/submit` today (HN penalizes duplicate URL submissions). Save the next HN submission for a standalone technical blog post / deep-dive teardown later.

---

## Post 1 — Reddit `r/SideProject` (Submit: `https://www.reddit.com/r/SideProject/submit`)

- **Title:**
  > I built an Apache-2.0 local AST security scanner (0.83% FPR) that scans any public GitHub repo in your browser and generates git-apply patches

- **Body:**
  > Hey r/SideProject!
  >
  > I kept getting burned by CI security scanners that either took 30–60s+, sent source code to cloud LLM APIs, or spammed PRs with noisy style warnings so teammates muted them.
  >
  > So I built **Kavach AI** (Apache-2.0) — a local-first deterministic AST + cross-file taint scanner for Python, JS/TS, Go, C/C++, and Terraform that outputs unified `git apply` patches and 1-click GitHub PR `suggestion` blocks.
  >
  > **Try it in 5 seconds (no login/install):**
  > - Live Web Repo Scanner: https://kavach-security.vercel.app/?repo=rajrajak99/kavach-ai
  > - Or scan any public repo by changing `?repo=owner/repo`
  > - Or locally in terminal: `pip install --upgrade kavach-ai && kavach .`
  >
  > **Verified numbers (no inflated marketing claims):**
  > - **Out-of-sample holdout (BenchProctor `2026.12.01`, 2,160 unseen Python cases):** `0.83%` flat false-positive rate (`0.6%` on FastAPI & Flask) and `1.000` CWE naming precision (`CWE-78`, `CWE-89`, `CWE-502`)
  > - **Self-scan check (`python scripts/benchmark_local.py`):** `23` core Python modules (`9,023` LOC) scanned in `~2.0s` pure AST with `0` findings; `172/172` `pytest` tests passing
  > - **Real wild-bug catch today:** Flagged an unsafe `new Function(...)` evaluation (`CWE-95`) in `Roy3838/Observer` (`1.8k+` stars) — submitted a clean fix in PR `#33` (`https://github.com/Roy3838/Observer/pull/33`, CI checks passing), alongside earlier credited catches in `adamrefaey/asynctasq` (`v2.0.0`), `browser-use/browser-use` (`ec77a742`), and `profxadke/infosecNews` (`#1`)
  >
  > **GitHub (Apache-2.0):** https://github.com/rajrajak99/kavach-ai
  >
  > Honest limitation: Static AST + taint rules can still miss cross-service dataflows or produce edge-case FPs on custom wrappers, so patches are always reviewable suggestions (plus `--heal --test-cmd "pytest"` rolls back automatically if tests fail).
  >
  > Would love feedback — paste any public repo into the web scanner and tell me if it hits a false positive!

---

## Post 2 — Reddit `r/Python` (Submit: `https://www.reddit.com/r/Python/submit`)

- **Title:**
  > Kavach AI (Apache-2.0): Local Python AST & cross-file taint scanner with unified git-apply patches and 0.83% holdout FPR

- **Body:**
  > Sharing a Python static security analyzer & auto-remediation CLI I've been building: **Kavach AI** (`Apache-2.0`, `https://github.com/rajrajak99/kavach-ai`).
  >
  > **Why I built it:**
  > I wanted a pre-merge scanner that runs deterministically in pure Python (`ast` + intra/cross-file taint tracking) without uploading code to external LLM APIs, avoids stylistic linter noise, and emits reviewable `git apply` unified diffs (or `--heal --test-cmd "pytest"` to validate fixes against your test suite and roll back on failure).
  >
  > **How it reduces false positives in Python:**
  > - Tracks safe parameterized SQL placeholders (`",".join("?" * len(keys))`, bound tuples, ORM `.bindparams(...)`, uppercase constants) so dynamic placeholder builders don't trigger `CWE-89`.
  > - Tracks upstream sanitizer/validation guards (`int()`, `re.fullmatch(...)` with early return/raise, `path.is_relative_to(...)`, `yaml.CSafeLoader` aliases, `urlparse` host allowlists).
  > - Supports Python cross-file call taint (`ProjectASTScanner`) as well as JS/TS, Go, C/C++, and Terraform (`SARIF 2.1.0` and `--json` outputs supported).
  >
  > **Reproducible benchmarks (`python scripts/benchmark_local.py`):**
  > - `core/` (`23` files, `9,023` LOC): `~2.0s` pure AST (`0` findings); `172/172` `pytest` tests passing.
  > - BenchProctor `2026.12.01` out-of-sample holdout (`2,160` unseen Python cases across Django/FastAPI/Flask): `0.83%` flat FPR (`0.0%` on targeted `python/django` 48 TP and `python/fastapi` 85 TP checks), `1.000` CWE naming precision.
  >
  > **Try locally:**
  > ```bash
  > pip install --upgrade kavach-ai
  > kavach .
  > ```
  > *(Or zero-install browser test on any public repo: https://kavach-security.vercel.app/?repo=rajrajak99/kavach-ai)*
  >
  > Feedback on Python AST edge cases, ORM wrappers, or false positives you hit on real codebases is super welcome!

---

## Post 3 — Reddit `r/developersIndia` (Submit: `https://www.reddit.com/r/developersIndia/submit`)

- **Title:**
  > Built Kavach AI (Apache-2.0): Local-first AST security scanner that catches SQLi/RCE/secrets in PRs and generates 1-click fixes

- **Body:**
  > Hey folks, I built **Kavach AI** (`Apache-2.0`), an open-source static security scanner and auto-patcher for Python, JS/TS, Go, C/C++, and Terraform.
  >
  > **What it does:**
  > - Runs 100% locally in your terminal/CI (`pip install --upgrade kavach-ai && kavach .`) — no source code sent to cloud LLMs.
  > - Catches high-signal bugs (`CWE-89` SQLi, `CWE-78` CMDi, `CWE-95` `eval`/`new Function`, `CWE-502` unsafe deserialization, `CWE-918` SSRF, `CWE-798` leaked keys) and outputs `git apply`-ready `.patch` diffs or GitHub PR inline suggestions.
  > - Measured `0.83%` false-positive rate on a `2,160`-case Python holdout benchmark (`172/172` tests passing, `0` findings on self-scan of `core/`).
  > - Caught a real `CWE-95` code execution bug today in `Roy3838/Observer` (`1.8k+` stars) — PR `#33` (`https://github.com/Roy3838/Observer/pull/33`) is open with passing checks.
  >
  > **Zero-install browser demo (paste any public repo):**
  > https://kavach-security.vercel.app/?repo=rajrajak99/kavach-ai
  > **GitHub:** https://github.com/rajrajak99/kavach-ai
  >
  > Would love for Indian devs/maintainers here to test it on your side projects or backend repos and tell me what breaks or triggers false positives!

---

## Post 4 — Discord Showcase (`100xDevs` / `developersIndia` `#showcase` / `#projects`)

```text
Hey everyone! Built **Kavach AI** (Apache-2.0) — a local-first AST + cross-file taint security scanner that catches SQLi, SSRF, RCE (`eval`/`new Function`), and leaked secrets in PRs and generates 1-click `git apply` patches (zero code sent to external LLMs).

- Try in browser on any public GitHub repo (no install): https://kavach-security.vercel.app/?repo=rajrajak99/kavach-ai
- Or CLI: `pip install --upgrade kavach-ai && kavach .`
- Verified stats: `0.83%` FPR on 2,160 unseen Python cases, `172/172` tests passing, and today's real catch in `Roy3838/Observer` (`1.8k+` stars, `CWE-95` PR `#33` with passing checks).
- GitHub: https://github.com/rajrajak99/kavach-ai

Drop a public repo link or try it on your own project — happy to hear any false positives or feedback!
```

---

## Post 5 — Dev.to Technical Teardown (`https://dev.to/new`)

- **Title:**
  > How We Cut Static Security False Positives to 0.83% (and Caught a `new Function()` RCE in a 1.8k-Star AI Repo)

- **Tags (up to 4):**
  > `security`, `opensource`, `python`, `typescript`

- **Markdown Body:**
  ```markdown
  Most developers mute SAST bots in CI within a week — not because static analysis isn't useful, but because of **noise**:
  - Flagging `RegExp.prototype.exec()` in TypeScript as `CWE-78` command injection
  - Flagging Cloudflare Worker `async fetch(request, env) {` handlers as `CWE-918` SSRF
  - Flagging `tx.Exec(ctx, "SELECT ... $1", id)` parameterized SQL in Go when a multi-line regex jumps across statements
  - Sending source code to third-party cloud LLM APIs and waiting 30–60s+ per PR

  While building **[Kavach AI](https://github.com/rajrajak99/kavach-ai)** (Apache-2.0), a local-first AST & cross-file taint scanner for Python, JS/TS, Go, C/C++, and Terraform, every time our daily public-repo radar hit a false positive in the wild, we turned that exact bug into a regression test.

  Here is what actually moved our false-positive rate down—and a real bug it surfaced today.

  ---

  ### 1. Eliminating Real-World False Positives (3 Examples From Live Repos)

  1. **TypeScript `RegExp.exec()` vs. `child_process.exec()`:**
     Naively matching `\bexec\(` flags `/^\/saves\/(\d+)$/.exec(pathname)` as OS command injection. Constraining the rule to `child_process`/`cp` receivers or bare `exec(` (and skipping method declarations like `async exec(command, args) {`) kills the false positive while still catching real shell injection.
  2. **Cloudflare Worker Handlers vs. Outbound `fetch()`:**
     Matching `\bfetch\(` flags `export default { async fetch(request, env) {` as SSRF. Explicitly skipping method/function declarations and non-global object `.fetch()` calls (like `team.fetch(sent)`) keeps real `fetch(userUrl)` and `globalThis.fetch(input)` detections clean.
  3. **Go Parameterized SQL vs. Multi-Line Regex Bleed:**
     A classic static-analyzer pitfall: `re.DOTALL` with `["'].*?["']\s*\+` allows `.*?` to jump out of `"SELECT set_config('app.tenant_id', $1, true)"` down to a `+` operator 15 lines later. Constraining string literals per quote type (`"[^"\n]*"`) fixed the bleed completely.

  ---

  ### 2. Real Wild-Bug Catch: `new Function()` in an AI Agent UI (`CWE-95`)

  When we ran our calibrated scanner across active open-source AI projects, it flagged `app/src/components/AgentCard/ToolsModal.tsx` (`L1188`) in **`Roy3838/Observer`** (1.8k+ GitHub stars):

  ```tsx
  const func = new Function(...Object.keys(mockContext), `return ${arg}`);
  const result = func(...Object.values(mockContext));
  ```

  Because `freshCall.args` can come from imported/community agents or model-generated tool calls, evaluating `arg` with `new Function()` allows arbitrary JavaScript execution inside the user's app session when previewing tool calls.

  Since the UI only needed literal values, simple template interpolations, and `mockContext` property lookups, we replaced `new Function()` with a small zero-dependency `evaluateMockArg` helper (blocking `__proto__`, `constructor`, and `prototype`) and opened **[PR #33](https://github.com/Roy3838/Observer/pull/33)** (all CI checks passing).

  Earlier credited catches include `adamrefaey/asynctasq` (`v2.0.0`), `browser-use/browser-use` (`ec77a742`), and `profxadke/infosecNews` (`#1`).

  ---

  ### 3. Reproducible Verification Numbers (No Marketing Fluff)

  - **Out-of-sample holdout (`BenchProctor 2026.12.01`, 2,160 unseen Python cases, frozen rules):** `0.83%` flat FPR (`0.6%` on FastAPI & Flask) and `1.000` CWE naming precision (`CWE-78`, `CWE-89`, `CWE-502`).
  - **Targeted framework suites:** `python/django` (`48 TP / 0 FP`), `python/fastapi` (`85 TP / 0 FP`), `go/gin` (`51 TP / 0 FP`).
  - **Self-scan benchmark (`python scripts/benchmark_local.py`):** `23` core Python modules (`9,023` LOC) scanned in `~2.0s` pure AST with **`0` findings**; `172/172` `pytest` tests passing.

  ---

  ### Try It Yourself in 5 Seconds

  - **Zero-install Web Repo Scanner:** [kavach-security.vercel.app](https://kavach-security.vercel.app/?repo=rajrajak99/kavach-ai) (paste any public `owner/repo`)
  - **Local CLI (Apache-2.0):**
    ```bash
    pip install --upgrade kavach-ai
    kavach .
    ```
  - **GitHub Repository:** [github.com/rajrajak99/kavach-ai](https://github.com/rajrajak99/kavach-ai)

  *Honest tradeoff:* Static AST + taint rules can still miss cross-service dataflows or hit edge-case FPs on custom wrappers—so Kavach AI outputs reviewable unified `.patch` diffs (and supports `--heal --test-cmd "pytest"` with automatic rollback if tests fail).

  Try it on one of your repos and drop a comment if you hit any false positive!
  ```

---

## Post 6 — LinkedIn Founder Post

```text
Most dev teams mute security bots in CI within a week because of false-positive noise.

This week, while calibrating Kavach AI (Apache-2.0) against real-world open-source repos, we eliminated 3 classic static-analysis false positives (TypeScript RegExp.exec(), Cloudflare Worker async fetch() handlers, and Go multi-line SQL regex bleed)—and immediately surfaced a real CWE-95 code-execution bug (`new Function()`) in a 1.8k-star open-source AI agent repo (`Roy3838/Observer`, PR #33 with CI checks passing).

Verified numbers so far:
- 0.83% flat FPR across 2,160 unseen Python holdout cases (1.000 CWE naming precision)
- 0.0% FPR on targeted Django, FastAPI, and Go/Gin suites
- 0 findings across Kavach AI's own 23 core modules (9,023 LOC, ~2.0s pure AST)
- 172/172 unit tests passing + self-hostable GitHub App webhook daemon (zero code egress)

Try it on any public GitHub repo in 5 seconds:
https://kavach-security.vercel.app/?repo=rajrajak99/kavach-ai

Or locally in your terminal:
`pip install --upgrade kavach-ai && kavach .`

GitHub: https://github.com/rajrajak99/kavach-ai

#DevSecOps #AppSec #OpenSource #Python #TypeScript #CyberSecurity
```

