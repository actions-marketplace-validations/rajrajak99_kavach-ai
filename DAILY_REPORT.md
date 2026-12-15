# Kavach AI Daily Report — 2026-12-15

## 1. Engineering Summary (Priority 4 Completed)
- **Task Executed:** **Priority 4 — Hosted GitHub App Deployment Prep** (`core/github_app.py`)
- **Files Changed / Created:**
  - `core/github_app.py`:
    - Added stdlib `ThreadingHTTPServer` HTTP daemon (`create_webhook_server`, `_read_health_status`, `main` CLI entrypoint for `python -m core.github_app`).
    - Added `GET /health` (`/healthz`, `/`) returning non-sensitive boolean readiness metadata (`app_id`, `private_key`, `webhook_secret`, `dev_unsigned_allowed`).
    - Added `POST /webhook` (`/api/github/webhook`, `/`) enforcing `Content-Length` bounds (`MAX_WEBHOOK_PAYLOAD_BYTES = 5 MiB`, HTTP `411`/`400`/`413`), fail-closed `X-Hub-Signature-256` HMAC verification before JSON parsing (HTTP `401` on missing/invalid signatures), `ping` handling, security headers (`X-Content-Type-Options: nosniff`, `Cache-Control: no-store`), and routing to `GitHubAppDaemon.handle_webhook_event`.
  - `tests/test_github_app.py`:
    - Added `test_github_app_http_server_health_and_fail_closed_webhook` covering `GET /health`, fail-closed `401` on unsigned `POST /webhook`, valid HMAC `ping`, and valid HMAC `pull_request` inline diff audit (`SECURITY_GATE_FAILED`).
  - `Dockerfile` & `.dockerignore`:
    - Added slim Python 3.11 container image (`requests>=2.31.0`, `cryptography>=41.0.0`), non-root user (`kavach`, UID `10001`), `/health` `HEALTHCHECK`, and `CMD ["python", "-m", "core.github_app"]`.
  - `railway.json`, `render.yaml`, `fly.toml`:
    - Added 1-click PaaS deployment manifests configured for `Dockerfile` builds and `/health` readiness checks.
  - `.env.github-app.example` & `docs/GITHUB_APP_DEPLOYMENT.md`:
    - Added environment variable template and GitHub App registration + Docker/Railway/Render/Fly deployment guide.
  - `ANTIGRAVITY_MASTER_GUIDE.md`:
    - Marked **Priority 4** complete (`[x]`) so the next sprint run advances to **Priority 5 — Weekly Quality, Benchmark & Distribution Check**.

### Verification Gate (All Green)
- `python -m pytest -o pythonpath=. tests/ -q`: **161 passed** in `12.52s`
- `kavach-web/` `node --test tests/license.test.mjs`: **3/3 passed** (`fail 0`, `499.29ms`)
- `kavach-web/` `npm run build`: **Compiled successfully** (Next.js App Router routes `/api/license`, `/api/scan`, `/api/scan-repo`, `/api/scan-zip`, `87.4 kB` shared first-load JS)
- `python scripts/benchmark_local.py`: **PASSED (`exit=0`)**
  - `[AST] samples/enterprise_vulnerable_system.py`: `1 files, 1,510 LOC -> 331.0 ms (4,562 LOC/s), findings=9`
  - `[AST] core/ (clean codebase sanity check)`: `23 files, 9,002 LOC -> 2594.8 ms (3,469 LOC/s), findings=0`
  - `[CLI] samples/enterprise_vulnerable_system.py`: `exit=1, wall=0.914s`
  - `[CLI] samples/test_network.cpp`: `exit=1, wall=0.602s`
  - `[CLI] core/`: `exit=0, wall=6.131s`

---

## 2. Daily Radar Triage (`2026-12-15`)
- Web search on `rajrajak99/kavach-ai/issues` for `"[Daily Radar]"` returned no indexed open issues.
- Executed `python scripts/daily_radar.py --min-stars 200 --per-lang 2 --out radar_report.md`:
  - Scanned **6** active public repositories (`20+` stars, pushed within 14 days).
  - **Result:** `_No high-signal candidate findings surfaced in today's batch._` (see `radar_report.md`).
- Because today's 6-repo batch returned 0 high-signal candidates, the top 3 candidate repos below are **carried forward from the 2026-12-14 `DAILY_REPORT.md` triage** for Raja's manual review (or run `python scripts/daily_radar.py --min-stars 20 --per-lang 4 --out radar_report.md` for a wider batch).

---

## 3. Ready-to-Send PR Summaries & Outreach Drafts (Top 3 Candidate Repos — Carried Forward From 2026-12-14, Awaiting Founder Review)
> **Human verification required before opening any PR or sending any email.**

### Candidate 1: `Flow-Tube/Flow-Desktop` (⭐ 422 · TypeScript / Tauri)
- **Radar Findings (`CWE-918` SSRF — HIGH):**
  - `src-tauri/src/media_ext/prelude.js:L231`: `return settle(host.fetch(String(url), json(request)));`
  - `src-tauri/src/media_ext/prelude.js:L245`: `fetchAll: (reqs) => Promise.all(reqs.map(([url, init]) => fetch(url, init)...))`
- **Ready-to-Send PR Summary:**
  > **Title:** `security(media_ext): validate outbound fetch URLs in extension prelude`
  >
  > **Summary:** While reviewing `src-tauri/src/media_ext/prelude.js`, `host.fetch` (`L231`) and `fetchAll` (`L245`) forward extension-supplied URLs without restricting non-HTTP(S) protocols or loopback/private network targets. This PR adds a lightweight URL validation helper (`http:`/`https:` scheme check and private-IP/localhost guard for untrusted media extensions) to harden the extension runtime against SSRF (`CWE-918`).
- **Founder / Maintainer Outreach Email Draft:**
  - **Subject:** Security hardening suggestion for `Flow-Tube/Flow-Desktop` (`media_ext/prelude.js` outbound fetch)
  - **Body:**
    > Hi Flow-Tube maintainers,
    >
    > Congrats on the momentum around Flow-Desktop! I ran a static AST/taint scan on `src-tauri/src/media_ext/prelude.js` and noticed that `host.fetch` (line 231) and `fetchAll` (line 245) accept arbitrary URLs from media extension code without scheme or private-network checks (`CWE-918`).
    >
    > If media extensions can be third-party or user-installed, adding a small `https:`/`http:` + local/metadata IP guard before dispatching `fetch` can help prevent unintended SSRF against localhost services. Happy to open a clean, minimal PR with unit tests if that's helpful!
    >
    > Best,  
    > Raja (Kavach AI — https://github.com/rajrajak99/kavach-ai)

---

### Candidate 2: `jobehi/isThisTechDead` (⭐ 201 · JavaScript / Python)
- **Radar Findings (`CWE-502` Insecure Deserialization — CRITICAL):**
  - `tech-registry/scripts/import.js:L67`: `const tech = yaml.load(content);`
  - `tech-registry/scripts/validate.js:L33`: `return yaml.load(schemaContent);`
  - `tech-registry/scripts/validate.js:L66`: `const tech = yaml.load(content);`
  - *(Verify `package.json` `js-yaml` version before opening PR: `js-yaml < 4.0.0` defaults to unsafe schema, whereas `>= 4.0.0` defaults to `CORE_SCHEMA`; passing `{ schema: yaml.JSON_SCHEMA }` or `CORE_SCHEMA` makes safety explicit.)*
- **Ready-to-Send PR Summary:**
  > **Title:** `security(tech-registry): enforce safe YAML schema in import and validate scripts`
  >
  > **Summary:** `tech-registry/scripts/import.js` (`L67`) and `tech-registry/scripts/validate.js` (`L33`, `L66`) call `yaml.load(...)` without specifying an explicit safe schema. This PR explicitly passes `{ schema: yaml.JSON_SCHEMA }` (or `CORE_SCHEMA`) when parsing registry and schema YAML files to guard against unsafe YAML tag deserialization (`CWE-502`) across contributor PRs.
- **Founder / Maintainer Outreach Email Draft:**
  - **Subject:** Quick YAML parsing hardening PR for `jobehi/isThisTechDead`
  - **Body:**
    > Hi there,
    >
    > Love the `isThisTechDead` registry! During a static security scan of `tech-registry/scripts/`, I noticed `yaml.load(...)` is called in `import.js` (line 67) and `validate.js` (lines 33, 66) without an explicit safe schema option (`CWE-502`).
    >
    > Passing an explicit safe schema (such as `CORE_SCHEMA` / `JSON_SCHEMA`) ensures contributor-submitted YAML files can never trigger unexpected tag evaluation even across older `js-yaml` versions. Happy to submit a small 3-line PR if you'd like!
    >
    > Best,  
    > Raja (Kavach AI — https://github.com/rajrajak99/kavach-ai)

---

### Candidate 3: `mifi/lossless-cut` (⭐ 47,064 · TypeScript)
- **Radar Findings (`CWE-918` SSRF — HIGH):**
  - `script/checkReleaseAssets.ts:L17`: ``const response = await fetch(`https://api.github.com/repos/${repo}/${path}`, ...)``
  - `script/downloadFfmpeg.ts:L24`: `const response = await fetch(url);`
  - `script/featureMedia.ts:L60`: `const response = await fetch(url);`
  - *(Note: These live in maintainer build scripts under `script/`. Verify whether `repo`/`path`/`url` originate from CI env/CLI inputs before proposing a PR.)*
- **Ready-to-Send PR Summary:**
  > **Title:** `chore(scripts): validate target URLs and GitHub repo slugs in build scripts`
  >
  > **Summary:** `script/checkReleaseAssets.ts` (`L17`), `script/downloadFfmpeg.ts` (`L24`), and `script/featureMedia.ts` (`L60`) pass dynamic `repo`/`path`/`url` values directly to `fetch()`. This PR adds strict owner/repo slug validation (`^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$`) and `https:` protocol enforcement on download URLs before calling `fetch()`.
- **Founder / Maintainer Outreach Email Draft:**
  - **Subject:** Small build-script URL validation hardening for `mifi/lossless-cut`
  - **Body:**
    > Hi Mikael,
    >
    > Huge fan of LosslessCut! While testing our static analyzer across open-source TypeScript repos, it flagged dynamic `fetch()` calls in `script/checkReleaseAssets.ts` (`L17`), `script/downloadFfmpeg.ts` (`L24`), and `script/featureMedia.ts` (`L60`).
    >
    > Even though these are maintainer build scripts, adding a small `https:` protocol + repo-slug regex guard helps prevent malformed CI env vars or redirect mishaps. Would you be open to a tiny PR?
    >
    > Best,  
    > Raja (Kavach AI — https://github.com/rajrajak99/kavach-ai)

---

## 4. Approval-Gated Commands (Waiting on Founder Approval)
> **None of these were executed automatically:**
- Review local diff first (note: `git pull --rebase` was not executed earlier due to shell permission denial; sync before pushing):
  ```powershell
  git status
  git diff core/github_app.py tests/test_github_app.py ANTIGRAVITY_MASTER_GUIDE.md
  ```
- Stage, commit & push when approved (avoid committing untracked `radar_report.md` unless intended):
  ```powershell
  git add core/github_app.py tests/test_github_app.py Dockerfile .dockerignore railway.json render.yaml fly.toml .env.github-app.example docs/GITHUB_APP_DEPLOYMENT.md ANTIGRAVITY_MASTER_GUIDE.md DAILY_REPORT.md
  git commit -m "feat(github-app): add HTTP webhook server, container & PaaS deployment configs (Priority 4)"
  git pull --rebase
  git push origin main
  ```
- Optional production web deploy (only when ready):
  ```powershell
  cd kavach-web; vercel --prod
  ```
- Optional PyPI publish (only when version bumped & token configured):
  ```powershell
  python -m twine upload dist/*
  ```
