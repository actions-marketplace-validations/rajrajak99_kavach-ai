# Kavach AI Daily Report — 2026-12-18

## 1. Phase 2 Zero-Noise Calibration & Growth Loop
- **Precision Rules Patched from `[Daily Radar]` Issue #7 (`2026-12-18`):**
  1. `core/polyglot/go_scanner.py`: Skip pure single string literals (`"..."`, `'...'`, `` `...` ``) passed as the `-c` command argument in `exec.Command` / `exec.CommandContext` (`CMD_INJ_PATTERNS[0]`), eliminating false-positive `CWE-78` flags on static shell probes while keeping dynamic slices/concatenations (`line[2:]`, `"ls " + userDir`, `fmt.Sprintf(...)`) flagged.
  2. `core/polyglot/ts_scanner.py`: Skip static relative ESM/browser asset loads (`fetch(new URL("./..." | "../...", import.meta.url | location.origin | location.href))`) for `CWE-918` while keeping dynamic `fetch(userUrl)` and `fetch(new URL(userPath, ...))` flagged.
  3. `scripts/daily_radar.py`: Added `qq.com`, `163.com`, `126.com`, `foxmail.com`, `sina.com`, `yeah.net`, and `rediffmail.com` to `_FREE_PERSONAL_EMAIL_DOMAINS` so personal free-mail addresses do not receive the `+30` B2B business-domain email boost.
- **Regression & Unit Tests Added:**
  - `tests/test_zero_noise_regressions.py`: Added `test_go_static_shell_exec_not_flagged_but_dynamic_shell_exec_flagged` and `test_ts_static_relative_new_url_fetch_not_flagged_but_dynamic_url_flagged` (positive + negative cases).
  - `tests/test_daily_radar.py`: Extended `test_is_business_domain_email_excludes_free_personal_providers` with `qq.com`, `163.com`, `foxmail.com`, and `rediffmail.com`.

### Verification Gate
- `python scripts/benchmark_local.py`: **PASSED (`exit=0`)**
  - `[AST] samples/enterprise_vulnerable_system.py`: `1 files, 1,510 LOC -> 280.8 ms (5,378 LOC/s), findings=9`
  - `[AST] core/ (clean codebase sanity check)`: `23 files, 9,033 LOC -> 2114.0 ms (4,273 LOC/s), findings=0`
  - `[CLI] core/`: `exit=0, wall=5.494s`
- `python -m pytest -o pythonpath=. tests/ -q`: **Pending user run in PowerShell** (not executed automatically due to terminal command permission settings).

---

## 2. Daily Radar Issue #7 Triage (`2026-12-18`)
- **#1 `openhackai/OpenHack`** (`503★`, `team@openhack.com`, `https://openhack.com`, B2B `+55`): `src/cli/dashboard.ts:L61,L111` are localhost CLI dashboard calls (FP); `src/harnesses/pentest/docker.ts:L80` (`fetch(url, ...)`) needs manual source inspection before any outreach.
- **#2 `cv-cat/Spider_XHS`** (`8,797★`, `992822653@qq.com`): `requests.get(self.base_url + api, ...)` is an API client helper (FP), and `qq.com` is now excluded from B2B email boost — **skip outreach**.
- **#3 `ModelTC/LightX2V`** (`3,103★`, `Organization`, `https://x2v.light-ai.top`, B2B `+25`): `lightx2v/common/offload/shared_weight_coordinator.py:L126` (`pickle.loads(self.store.get(key))`) — needs manual source inspection to verify whether `self.store` is networked (`TCPStore`/Redis) vs in-process before any outreach.
- **#4 `pf-lang/pipefish`** (`203★`, `timphardcastle@gmail.com`): `klee/klee-server.js:L75` (`fetch(new URL("./pipefish.wasm", import.meta.url))`) is a verified **False Positive** (now filtered in `ts_scanner.py`); `source/hub/hub.go:L176` (`exec.Command("sh", "-c", line[2:])`) and `source/vm/externals.go:L26` need manual source inspection before any outreach.
- **#5 `metaspartan/mactop`** (`1,770★`): `internal/app/thunderbolt.go:L141` (`exec.Command("bash", "-c", \`ioreg -r -c IOUSBHostDevice ...\`)`) is a verified **False Positive** (now filtered in `go_scanner.py`) — **skip outreach**.
- **#6 `margbug01/MyDouyin`** (`5,141★`): Local CLI diagnostic tool (`cmd/hevcdiag`, `cmd/hgdiag`) — **skip outreach**.

---

## 3. Marketing Queue & Open Upstream PR
- Ready-to-post community outreach drafts (`r/SideProject`, `r/Python`, `r/developersIndia`, etc.) are maintained in `MARKETING_QUEUE.md`. *(Do not re-submit `https://github.com/rajrajak99/kavach-ai` on Hacker News since `Show HN` item `50906837` was already submitted on `2026-12-15`.)*
- **Upstream PR Tracking:** `https://github.com/Roy3838/Observer/pull/33` (`CWE-95` fix in `ToolsModal.tsx`, commit `586a058d`) has all 4 review comments addressed and is awaiting maintainer merge.

---

## 4. Approval-Gated Commands (Waiting on Founder Approval)
> **None of these were executed automatically:**
- **1) Verify unit tests locally:**
  ```powershell
  cd C:\Users\CHANDAN\.gemini\antigravity\scratch\kavach-ai
  python -m pytest -o pythonpath=. tests/ -q
  ```
- **2) Quick 1-command source check for the 3 unverified `#7` candidates before deciding on any outreach:**
  ```powershell
  (Invoke-RestMethod "https://raw.githubusercontent.com/openhackai/OpenHack/main/src/harnesses/pentest/docker.ts").Split("`n")[65..95]
  (Invoke-RestMethod "https://raw.githubusercontent.com/ModelTC/LightX2V/main/lightx2v/common/offload/shared_weight_coordinator.py").Split("`n")[100..145]
  (Invoke-RestMethod "https://raw.githubusercontent.com/pf-lang/pipefish/main/source/hub/hub.go").Split("`n")[160..195]
  ```
- **3) Commit & push after `pytest` passes (ask/confirm before pushing):**
  ```powershell
  git add core/polyglot/go_scanner.py core/polyglot/ts_scanner.py scripts/daily_radar.py tests/test_zero_noise_regressions.py tests/test_daily_radar.py DAILY_REPORT.md MARKETING_QUEUE.md
  git commit -m "fix(calibration): filter static Go sh -c, TS relative new URL fetch & free email domains"
  git push origin main
  ```
