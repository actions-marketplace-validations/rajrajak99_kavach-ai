# Hosted GitHub App Deployment Guide (`core/github_app.py`)

Kavach AI's GitHub App daemon (`core/github_app.py`) provides 1-click organization-wide PR auditing without per-repository YAML setup. It verifies GitHub `X-Hub-Signature-256` HMAC signatures (failing closed with HTTP `401` if missing or invalid), mints short-lived `RS256` App JWTs, exchanges installation tokens, fetches PR unified diffs, posts inline ```` ```suggestion ```` review comments, and publishes **Kavach AI Security Gate** Check Runs.

---

## 1. GitHub App Registration Settings

Create a GitHub App at **GitHub Settings → Developer settings → GitHub Apps → New GitHub App**:

- **Webhook URL:** `https://<your-hosted-domain>/webhook`
- **Webhook secret:** Generate a strong random secret and save as `KAVACH_GH_APP_WEBHOOK_SECRET`
- **Repository Permissions:**
  - **Checks:** `Read and write` (publishes `Kavach AI Security Gate` Check Runs)
  - **Pull requests:** `Read and write` (reads PR diffs and posts inline ```` ```suggestion ```` comments)
  - **Contents:** `Read-only` (metadata/repository access)
- **Subscribe to events:**
  - `Pull request` (`opened`, `synchronize`, `reopened`)
  - `Installation` / `Installation repositories`
- **Private key:** Generate a `.pem` private key, note the **App ID**, and format the key as a single-line env var with `\n` escapes for `KAVACH_GH_APP_PRIVATE_KEY`.

---

## 2. Environment Variables

See [`.env.github-app.example`](../.env.github-app.example) for the complete reference:

| Variable | Required | Default | Description |
|---|---|---|---|
| `KAVACH_GH_APP_ID` | Yes | `""` | Numeric GitHub App ID (`iss` claim for `RS256` JWTs) |
| `KAVACH_GH_APP_PRIVATE_KEY` | Yes | `""` | PEM-encoded RSA private key (`\n`-escaped single line supported) |
| `KAVACH_GH_APP_WEBHOOK_SECRET` | Yes | `""` | HMAC-SHA256 webhook secret (`X-Hub-Signature-256`) |
| `KAVACH_GH_API_URL` | No | `https://api.github.com` | GitHub REST API origin (override for GHES) |
| `PORT` | No | `8080` | HTTP listen port (injected by Railway/Render/Fly) |
| `KAVACH_GH_APP_HOST` | No | `0.0.0.0` | HTTP bind host |
| `KAVACH_DEV_ALLOW_UNSIGNED_WEBHOOKS` | No | `0` | **Must remain `0` in production** (fail-closed webhook auth) |

---

## 3. Deployment Options

### Option A: Docker (Local or Any Container Host)

```bash
docker build -t kavach-github-app .
docker run --rm -p 8080:8080 --env-file .env kavach-github-app
```

Verify readiness:

```bash
curl -s http://127.0.0.1:8080/health
```

### Option B: Railway (`railway.json`)

1. Connect `rajrajak99/kavach-ai` in Railway (`railway.json` automatically selects `Dockerfile` + `/health`).
2. Add `KAVACH_GH_APP_ID`, `KAVACH_GH_APP_PRIVATE_KEY`, and `KAVACH_GH_APP_WEBHOOK_SECRET` in Railway Variables.
3. Point your GitHub App Webhook URL to `https://<your-app>.up.railway.app/webhook`.

### Option C: Render (`render.yaml`)

1. Use **New → Blueprint** on Render and select this repository (`render.yaml`).
2. Populate the `sync: false` secrets (`KAVACH_GH_APP_ID`, `KAVACH_GH_APP_PRIVATE_KEY`, `KAVACH_GH_APP_WEBHOOK_SECRET`).
3. Point your GitHub App Webhook URL to `https://<your-service>.onrender.com/webhook`.

### Option D: Fly.io (`fly.toml`)

```bash
fly launch --no-deploy --copy-config
fly secrets set \
  KAVACH_GH_APP_ID="..." \
  KAVACH_GH_APP_PRIVATE_KEY="..." \
  KAVACH_GH_APP_WEBHOOK_SECRET="..."
fly deploy
```

---

## 4. HTTP Endpoints

- `GET /health` (also `/healthz`, `/`): Returns HTTP `200` JSON readiness status with boolean `configured` flags (never exposes secret values).
- `POST /webhook` (also `/api/github/webhook`, `/`): Enforces 5 MiB max payload size (`413`), verifies `X-Hub-Signature-256` fail-closed (`401`), handles GitHub `ping`, `installation`, `installation_repositories`, and `pull_request` events.
