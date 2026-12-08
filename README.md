**English** | [Русский](README.ru.md)

# BLACK ICE

Multi-agent autonomous SOC / DevOps orchestrator with independent AI oversight, HMAC-signed command approvals, write-only secret storage, and a universal zero-dependency log agent.

## Architecture

Black ICE splits server monitoring and remediation across **4 specialized AI roles** from **4 independent providers** (all customizable in UI via OpenRouter):

```
Logs & Metrics (POST /api/v1/ingest + local collector)
        │
        ▼
  [L0 Redactor] ── strips secrets, tokens, emails, keys
        │
        ▼
  [L1 Scanner]  ── filters noise, escalates real anomalies
        │
        ▼
  [L2 Tactician] ─ correlates cross-service issues, filters false positives
        │
        ▼
  [L3 Strategist]─ read-only inspection (SSH/local) & remediation plan
        │
        ▼
  [Overseer]    ── independent audit: APPROVE (HMAC-signed) / REVISE / VETO
```

### Key Features

- **Safety-first execution:** `L3` cannot run mutating commands in `run_readonly`. Every mutating plan requires an HMAC-signed `APPROVE` from the independent `Overseer` (or explicit Owner Override).
- **Modes:** `SHADOW` (dry-run plans without touching servers), `ACTIVE` (full execution after `APPROVE`), `PAUSED`.
- **Write-only Secrets UI:** Add, rotate, or delete your OpenRouter API Key, Ingest Token, and Telegram credentials directly in **Settings**. Keys are stored once and never sent back to the browser.
- **Universal Log Agent (`agent/black_ice_agent.py`):** Zero-dependency Python 3 agent to stream any service logs, systemd unit statuses, and CPU/RAM/Disk metrics from your servers to `POST /api/v1/ingest`.
- **Budget & Loop Guards:** Daily OpenRouter USD cap, per-branch negotiation budget cap, explicit `next_turn` handoff protocol, silent Overseer audit, and automatic context compaction.
- **Arctic Web UI:** 5 themes, collapsible sidebars, live AI activity lamps, command syntax highlighting with one-click copy, full-width activity feed, and smooth chat scroll.

## Quick Start

### Option 1: Docker Compose

```bash
cp .env.example .env
# Set a strong admin password in .env (required by docker-compose.yml):
# BLACK_ICE_ADMIN_PASSWORD=your-strong-password
cp nodes.example.json nodes.json
docker compose up -d --build
```

By default Docker Compose binds the UI to `127.0.0.1:8787` (set `BLACK_ICE_BIND=0.0.0.0` in `.env` only behind a reverse proxy or firewall).
Open `http://127.0.0.1:8787`, sign in with your password, click the **Settings** gear icon, and paste your OpenRouter API key.

### Option 2: Python 3.11+

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp nodes.example.json nodes.json
uvicorn app.main:app --host 127.0.0.1 --port 8787
```

## Connecting Remote Servers (Log Agent)

1. In Black ICE UI, open **Settings -> Ingest Token** and click **Generate new token** (shown once — copy it).
2. On any Linux server you want to monitor, run the zero-dependency agent:

```bash
python3 agent/black_ice_agent.py \
  --server http://YOUR_BLACK_ICE_HOST:8787 \
  --token YOUR_INGEST_TOKEN \
  --node web-01 \
  --log nginx:/var/log/nginx/error.log \
  --log auth:/var/log/auth.log \
  --service nginx \
  --service docker
```

Or install it as a systemd service:

```bash
sudo bash agent/install-agent.sh --server http://YOUR_BLACK_ICE_HOST:8787 --token YOUR_INGEST_TOKEN --node web-01
```

Or push logs from any app/script directly to `POST /api/v1/ingest`:

```bash
curl -X POST http://YOUR_BLACK_ICE_HOST:8787/api/v1/ingest \
  -H "Content-Type: application/json" \
  -H "X-Ingest-Token: YOUR_INGEST_TOKEN" \
  -d '{"node_id":"api-01","items":[{"service":"backend","level":"ERROR","line":"Database connection timeout"}]}'
```

## License

AGPL-3.0 — see [LICENSE](LICENSE).
