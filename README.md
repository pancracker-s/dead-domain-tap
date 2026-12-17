# dead-domain-tap

Auto-discover dead domains, fingerprint subdomain takeovers, and harvest their webhooks — all in one dark web app.

## Features

1. **Auto-Discover** — feed it a keyword (dead startup, expired brand, TLD). Pulls subdomains from Certificate Transparency logs (crt.sh), checks DNS, flags NXDOMAIN domains plus live takeover fingerprints.
2. **Manual Scan** — paste a list of targets, get concurrent fingerprinting across 25+ services.
3. **Webhook Catcher** — `/catch/*` endpoint logs every HTTP request to DB. Point dead domains' callbacks at it and own the stream.
4. **Dashboard** — live findings table, risk badges, capture log, JSON API.
5. **PostgreSQL ready** — auto-detects `DATABASE_URL`, falls back to SQLite locally.

## Quick Start (Local)

```bash
git clone https://github.com/pancracker-s/dead-domain-tap.git
cd dead-domain-tap
pip install -r requirements.txt
python3 app.py
```

Open `http://localhost:5000`. Uses SQLite by default.

## Deploy to CoalByte (Free, 24/7, No Card)

1. Sign up at **coalbyte.com** — no credit card required
2. Create a **Python 3.12** container (1 GB RAM, 1 vCPU, 8 GB NVMe)
3. Add a **PostgreSQL** service (1 GB RAM, 8 GB NVMe)
4. In the Python container:
   - Set **Startup File**: `app.py`
   - Set **Startup Command**: `gunicorn app:app --bind 0.0.0.0:$PORT --workers 2 --threads 4 --timeout 120`
   - Add **Environment Variable**: `DATABASE_URL` = your Postgres connection string (from the Postgres service panel)
   - Example: `postgresql://pelican:yourpassword@luna.coalbyte.fun:27026/coalbyte_db`
5. Deploy — you get `https://yourname.coalbyte.fun` with auto-SSL

## Deploy to Render (Free Tier, Spins Down After 15min Idle)

1. Fork this repo
2. Go to **render.com** → New → Blueprint → Connect repo
3. It reads `render.yaml` and provisions:
   - Free Web Service (750 hrs/mo)
   - Auto-deploys on push
4. Add `DATABASE_URL` in Render dashboard (use Render's free Postgres or external)
5. Get `https://your-app.onrender.com`

## Deploy to Anywhere (Docker)

```dockerfile
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
EXPOSE 5000
CMD ["gunicorn", "app:app", "--bind", "0.0.0.0:5000", "--workers", "2", "--threads", "4", "--timeout", "120"]
```

## Usage Workflow

1. **Auto-Discover** — enter a dead company name (e.g. `theranos`, `quibi`, `juicero`)
2. Watch **HIGH** / **DEAD_DNS** findings land on dashboard
3. Backorder/grab the juiciest expired domains
4. Point their CNAME/webhook endpoints at `https://your-domain/catch/*`
5. **Captured Webhooks** page fills with every callback — method, path, headers, body, source IP

## Routes

| Route | Method | Description |
|-------|--------|-------------|
| `/` | GET | Dashboard with stats & findings table |
| `/discover` | GET/POST | Auto-discover by keyword |
| `/scan` | POST | Manual target list scan |
| `/catch/<path>` | ALL | Webhook harvester (logs to DB) |
| `/caught` | GET | View captured webhooks |
| `/api/findings` | GET | JSON findings |
| `/api/captures` | GET | JSON captures |
| `/api/captures/count` | GET | Capture count for live badge |
| `/health` | GET | Health check (for load balancers) |

## Stack

- **Flask** + **Gunicorn** (WSGI)
- **PostgreSQL** (prod) / **SQLite** (dev)
- **psycopg2** (PG driver)
- **Tailwind CSS** via CDN (dark cyber aesthetic)
- **ThreadPoolExecutor** for concurrent scanning
- **crt.sh** Certificate Transparency logs for discovery

## Fingerprinted Services (25+)

GitHub Pages, Heroku, AWS S3, Webflow, Surge, Shopify, Tumblr, WordPress, Azure, Bitbucket, Desk, Help Scout, Zendesk, Pantheon, Fastly, CloudFront, Cargo, Read the Docs, Statuspage, Tictail, WP Engine, Forge, Squarespace, Ghost, Medium.

## Legal

**Warning:** This is offensive security tooling. Only run against assets you own or have explicit permission to test. Unauthorized scanning, takeover attempts, or webhook interception may violate laws and terms of service.

---

Built for Dracula. Catch what others abandon.
