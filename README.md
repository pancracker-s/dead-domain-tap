# dead-domain-tap

Auto-discover dead domains, fingerprint subdomain takeovers, and harvest their webhooks — all in one dark web app.

## What it does

1. **Auto-Discover** — feed it a keyword (dead startup, expired brand, TLD). It pulls subdomains from Certificate Transparency logs (crt.sh), checks DNS, and flags NXDOMAIN domains plus live takeover fingerprints.
2. **Manual Scan** — paste a list of targets, get concurrent fingerprinting across 25+ services.
3. **Webhook Catcher** — `/catch/*` endpoint logs every HTTP request to SQLite. Point dead domains' callbacks at it and own the stream.
4. **Dashboard** — live findings table, risk badges, capture log, JSON API.

## Run it

```bash
git clone https://github.com/pancracker-s/dead-domain-tap.git
cd dead-domain-tap
pip install -r requirements.txt
python3 app.py
```

Then open `http://localhost:5000`.

## Workflow

1. Go to **Auto-Discover**, enter a dead company name.
2. Watch HIGH/DEAD_DNS findings land on the dashboard.
3. Copy the juiciest dead domains, backorder/grab them.
4. Point their CNAME/webhook endpoints at `http://your-server/catch/*`.
5. Watch **Captured Webhooks** fill up.

## Routes

- `GET /` — dashboard
- `POST /discover` — auto-discover by keyword
- `POST /scan` — manual target list scan
- `/catch/<path>` — webhook harvester
- `GET /caught` — view captured requests
- `GET /api/findings` — JSON findings

**Warning:** Offensive security tooling. Only run against assets you own or have explicit permission to test.
