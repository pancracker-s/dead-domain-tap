# dead-domain-tap

Subdomain takeover scanner + webhook harvester. Catch what others abandon.

Two tools in one repo:

1. `scanner.py` — concurrent takeover fingerprinting across 25+ services (GitHub Pages, Heroku, AWS S3, Webflow, Surge, Shopify, Azure, CloudFront, Zendesk, and more).
2. `catcher.py` — a Flask webhook receiver that logs every HTTP request to `captured.jsonl`. Point a dead domain's webhooks/API callbacks at it and harvest the stream.

## scanner.py

```
usage: python3 scanner.py targets.txt [threads] [format]
```

- `targets.txt` — one domain/URL per line.
- `threads` — concurrency (default 20).
- `format` — `json` (default, writes `results.json`) or `csv` (writes `results.csv`).

Example:

```
echo "deadstartup.github.io\nabandoned.herokuapp.com" > targets.txt
python3 scanner.py targets.txt 50 json
```

## catcher.py

```
pip install -r requirements.txt
PORT=9000 python3 catcher.py
```

It listens on `0.0.0.0:8080` (override with `PORT`). Every request is appended to `captured.jsonl` with method, path, headers, query, body, and source IP. Route a dead domain's CNAME/webhook endpoint to this host and you own the callback stream.

## Workflow

1. Gather dead/expired company domains.
2. `scanner.py` to find dangling CNAMEs and takeover-prone subdomains.
3. Backorder/grab the juiciest expired names.
4. Point their webhook endpoints at `catcher.py`.
5. Harvest.

**Warning:** This is offensive security tooling. Only run against assets you own or have explicit permission to test.
