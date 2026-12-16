# scanner.py — dead domain discovery & takeover detection engine
import socket, urllib.request, urllib.error, requests
from concurrent.futures import ThreadPoolExecutor, as_completed

FINGERPRINTS = {
    "github.io": ("There isn't a GitHub Pages site here", "GitHub Pages"),
    "herokuapp.com": ("No such app", "Heroku"),
    "s3.amazonaws.com": ("NoSuchBucket", "AWS S3"),
    "webflow.io": ("No such site", "Webflow"),
    "surge.sh": ("project not found", "Surge"),
    "shopify.com": ("This shop is currently unavailable", "Shopify"),
    "tumblr.com": ("We can't find what you're looking for", "Tumblr"),
    "wordpress.com": ("Do you want to register", "WordPress"),
    "azurewebsites.net": ("Error 404 - Web app not found", "Azure"),
    "bitbucket.org": ("Repository not found", "Bitbucket"),
    "desk.com": ("No such desk", "Desk"),
    "helpscout.net": ("No match was found", "Help Scout"),
    "zendesk.com": ("Help Center Closed", "Zendesk"),
    "pantheonsite.io": ("The site you were looking for couldn't be found", "Pantheon"),
    "fastly.net": ("Fastly error: unknown domain", "Fastly"),
    "cloudfront.net": ("The request could not be satisfied", "CloudFront"),
    "cargo.site": ("This site is not available", "Cargo"),
    "readthedocs.io": ("No such project", "Read the Docs"),
    "statuspage.io": ("No status page found", "Statuspage"),
    "tictail.com": ("Sorry, we can't find that page", "Tictail"),
    "wpengine.com": ("This site is not configured", "WP Engine"),
    "getforge.io": ("No such site", "Forge"),
    "squarespace.com": ("No such site", "Squarespace"),
    "ghost.io": ("This site is not available", "Ghost"),
    "medium.com": ("No such publication", "Medium"),
}

def resolve(host):
    try:
        infos = socket.getaddrinfo(host, None)
        return [a[4][0] for a in infos]
    except Exception:
        return []

def scan_target(target):
    target = target.strip().rstrip("/")
    if not target.startswith("http"):
        target = "http://" + target
    host = target.split("//", 1)[1].split("/", 1)[0]
    result = {"target": target, "host": host, "cname": [], "risk": "CLEAN", "service": None, "evidence": None}
    result["cname"] = resolve(host)
    try:
        req = urllib.request.Request(target, headers={"User-Agent": "Mozilla/5.0 dead-domain-tap"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            body = resp.read(4096).decode(errors="ignore")
    except urllib.error.HTTPError as e:
        body = e.read(4096).decode(errors="ignore")
    except Exception as e:
        result["error"] = str(e)
        return result
    low = body.lower()
    for marker, (sig, svc) in FINGERPRINTS.items():
        if (marker in host or marker in low) and sig.lower() in low:
            result["risk"] = "HIGH"
            result["service"] = svc
            result["evidence"] = sig
            return result
    return result

def scan_list(targets, threads=20):
    out = []
    with ThreadPoolExecutor(max_workers=threads) as ex:
        futs = {ex.submit(scan_target, t): t for t in targets if t.strip()}
        for fut in as_completed(futs):
            out.append(fut.result())
    return out

def discover_dead(keyword, limit=200):
    found = []
    try:
        url = f"https://crt.sh/?q=.{keyword}&output=json"
        r = requests.get(url, timeout=25)
        entries = r.json()
    except Exception:
        return found
    subs = set()
    for e in entries:
        for n in (e.get("name_value") or "").split("\n"):
            n = n.strip().lower()
            if n and "*" not in n:
                subs.add(n)
    subs = list(subs)[:limit]
    for sub in subs:
        ips = resolve(sub)
        if not ips:
            found.append({"target": sub, "host": sub, "cname": [], "risk": "DEAD_DNS", "service": "DNS", "evidence": "NXDOMAIN"})
        else:
            res = scan_target(f"http://{sub}")
            if res.get("risk") == "HIGH":
                found.append(res)
    return found