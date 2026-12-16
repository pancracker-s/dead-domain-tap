#!/usr/bin/env python3
# dead-domain-tap scanner — concurrent subdomain-takeover fingerprinting
import sys
import socket
import urllib.request
import urllib.error
import json
import csv
from concurrent.futures import ThreadPoolExecutor, as_completed

# Service marker -> (body fingerprint, service name)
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

def resolve_cname(host):
    try:
        answers = socket.getaddrinfo(host, None)
        return [a[4][0] for a in answers]
    except Exception:
        return []

def check(target):
    target = target.strip().rstrip("/")
    if not target.startswith("http"):
        target = "http://" + target
    result = {"target": target, "cname": [], "risk": None, "service": None, "evidence": None}
    host = target.split("/", 3)[2]
    result["cname"] = resolve_cname(host)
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
        if marker in host or marker in low:
            if sig.lower() in low:
                result["risk"] = "HIGH"
                result["service"] = svc
                result["evidence"] = sig
                return result
    result["risk"] = "CLEAN"
    return result

def main():
    if len(sys.argv) < 2:
        print("usage: python3 scanner.py targets.txt [threads] [format]")
        sys.exit(1)
    targets = [t.strip() for t in open(sys.argv[1]) if t.strip()]
    threads = int(sys.argv[2]) if len(sys.argv) > 2 else 20
    out = []
    with ThreadPoolExecutor(max_workers=threads) as ex:
        futs = {ex.submit(check, t): t for t in targets}
        for fut in as_completed(futs):
            r = fut.result()
            out.append(r)
            tag = r["risk"] or "ERROR"
            print(f"[{tag}] {r['target']} -> {r.get('service','-')} {r.get('evidence','')}")
    fmt = sys.argv[3] if len(sys.argv) > 3 else "json"
    if fmt == "csv":
        with open("results.csv", "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["target", "risk", "service", "evidence", "cname"])
            for r in out:
                w.writerow([r["target"], r["risk"], r.get("service", ""), r.get("evidence", ""), ",".join(r["cname"])])
        print("saved results.csv")
    else:
        with open("results.json", "w") as f:
            json.dump(out, f, indent=2)
        print("saved results.json")

if __name__ == "__main__":
    main()
