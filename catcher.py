#!/usr/bin/env python3
# dead-domain-tap catcher — webhook/API callback harvester for dead domains
from flask import Flask, request, jsonify
import json, os, datetime

app = Flask(__name__)
LOG = "captured.jsonl"

@app.route("/<path:anything>", methods=["GET","POST","PUT","DELETE","PATCH","HEAD","OPTIONS"])
def catch(anything):
    entry = {
        "time": datetime.datetime.utcnow().isoformat() + "Z",
        "method": request.method,
        "path": request.full_path,
        "remote": request.remote_addr,
        "headers": dict(request.headers),
        "query": request.query_string.decode(errors="ignore"),
        "body": request.get_data().decode(errors="ignore"),
    }
    with open(LOG, "a") as f:
        f.write(json.dumps(entry) + "\n")
    print(f"[{entry['time']}] {request.method} {request.full_path} from {request.remote_addr}")
    return jsonify({"status": "caught"}), 200

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8080)))
