from flask import Flask, render_template, request, redirect, url_for, jsonify
import sqlite3, os, json, threading, datetime
from scanner import scan_target, scan_list, discover_dead

app = Flask(__name__)
DB = "dead_tap.db"

def get_conn():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    c = get_conn()
    c.execute("""CREATE TABLE IF NOT EXISTS findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target TEXT, host TEXT, service TEXT, evidence TEXT, risk TEXT, cname TEXT, found_at TEXT
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS captures (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        time TEXT, method TEXT, path TEXT, remote TEXT, headers TEXT, query TEXT, body TEXT
    )""")
    c.commit()
    c.close()

init_db()

@app.route("/")
def index():
    c = get_conn()
    c.execute("SELECT * FROM findings ORDER BY id DESC LIMIT 100")
    findings = c.fetchall()
    c.execute("SELECT COUNT(*) FROM findings WHERE risk='HIGH'")
    high = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM findings WHERE risk='DEAD_DNS'")
    dead = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM captures")
    caps = c.fetchone()[0]
    c.close()
    return render_template("index.html", findings=findings, high=high, dead=dead, caps=caps)

@app.route("/discover", methods=["GET", "POST"])
def discover():
    if request.method == "POST":
        keyword = request.form.get("keyword", "").strip()
        if keyword:
            def job():
                results = discover_dead(keyword)
                conn = get_conn()
                for r in results:
                    conn.execute("INSERT INTO findings (target, host, service, evidence, risk, cname, found_at) VALUES (?,?,?,?,?,?,?)",
                                 (r.get("target",""), r.get("host",""), r.get("service",""), r.get("evidence",""), r.get("risk",""), ",".join(r.get("cname",[])), datetime.datetime.utcnow().isoformat()))
                conn.commit(); conn.close()
            threading.Thread(target=job, daemon=True).start()
        return redirect(url_for("index"))
    return render_template("discover.html")

@app.route("/scan", methods=["POST"])
def scan():
    targets = [t.strip() for t in request.form.get("targets","").splitlines() if t.strip()]
    results = scan_list(targets, threads=30)
    conn = get_conn()
    for r in results:
        if r.get("risk") in ("HIGH", "DEAD_DNS"):
            conn.execute("INSERT INTO findings (target, host, service, evidence, risk, cname, found_at) VALUES (?,?,?,?,?,?,?)",
                         (r.get("target",""), r.get("host",""), r.get("service",""), r.get("evidence",""), r.get("risk",""), ",".join(r.get("cname",[])), datetime.datetime.utcnow().isoformat()))
    conn.commit(); conn.close()
    return redirect(url_for("index"))

@app.route("/catch/<path:anything>", methods=["GET","POST","PUT","DELETE","PATCH","HEAD","OPTIONS"])
def catch(anything):
    conn = get_conn()
    conn.execute("INSERT INTO captures (time, method, path, remote, headers, query, body) VALUES (?,?,?,?,?,?,?)",
                 (datetime.datetime.utcnow().isoformat(), request.method, request.full_path, request.remote_addr,
                  json.dumps(dict(request.headers)), request.query_string.decode(errors="ignore"), request.get_data().decode(errors="ignore")))
    conn.commit(); conn.close()
    return jsonify({"status": "caught"}), 200

@app.route("/caught")
def caught():
    c = get_conn()
    c.execute("SELECT * FROM captures ORDER BY id DESC LIMIT 200")
    captures = c.fetchall()
    c.close()
    return render_template("caught.html", captures=captures)

@app.route("/api/findings")
def api_findings():
    c = get_conn()
    c.execute("SELECT * FROM findings ORDER BY id DESC LIMIT 200")
    rows = [dict(r) for r in c.fetchall()]
    c.close()
    return jsonify(rows)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=True)