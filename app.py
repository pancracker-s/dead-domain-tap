from flask import Flask, render_template, request, redirect, url_for, jsonify
import os, json, threading, datetime
from scanner import scan_target, scan_list, discover_dead

app = Flask(__name__)

DATABASE_URL = os.environ.get("DATABASE_URL")
USE_PG = DATABASE_URL and DATABASE_URL.startswith("postgresql")

if USE_PG:
    import psycopg2
    import psycopg2.extras
    def get_conn():
        conn = psycopg2.connect(DATABASE_URL, cursor_factory=psycopg2.extras.RealDictCursor)
        return conn
else:
    import sqlite3
    DB = "dead_tap.db"
    def get_conn():
        conn = sqlite3.connect(DB)
        conn.row_factory = sqlite3.Row
        return conn

def init_db():
    conn = get_conn()
    c = conn.cursor()
    if USE_PG:
        c.execute("""CREATE TABLE IF NOT EXISTS findings (
            id SERIAL PRIMARY KEY,
            target TEXT, host TEXT, service TEXT, evidence TEXT, risk TEXT, cname TEXT, found_at TEXT
        )""")
        c.execute("""CREATE TABLE IF NOT EXISTS captures (
            id SERIAL PRIMARY KEY,
            time TEXT, method TEXT, path TEXT, remote TEXT, headers TEXT, query TEXT, body TEXT
        )""")
    else:
        c.execute("""CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT, host TEXT, service TEXT, evidence TEXT, risk TEXT, cname TEXT, found_at TEXT
        )""")
        c.execute("""CREATE TABLE IF NOT EXISTS captures (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            time TEXT, method TEXT, path TEXT, remote TEXT, headers TEXT, query TEXT, body TEXT
        )""")
    conn.commit()
    c.close()
    conn.close()

init_db()

@app.route("/")
def index():
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT * FROM findings ORDER BY id DESC LIMIT 100")
    findings = c.fetchall()
    c.execute("SELECT COUNT(*) FROM findings WHERE risk='HIGH'")
    high = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM findings WHERE risk='DEAD_DNS'")
    dead = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM captures")
    caps = c.fetchone()[0]
    c.close(); conn.close()
    return render_template("index.html", findings=findings, high=high, dead=dead, caps=caps)

@app.route("/discover", methods=["GET", "POST"])
def discover():
    if request.method == "POST":
        keyword = request.form.get("keyword", "").strip()
        if keyword:
            def job():
                results = discover_dead(keyword)
                conn = get_conn()
                c = conn.cursor()
                for r in results:
                    c.execute("INSERT INTO findings (target, host, service, evidence, risk, cname, found_at) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                              (r.get("target",""), r.get("host",""), r.get("service",""), r.get("evidence",""), r.get("risk",""), ",".join(r.get("cname",[])), datetime.datetime.utcnow().isoformat()))
                conn.commit(); c.close(); conn.close()
            threading.Thread(target=job, daemon=True).start()
        return redirect(url_for("index"))
    return render_template("discover.html")

@app.route("/scan", methods=["POST"])
def scan():
    targets = [t.strip() for t in request.form.get("targets","\n").splitlines() if t.strip()]
    results = scan_list(targets, threads=30)
    conn = get_conn()
    c = conn.cursor()
    for r in results:
        if r.get("risk") in ("HIGH", "DEAD_DNS"):
            c.execute("INSERT INTO findings (target, host, service, evidence, risk, cname, found_at) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                      (r.get("target",""), r.get("host",""), r.get("service",""), r.get("evidence",""), r.get("risk",""), ",".join(r.get("cname",[])), datetime.datetime.utcnow().isoformat()))
    conn.commit(); c.close(); conn.close()
    return redirect(url_for("index"))

@app.route("/catch/<path:anything>", methods=["GET","POST","PUT","DELETE","PATCH","HEAD","OPTIONS"])
def catch(anything):
    conn = get_conn()
    c = conn.cursor()
    c.execute("INSERT INTO captures (time, method, path, remote, headers, query, body) VALUES (%s,%s,%s,%s,%s,%s,%s)",
              (datetime.datetime.utcnow().isoformat(), request.method, request.full_path, request.remote_addr,
               json.dumps(dict(request.headers)), request.query_string.decode(errors="ignore"), request.get_data().decode(errors="ignore")))
    conn.commit(); c.close(); conn.close()
    return jsonify({"status": "caught"}), 200

@app.route("/caught")
def caught():
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT * FROM captures ORDER BY id DESC LIMIT 200")
    captures = c.fetchall()
    c.close(); conn.close()
    return render_template("caught.html", captures=captures)

@app.route("/api/findings")
def api_findings():
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT * FROM findings ORDER BY id DESC LIMIT 200")
    rows = c.fetchall()
    c.close(); conn.close()
    return jsonify(rows)

@app.route("/api/captures")
def api_captures():
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT * FROM captures ORDER BY id DESC LIMIT 200")
    rows = c.fetchall()
    c.close(); conn.close()
    return jsonify(rows)

@app.route("/api/captures/count")
def api_captures_count():
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM captures")
    count = c.fetchone()[0]
    c.close(); conn.close()
    return jsonify({"count": count})

@app.route("/health")
def health():
    return jsonify({"status": "ok", "db": "postgresql" if USE_PG else "sqlite"})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=not USE_PG)