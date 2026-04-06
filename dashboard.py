#!/usr/bin/env python3
"""
ShadowGuard 2.0 - Central Dashboard Server
Runs on the admin's machine (or a server on the internal network).
All enrolled agents report to this server.
"""

import json
import sqlite3
import hashlib
import secrets
import subprocess
import platform
import os
import time
import threading
from datetime import datetime, timedelta
from pathlib import Path
from flask import Flask, render_template, jsonify, request as freq
from flask_cors import CORS

from access_control import AccessControlEngine

app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": "*", "methods": ["GET", "POST", "PATCH", "DELETE", "OPTIONS"], "allow_headers": ["Content-Type", "X-Admin-Token"]}})

DB_PATH = Path(__file__).parent / "activity.db"
BLOCKLIST_FILE = Path(__file__).parent / "blocklist.json"

if platform.system() == "Windows":
    PROXY_LOG_FILE = Path(os.environ.get("TEMP", "C:\\Temp")) / "proxy_activity.json"
else:
    PROXY_LOG_FILE = Path("/tmp/proxy_activity.json")

_ac = AccessControlEngine(BLOCKLIST_FILE)

# Simple rate limit for public access-request API: list of (ip, epoch_sec)
_access_request_hits = []
_ACCESS_REQ_LOCK = threading.Lock()
_ACCESS_REQ_LIMIT = 40
_ACCESS_REQ_WINDOW_SEC = 3600

# ── Database ───────────────────────────────────────────────────────────────────

def init_database():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    c.execute('''CREATE TABLE IF NOT EXISTS requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        domain TEXT NOT NULL,
        path TEXT,
        method TEXT,
        status TEXT,
        blocked BOOLEAN DEFAULT 0,
        response_time REAL,
        agent_name TEXT DEFAULT '',
        department TEXT DEFAULT '',
        hostname TEXT DEFAULT '',
        action TEXT DEFAULT 'allow'
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS blocked_attempts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        domain TEXT NOT NULL,
        agent_name TEXT DEFAULT '',
        department TEXT DEFAULT ''
    )''')

    # Agent registry
    c.execute('''CREATE TABLE IF NOT EXISTS agents (
        id TEXT PRIMARY KEY,
        name TEXT UNIQUE NOT NULL,
        department TEXT DEFAULT 'General',
        token_hash TEXT NOT NULL,
        last_seen DATETIME,
        status TEXT DEFAULT 'offline',
        hostname TEXT DEFAULT '',
        platform TEXT DEFAULT '',
        enrolled_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )''')

    # Central activity log (from all agents)
    c.execute('''CREATE TABLE IF NOT EXISTS agent_activity (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id TEXT,
        agent_name TEXT,
        timestamp DATETIME,
        domain TEXT,
        method TEXT,
        status TEXT,
        action TEXT,
        path TEXT,
        department TEXT DEFAULT '',
        hostname TEXT DEFAULT ''
    )''')

    # Migrate: add columns to requests if they don't exist yet
    for col, typedef in [
        ("agent_name", "TEXT DEFAULT ''"),
        ("department", "TEXT DEFAULT ''"),
        ("hostname", "TEXT DEFAULT ''"),
        ("action", "TEXT DEFAULT 'allow'"),
    ]:
        try:
            c.execute(f"ALTER TABLE requests ADD COLUMN {col} {typedef}")
        except Exception:
            pass

    c.execute('CREATE INDEX IF NOT EXISTS idx_requests_timestamp ON requests(timestamp)')
    c.execute('CREATE INDEX IF NOT EXISTS idx_requests_domain ON requests(domain)')
    c.execute('CREATE INDEX IF NOT EXISTS idx_agent_activity_agent ON agent_activity(agent_id)')

    c.execute('''CREATE TABLE IF NOT EXISTS access_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        domain TEXT NOT NULL,
        agent_id TEXT DEFAULT '',
        agent_name TEXT DEFAULT '',
        hostname TEXT DEFAULT '',
        department TEXT DEFAULT '',
        reason TEXT DEFAULT '',
        status TEXT DEFAULT 'pending',
        resolved_at DATETIME
    )''')
    c.execute('CREATE INDEX IF NOT EXISTS idx_access_requests_status ON access_requests(status)')

    conn.commit()
    conn.close()


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _get_agent_by_token(token: str):
    """Return agent row dict if token matches, else None."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    h = _token_hash(token)
    c.execute("SELECT * FROM agents WHERE token_hash = ?", (h,))
    row = c.fetchone()
    conn.close()
    return dict(row) if row else None


def _mark_agent_seen(agent_id: str, hostname: str = "", plat: str = ""):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute(
        "UPDATE agents SET last_seen = ?, status = 'online', hostname = ?, platform = ? WHERE id = ?",
        (datetime.now().isoformat(), hostname, plat, agent_id)
    )
    conn.commit()
    conn.close()


# ── Import local JSON logs ─────────────────────────────────────────────────────

def import_json_logs():
    if not PROXY_LOG_FILE.exists():
        return 0
    imported = 0
    try:
        with open(PROXY_LOG_FILE, "r") as f:
            logs = json.load(f)
        if not logs:
            return 0
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        for log in logs:
            ts = log.get("timestamp")
            if not ts:
                continue
            c.execute('''INSERT INTO requests
                (timestamp, domain, path, method, status, blocked, response_time, agent_name, department, hostname, action)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)''', (
                ts,
                log.get("domain", "unknown"),
                log.get("path", "/"),
                log.get("method", "GET"),
                log.get("status", "200"),
                1 if log.get("blocked", False) else 0,
                log.get("response_time", 0),
                log.get("agent_name", ""),
                log.get("department", ""),
                log.get("hostname", ""),
                log.get("action", "allow"),
            ))
            if log.get("blocked"):
                c.execute('''INSERT INTO blocked_attempts (timestamp, domain, agent_name, department)
                    VALUES (?,?,?,?)''', (ts, log.get("domain", "unknown"),
                    log.get("agent_name", ""), log.get("department", "")))
            imported += 1
        conn.commit()
        conn.close()
        if imported > 0:
            with open(PROXY_LOG_FILE, "w") as f:
                json.dump([], f)
    except Exception as e:
        print(f"[Dashboard] JSON import error: {e}")
    return imported


def log_request(domain, path="/", method="GET", blocked=False, status="200",
                response_time=0, agent_name="", department="", hostname="", action="allow"):
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute('''INSERT INTO requests
            (domain, path, method, status, blocked, response_time, agent_name, department, hostname, action)
            VALUES (?,?,?,?,?,?,?,?,?,?)''', (
            domain, path, method, status, blocked, response_time,
            agent_name, department, hostname, action
        ))
        if blocked:
            c.execute("INSERT INTO blocked_attempts (domain, agent_name, department) VALUES (?,?,?)",
                      (domain, agent_name, department))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[Dashboard] log_request error: {e}")


def get_statistics():
    import_json_logs()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    stats = {}

    c.execute('SELECT COUNT(*) as total FROM requests')
    stats['total_requests'] = c.fetchone()['total']

    c.execute('SELECT COUNT(*) as blocked FROM requests WHERE blocked = 1')
    stats['blocked_requests'] = c.fetchone()['blocked']

    stats['allowed_requests'] = stats['total_requests'] - stats['blocked_requests']
    stats['block_rate'] = round((stats['blocked_requests'] / max(stats['total_requests'], 1)) * 100, 2)

    c.execute('''SELECT domain, COUNT(*) as count FROM requests WHERE blocked = 0
        GROUP BY domain ORDER BY count DESC LIMIT 10''')
    stats['top_allowed_domains'] = [dict(r) for r in c.fetchall()]

    c.execute('''SELECT domain, COUNT(*) as count FROM requests WHERE blocked = 1
        GROUP BY domain ORDER BY count DESC LIMIT 10''')
    stats['top_blocked_domains'] = [dict(r) for r in c.fetchall()]

    c.execute('''SELECT timestamp, domain, method, status, blocked, agent_name, department
        FROM requests ORDER BY timestamp DESC LIMIT 100''')
    stats['recent_activity'] = [dict(r) for r in c.fetchall()]

    c.execute('''SELECT
        strftime('%Y-%m-%d %H:%M', datetime(strftime('%s', timestamp) - (strftime('%s', timestamp) % 300), 'unixepoch')) as hour,
        COUNT(*) as total, SUM(blocked) as blocked
        FROM requests WHERE timestamp > datetime('now', '-1 hour')
        GROUP BY hour ORDER BY hour''')
    stats['hourly_stats'] = [dict(r) for r in c.fetchall()]

    conn.close()
    return stats


# ── Helper ─────────────────────────────────────────────────────────────────────

def _require_admin_token():
    """Return None if authorized, else error response tuple."""
    token = freq.headers.get("X-Admin-Token", "")
    expected = os.environ.get("SHADOWGUARD_ADMIN_TOKEN", "")
    if expected and token != expected:
        return jsonify({"error": "Unauthorized"}), 403
    return None


def _check_proxy_running() -> bool:
    try:
        if platform.system() == "Windows":
            result = subprocess.run(["tasklist", "/FI", "IMAGENAME eq mitmdump.exe"],
                                    capture_output=True, text=True)
            return "mitmdump.exe" in result.stdout
        else:
            result = subprocess.run(["pgrep", "-x", "mitmdump"], capture_output=True)
            return result.returncode == 0
    except Exception:
        return False


# ══════════════════════════════════════════════════════════════════════════════
# ROUTES — Pages
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/")
def dashboard():
    return render_template("dashboard_v2.html")

@app.route("/admin")
def admin():
    return render_template("admin.html")

@app.route("/access-control")
def access_control_page():
    return render_template("access_control.html")

@app.route("/agents")
def agents_page():
    return render_template("agents.html")

@app.route("/access-requests")
def access_requests_page():
    return render_template("access_requests.html")


# ══════════════════════════════════════════════════════════════════════════════
# ROUTES — Stats & Legacy
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/api/stats")
def api_stats():
    return jsonify(get_statistics())

@app.route("/api/log", methods=["POST"])
def api_log():
    data = freq.json or {}
    log_request(
        domain=data.get("domain"),
        path=data.get("path", "/"),
        method=data.get("method", "GET"),
        blocked=data.get("blocked", False),
        status=data.get("status", "200"),
        response_time=data.get("response_time", 0),
        agent_name=data.get("agent_name", ""),
        department=data.get("department", ""),
        hostname=data.get("hostname", ""),
        action=data.get("action", "allow"),
    )
    return jsonify({"status": "logged"})

@app.route("/api/clear", methods=["POST"])
def api_clear():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("DELETE FROM requests")
    c.execute("DELETE FROM blocked_attempts")
    conn.commit()
    conn.close()
    return jsonify({"status": "cleared"})

@app.route("/api/admin-stats")
def admin_stats():
    config = _ac.load_config()
    rules = config.get("rules", [])
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM requests WHERE DATE(timestamp) = DATE('now')")
    requests_today = c.fetchone()[0]
    conn.close()
    return jsonify({
        "total_blocked": len([r for r in rules if r.get("domain")]),
        "active_rules": len(rules),
        "ai_enabled": False,
        "requests_today": requests_today,
    })


# ══════════════════════════════════════════════════════════════════════════════
# ROUTES — Blocklist (admin)
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/api/blocked-sites")
def get_blocked_sites():
    return jsonify(_ac.get_rules())

@app.route("/api/block-site", methods=["POST"])
def block_site():
    data = freq.json or {}
    rule = {
        "domain": data.get("domain"),
        "category": data.get("category", "custom"),
        "methods": data.get("methods", ["GET", "POST"]),
        "risk_score": data.get("risk_score", 50),
        "reason": data.get("reason", ""),
        "scope": data.get("scope", {"departments": [], "devices": [], "groups": [], "mode": "block"}),
    }
    rule["scope"].setdefault("groups", [])
    _ac.save_rule(rule)
    return jsonify({"status": "blocked", "domain": rule["domain"]})

@app.route("/api/unblock-site", methods=["POST"])
def unblock_site():
    domain = (freq.json or {}).get("domain")
    _ac.delete_rule(domain)
    return jsonify({"status": "unblocked", "domain": domain})

@app.route("/api/clear-all-blocks", methods=["POST"])
def clear_all_blocks():
    config = _ac.load_config()
    config["rules"] = []
    _ac._save_config(config)
    return jsonify({"status": "cleared"})


# ══════════════════════════════════════════════════════════════════════════════
# ROUTES — Access Control (departments / devices / groups)
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/api/access/groups", methods=["GET"])
def get_groups():
    return jsonify(_ac.get_groups())

@app.route("/api/access/groups", methods=["POST"])
def create_group():
    data = freq.json or {}
    _ac.save_group(data)
    return jsonify({"status": "created", "name": data.get("name")})

@app.route("/api/access/groups/<name>", methods=["DELETE"])
def delete_group(name):
    _ac.delete_group(name)
    return jsonify({"status": "deleted", "name": name})

@app.route("/api/access/devices", methods=["GET"])
def get_devices():
    return jsonify(_ac.get_devices())

@app.route("/api/access/devices", methods=["POST"])
def create_device():
    data = freq.json or {}
    _ac.save_device(data)
    return jsonify({"status": "created"})

@app.route("/api/access/devices/<hostname>", methods=["DELETE"])
def delete_device(hostname):
    _ac.delete_device(hostname)
    return jsonify({"status": "deleted"})

@app.route("/api/access/rules", methods=["GET"])
def get_access_rules():
    return jsonify(_ac.get_rules())

@app.route("/api/access/rules", methods=["POST"])
def create_access_rule():
    data = freq.json or {}
    data.setdefault("scope", {})
    data["scope"].setdefault("groups", [])
    data["scope"].setdefault("devices", [])
    data["scope"].setdefault("departments", [])
    _ac.save_rule(data)
    return jsonify({"status": "created"})

@app.route("/api/access/rules/<domain>", methods=["DELETE"])
def delete_access_rule(domain):
    _ac.delete_rule(domain)
    return jsonify({"status": "deleted"})


def _rate_limit_access_request(ip: str) -> bool:
    now = time.time()
    with _ACCESS_REQ_LOCK:
        global _access_request_hits
        _access_request_hits = [t for t in _access_request_hits if now - t[1] < _ACCESS_REQ_WINDOW_SEC]
        n = sum(1 for addr, _ in _access_request_hits if addr == ip)
        if n >= _ACCESS_REQ_LIMIT:
            return False
        _access_request_hits.append((ip, now))
        return True


@app.route("/api/public/access-request", methods=["POST", "OPTIONS"])
def public_access_request():
    if freq.method == "OPTIONS":
        return "", 204
    ip = freq.remote_addr or "unknown"
    if not _rate_limit_access_request(ip):
        return jsonify({"error": "Too many requests"}), 429
    data = freq.json or {}
    domain = (data.get("domain") or "").strip().lower()[:255]
    if not domain or "." not in domain:
        return jsonify({"error": "Invalid domain"}), 400
    reason = (data.get("reason") or "").strip()[:2000]
    agent_id = (data.get("agent_id") or "").strip()[:80]
    agent_name = (data.get("agent_name") or "").strip()[:200]
    hostname = (data.get("hostname") or "").strip()[:255]
    department = (data.get("department") or "").strip()[:200]
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute(
            """INSERT INTO access_requests (domain, agent_id, agent_name, hostname, department, reason, status)
               VALUES (?,?,?,?,?,?, 'pending')""",
            (domain, agent_id, agent_name, hostname, department, reason),
        )
        conn.commit()
        rid = c.lastrowid
        conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    return jsonify({"status": "ok", "id": rid})


@app.route("/api/access-requests", methods=["GET"])
def list_access_requests():
    err = _require_admin_token()
    if err:
        return err
    status = freq.args.get("status", "pending")
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    if status == "all":
        c.execute("SELECT * FROM access_requests ORDER BY created_at DESC LIMIT 500")
    else:
        c.execute(
            "SELECT * FROM access_requests WHERE status = ? ORDER BY created_at DESC LIMIT 200",
            (status,),
        )
    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return jsonify(rows)


@app.route("/api/access-requests/<int:req_id>", methods=["PATCH"])
def patch_access_request(req_id):
    err = _require_admin_token()
    if err:
        return err
    data = freq.json or {}
    action = (data.get("action") or "").lower()
    if action not in ("approve", "reject"):
        return jsonify({"error": "action must be approve or reject"}), 400
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT * FROM access_requests WHERE id = ?", (req_id,))
    row = c.fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "Not found"}), 404
    r = dict(row)
    if r["status"] != "pending":
        conn.close()
        return jsonify({"error": "Already resolved"}), 400
    if action == "reject":
        c.execute(
            "UPDATE access_requests SET status = 'rejected', resolved_at = ? WHERE id = ?",
            (datetime.now().isoformat(), req_id),
        )
        conn.commit()
        conn.close()
        return jsonify({"status": "rejected"})
    # approve: device-scoped allow rule
    hn = (r.get("hostname") or "").strip()
    dom = (r.get("domain") or "").strip().lower()
    if not hn:
        conn.close()
        return jsonify({"error": "Request has no hostname; cannot scope allow rule"}), 400
    allow_rule = {
        "domain": dom,
        "category": "access_request",
        "methods": ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"],
        "risk_score": 0,
        "reason": f"Approved access request #{req_id}",
        "scope": {
            "departments": [],
            "devices": [hn],
            "groups": [],
            "mode": "allow",
        },
    }
    _ac.save_rule(allow_rule)
    c.execute(
        "UPDATE access_requests SET status = 'approved', resolved_at = ? WHERE id = ?",
        (datetime.now().isoformat(), req_id),
    )
    conn.commit()
    conn.close()
    return jsonify({"status": "approved", "rule": allow_rule})


# ══════════════════════════════════════════════════════════════════════════════
# ROUTES — Agent Management (admin side)
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/api/agents", methods=["GET"])
def list_agents():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    # Mark agents offline if last_seen > 3 minutes ago
    c.execute("""UPDATE agents SET status='offline'
        WHERE last_seen < datetime('now', '-3 minutes') OR last_seen IS NULL""")
    conn.commit()
    c.execute("SELECT id, name, department, status, hostname, platform, last_seen, enrolled_at FROM agents")
    agents = [dict(r) for r in c.fetchall()]
    conn.close()
    return jsonify(agents)


@app.route("/api/agents/enroll", methods=["POST"])
def enroll_agent():
    """Admin creates a new agent. Returns agent_id and token to embed in the installer config."""
    import uuid
    data = freq.json or {}
    name = data.get("name", "").strip()
    department = data.get("department", "General")

    if not name:
        return jsonify({"error": "Agent name is required"}), 400

    agent_id = str(uuid.uuid4())
    token = secrets.token_hex(32)

    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute(
            "INSERT INTO agents (id, name, department, token_hash) VALUES (?,?,?,?)",
            (agent_id, name, department, _token_hash(token))
        )
        conn.commit()
        conn.close()
    except sqlite3.IntegrityError:
        return jsonify({"error": f"An agent named '{name}' already exists"}), 409

    # Return the config that gets baked into the installer
    agent_config = {
        "agent_name": name,
        "agent_id": agent_id,
        "agent_token": token,
        "department": department,
        "server_url": f"http://{_get_server_ip()}:5555",
        "enrolled_at": datetime.now().isoformat(),
    }
    return jsonify({"status": "enrolled", "agent_config": agent_config})


@app.route("/api/agents/<agent_id>", methods=["GET"])
def get_agent(agent_id):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT * FROM agents WHERE id = ?", (agent_id,))
    row = c.fetchone()
    conn.close()
    if not row:
        return jsonify({"error": "Not found"}), 404
    a = dict(row)
    del a["token_hash"]  # never expose the hash
    return jsonify(a)


@app.route("/api/agents/<agent_id>", methods=["DELETE"])
def delete_agent(agent_id):
    err = _require_admin_token()
    if err:
        return err
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("DELETE FROM agents WHERE id = ?", (agent_id,))
    conn.commit()
    conn.close()
    return jsonify({"status": "deleted"})


@app.route("/api/agents/<agent_id>/heartbeat", methods=["POST"])
def agent_heartbeat(agent_id):
    """Called by the agent every 60s to show it's online. Requires agent Bearer token."""
    agent = _auth_agent()
    if not agent or agent["id"] != agent_id:
        return jsonify({"error": "Unauthorized"}), 403
    data = freq.json or {}
    _mark_agent_seen(agent_id, data.get("hostname", ""), data.get("platform", ""))
    return jsonify({"status": "ok"})


# ══════════════════════════════════════════════════════════════════════════════
# ROUTES — Agent Ingest (called BY agents, authenticated by token)
# ══════════════════════════════════════════════════════════════════════════════

def _auth_agent():
    """Returns agent dict if token valid, else None."""
    auth = freq.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    token = auth[7:]
    return _get_agent_by_token(token)


@app.route("/api/ingest/activity", methods=["POST"])
def ingest_activity():
    """Agents POST their buffered activity logs here."""
    agent = _auth_agent()
    if not agent:
        return jsonify({"error": "Unauthorized"}), 403

    _mark_agent_seen(agent["id"], agent.get("hostname", ""), agent.get("platform", ""))

    data = freq.json or {}
    logs = data.get("logs", [])

    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    for log in logs:
        c.execute('''INSERT INTO agent_activity
            (agent_id, agent_name, timestamp, domain, method, status, action, path, department, hostname)
            VALUES (?,?,?,?,?,?,?,?,?,?)''', (
            agent["id"],
            agent["name"],
            log.get("timestamp"),
            log.get("domain", ""),
            log.get("method", "GET"),
            log.get("status", "200"),
            log.get("action", "allow"),
            log.get("path", "/"),
            log.get("department", agent.get("department", "")),
            log.get("hostname", ""),
        ))
    conn.commit()
    conn.close()

    return jsonify({"status": "ingested", "count": len(logs)})


@app.route("/api/ingest/rules", methods=["GET"])
def ingest_rules():
    """Agents GET their current rules from here."""
    agent = _auth_agent()
    if not agent:
        return jsonify({"error": "Unauthorized"}), 403
    _mark_agent_seen(agent["id"])
    return jsonify(_ac.load_config())


# ══════════════════════════════════════════════════════════════════════════════
# ROUTES — Agent Control (admin stops/starts agent remotely)
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/api/agent/status", methods=["GET"])
def agent_status():
    return jsonify({
        "platform": platform.system(),
        "proxy_running": _check_proxy_running(),
        "service_protected": platform.system() == "Windows",
    })

@app.route("/api/agent/stop", methods=["POST"])
def agent_stop():
    err = _require_admin_token()
    if err:
        return err
    try:
        if platform.system() == "Windows":
            subprocess.run(["sc", "stop", "ShadowGuardProxy"], capture_output=True)
        else:
            subprocess.run(["killall", "mitmdump"], capture_output=True)
        return jsonify({"status": "stopping"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ══════════════════════════════════════════════════════════════════════════════
# Helpers
# ══════════════════════════════════════════════════════════════════════════════

def _get_server_ip() -> str:
    """Best-guess LAN IP for generating agent_config server_url."""
    try:
        s = __import__("socket").socket(__import__("socket").AF_INET, __import__("socket").SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "localhost"


def cleanup_old_data():
    while True:
        try:
            conn = sqlite3.connect(DB_PATH)
            c = conn.cursor()
            c.execute("DELETE FROM requests WHERE timestamp < datetime('now', '-7 days')")
            c.execute("DELETE FROM blocked_attempts WHERE timestamp < datetime('now', '-7 days')")
            c.execute("DELETE FROM agent_activity WHERE timestamp < datetime('now', '-30 days')")
            c.execute("DELETE FROM access_requests WHERE created_at < datetime('now', '-90 days')")
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"[Dashboard] Cleanup error: {e}")
        time.sleep(86400)


if __name__ == "__main__":
    init_database()
    t = threading.Thread(target=cleanup_old_data, daemon=True)
    t.start()
    print("ShadowGuard 2.0 Central Dashboard")
    print(f"  Admin UI:  http://localhost:5555/admin")
    print(f"  Agents:    http://localhost:5555/agents")
    print(f"  Requests:  http://localhost:5555/access-requests")
    print(f"  Access:    http://localhost:5555/access-control")
    print(f"  Dashboard: http://localhost:5555/")
    app.run(host="0.0.0.0", port=5555, debug=False)
