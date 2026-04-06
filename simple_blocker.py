#!/usr/bin/env python3
"""
ShadowGuard 2.0 - Proxy Blocker
Cross-platform (macOS + Windows). Uses agent_config.json for identity — the
Windows username is never read. Access rules are scoped by department or device.
"""
from mitmproxy import http
from pathlib import Path
import json
import html as html_module
import time
import platform
import os
from datetime import datetime
import threading

from access_control import AccessControlEngine
import agent_reporter

# ── Paths ─────────────────────────────────────────────────────────────────────
BLOCKLIST_FILE = Path(__file__).parent / "blocklist.json"

if platform.system() == "Windows":
    LOG_FILE = Path(os.environ.get("TEMP", "C:\\Temp")) / "proxy_activity.json"
else:
    LOG_FILE = Path("/tmp/proxy_activity.json")

LOG_LOCK = threading.Lock()

# ── Access control engine ──────────────────────────────────────────────────────
_ac_engine = AccessControlEngine(BLOCKLIST_FILE)
_proxy_context = None  # lazy-init on first request

# ── Load HTML template ─────────────────────────────────────────────────────────
html_path = Path(__file__).parent / "templates" / "blocked.html"
if html_path.exists():
    # Windows defaults to cp1252 for text files; blocked.html is UTF-8 (smart quotes, etc.).
    HTML_TEMPLATE = html_path.read_text(encoding="utf-8")
    print(f"[ShadowGuard] Loaded blocked.html ({len(HTML_TEMPLATE)} bytes)")
else:
    print("[ShadowGuard] WARNING: templates/blocked.html not found, using fallback")
    HTML_TEMPLATE = """<html><head><meta charset="UTF-8"><script>window.__SG_CONFIG__={{SG_CONFIG_JSON}};</script></head>
        <body style="background:#2c3e50;color:white;display:flex;justify-content:center;align-items:center;height:100vh;margin:0;">
        <div style="text-align:center;padding:60px;background:linear-gradient(135deg,#e74c3c,#c0392b);
        border-radius:20px;"><h1>BLOCKED</h1><h2>{{DOMAIN}}</h2></div></body></html>"""

# ── Start background reporter ──────────────────────────────────────────────────
agent_reporter.start()


def _build_blocked_html(host: str, reason: str) -> str:
    ctx = _proxy_context or _ac_engine.get_current_context()
    cfg = {
        "serverUrl": (ctx.get("server_url") or "").rstrip("/"),
        "supabaseUrl": (ctx.get("supabase_url") or "").rstrip("/"),
        "supabaseAnonKey": ctx.get("supabase_anon_key") or "",
        "agentName": ctx.get("agent_name") or "",
        "agentId": ctx.get("agent_id") or "",
        "hostname": ctx.get("hostname") or "",
        "department": ctx.get("department") or "",
        "domain": host,
    }
    inj = json.dumps(cfg, separators=(",", ":"))
    inj = inj.replace("<", "\\u003c")
    html = HTML_TEMPLATE.replace("{{SG_CONFIG_JSON}}", inj)
    html = html.replace("{{DOMAIN}}", html_module.escape(host))
    if reason:
        html = html.replace(
            "</p>",
            f"</p><p style='font-size:14px;opacity:0.8;margin-top:20px;'>Reason: {html_module.escape(reason)}</p>",
            1,
        )
    return html


# ── Logging ───────────────────────────────────────────────────────────────────

def log_to_file(domain, path="/", method="GET", blocked=False, status="200",
                response_time=0, action="allow"):
    """Write activity to local JSON log and queue for central server reporting."""
    global _proxy_context

    entry = {
        "timestamp": datetime.now().isoformat(),
        "domain": domain,
        "path": path,
        "method": method,
        "blocked": blocked,
        "status": status,
        "response_time": response_time,
        "action": action,
        "agent_name": (_proxy_context or {}).get("agent_name", ""),
        "department": (_proxy_context or {}).get("department", ""),
        "hostname": (_proxy_context or {}).get("hostname", ""),
    }

    # Write to local JSON (for dashboard local fallback)
    try:
        with LOG_LOCK:
            logs = []
            if LOG_FILE.exists():
                try:
                    with open(LOG_FILE, "r", encoding="utf-8") as f:
                        logs = json.load(f)
                except Exception:
                    logs = []
            logs.append(entry)
            logs = logs[-1000:]
            with open(LOG_FILE, "w", encoding="utf-8") as f:
                json.dump(logs, f, ensure_ascii=False)
    except Exception as e:
        print(f"[ShadowGuard] Local log failed: {e}")

    # Queue for central server
    agent_reporter.buffer_activity(entry)


# ── mitmproxy hooks ────────────────────────────────────────────────────────────

def request(flow: http.HTTPFlow) -> None:
    global _proxy_context

    host = flow.request.pretty_host.lower()
    path = flow.request.path
    method = flow.request.method
    start_time = time.time()

    # Skip localhost / dashboard traffic
    if "localhost" in host or "127.0.0.1" in host:
        return

    # Lazy-init agent context (reads agent_config.json once)
    if _proxy_context is None:
        _proxy_context = _ac_engine.get_current_context()
        print(f"[ShadowGuard] Agent: {_proxy_context['agent_name']} | "
              f"Dept: {_proxy_context['department']} | "
              f"Host: {_proxy_context['hostname']} | "
              f"Platform: {_proxy_context['platform']}")

    action, reason = _ac_engine.check_request(host, method, _proxy_context)
    response_time = (time.time() - start_time) * 1000

    if action == "block":
        html = _build_blocked_html(host, reason or "")
        flow.response = http.Response.make(
            200, html.encode("utf-8"), {"Content-Type": "text/html; charset=UTF-8"}
        )
        print(f"[ShadowGuard] BLOCKED: {host} [{method}]")
        log_to_file(host, path, method, blocked=True, status="BLOCKED",
                    response_time=response_time, action="block")

    elif action == "isolate":
        # Allow through but log with elevated flag
        print(f"[ShadowGuard] ISOLATE: {host} [{method}] — allowed but flagged")
        log_to_file(host, path, method, blocked=False, status="ISOLATE",
                    response_time=response_time, action="isolate")

    else:
        log_to_file(host, path, method, blocked=False, status="200",
                    response_time=response_time, action="allow")


def response(flow: http.HTTPFlow) -> None:
    pass
