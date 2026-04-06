#!/usr/bin/env python3
"""
Agent Reporter for ShadowGuard 2.0
Runs as a background thread alongside the proxy.

Supports two modes (auto-detected from agent_config.json):
  1. Supabase mode  — polls Supabase REST API for the blocklist
  2. Server mode    — original Flask server sync (logs + rules + heartbeat)

Supabase mode is active when agent_config.json contains both
"supabase_url" and "supabase_anon_key".
"""

import json
import time
import threading
import platform
import os
import socket
from pathlib import Path
from datetime import datetime

try:
    import requests as _requests
    _REQUESTS_AVAILABLE = True
except ImportError:
    _REQUESTS_AVAILABLE = False
    print("[Reporter] WARNING: 'requests' not installed. Reporting disabled.")

AGENT_CONFIG_FILE = Path(__file__).parent / "agent_config.json"
BLOCKLIST_FILE = Path(__file__).parent / "blocklist.json"

if platform.system() == "Windows":
    _BUFFER_FILE = Path(os.environ.get("TEMP", "C:\\Temp")) / "shadowguard_pending_logs.json"
else:
    _BUFFER_FILE = Path("/tmp/shadowguard_pending_logs.json")

_REPORT_INTERVAL = 4    # seconds between log sends + rule sync
_HEARTBEAT_INTERVAL = 60  # seconds between heartbeats
_BUFFER_LOCK = threading.Lock()


def _load_agent_config() -> dict:
    try:
        if AGENT_CONFIG_FILE.exists():
            with open(AGENT_CONFIG_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception:
        pass
    return {"agent_name": "Unknown", "agent_id": "", "agent_token": "", "server_url": ""}


def _is_supabase_mode(config: dict) -> bool:
    return bool(config.get("supabase_url")) and bool(config.get("supabase_anon_key"))


def _auth_headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


def _load_pending_buffer() -> list:
    with _BUFFER_LOCK:
        try:
            if _BUFFER_FILE.exists():
                with open(_BUFFER_FILE, "r") as f:
                    return json.load(f)
        except Exception:
            pass
    return []


def _save_pending_buffer(logs: list):
    with _BUFFER_LOCK:
        try:
            with open(_BUFFER_FILE, "w") as f:
                json.dump(logs[-5000:], f)  # cap buffer at 5000 entries
        except Exception as e:
            print(f"[Reporter] Failed to save buffer: {e}")


def buffer_activity(log_entry: dict):
    """
    Called by simple_blocker.py to queue a log entry for sending.
    Thread-safe.
    """
    pending = _load_pending_buffer()
    pending.append(log_entry)
    _save_pending_buffer(pending)


def _send_logs(config: dict) -> bool:
    """Send all buffered logs to the server. Returns True on success."""
    if not _REQUESTS_AVAILABLE:
        return False

    pending = _load_pending_buffer()
    if not pending:
        return True

    server_url = config.get("server_url", "").rstrip("/")
    token = config.get("agent_token", "")
    agent_id = config.get("agent_id", "")

    if not server_url or not token:
        return False

    try:
        resp = _requests.post(
            f"{server_url}/api/ingest/activity",
            json={"agent_id": agent_id, "logs": pending},
            headers=_auth_headers(token),
            timeout=10,
        )
        if resp.status_code == 200:
            _save_pending_buffer([])  # clear buffer on success
            print(f"[Reporter] Sent {len(pending)} log entries to server.")
            return True
        else:
            print(f"[Reporter] Server returned {resp.status_code}, will retry.")
    except Exception as e:
        print(f"[Reporter] Could not reach server: {e}. Logs buffered locally.")
    return False


def _fetch_rules_supabase(config: dict):
    """Poll Supabase REST API for blocked_sites + agent_groups and write blocklist.json."""
    if not _REQUESTS_AVAILABLE:
        return

    base_url = config["supabase_url"].rstrip("/")
    anon_key = config["supabase_anon_key"]

    _no_proxy = {"http": None, "https": None}
    headers = {
        "apikey": anon_key,
        "Authorization": f"Bearer {anon_key}",
    }

    try:
        resp = _requests.get(
            f"{base_url}/rest/v1/blocked_sites",
            params={"select": "*"},
            headers=headers,
            timeout=10,
            proxies=_no_proxy,
        )
        if resp.status_code != 200:
            print(f"[Reporter] Supabase returned {resp.status_code}, will retry.")
            return

        rows = resp.json()

        rules = []
        for row in rows:
            dept = row.get("scope_departments") or []
            dev = row.get("scope_devices") or []
            grp = row.get("scope_groups") or []
            rules.append({
                "domain": row.get("domain", ""),
                "category": row.get("category", "custom"),
                "methods": row.get("methods", ["GET", "POST"]),
                "risk_score": row.get("risk_score", 50),
                "reason": row.get("reason", ""),
                "scope": {
                    "departments": dept,
                    "devices": dev,
                    "groups": grp,
                    "mode": row.get("mode", "block"),
                },
                "added_at": row.get("created_at", ""),
            })

        groups = []
        try:
            gr = _requests.get(
                f"{base_url}/rest/v1/agent_groups",
                params={"select": "name,department,devices,agent_ids"},
                headers=headers,
                timeout=10,
                proxies=_no_proxy,
            )
            if gr.status_code == 200:
                for g in gr.json():
                    groups.append({
                        "name": g.get("name", ""),
                        "department": g.get("department") or "",
                        "devices": g.get("devices") or [],
                        "agent_ids": g.get("agent_ids") or [],
                    })
        except Exception:
            pass

        blocklist = {"rules": rules, "groups": groups, "devices": []}

        with open(BLOCKLIST_FILE, "w", encoding="utf-8") as f:
            json.dump(blocklist, f, indent=2)

        print(f"[Reporter] Supabase sync: {len(rules)} rules, {len(groups)} groups → blocklist.json")

    except Exception as e:
        print(f"[Reporter] Supabase fetch failed: {e}. Using cached local rules.")


def _send_heartbeat_supabase(config: dict):
    """Update fleet status in Supabase (RPC; uses agent_token as shared secret)."""
    if not _REQUESTS_AVAILABLE:
        return

    base_url = config.get("supabase_url", "").rstrip("/")
    anon_key = config.get("supabase_anon_key", "")
    agent_id = config.get("agent_id", "")
    secret = config.get("agent_token", "")

    if not base_url or not anon_key or not agent_id or not secret:
        return

    try:
        _requests.post(
            f"{base_url}/rest/v1/rpc/agent_heartbeat",
            json={
                "p_agent_id": agent_id,
                "p_secret": secret,
                "p_hostname": socket.gethostname(),
                "p_platform": platform.system(),
            },
            headers={
                "apikey": anon_key,
                "Authorization": f"Bearer {anon_key}",
                "Content-Type": "application/json",
                "Prefer": "return=minimal",
            },
            timeout=5,
            proxies={"http": None, "https": None},
        )
    except Exception:
        pass


def _fetch_rules(config: dict):
    """Fetch latest rules from the central server and update local blocklist.json."""
    if not _REQUESTS_AVAILABLE:
        return

    server_url = config.get("server_url", "").rstrip("/")
    token = config.get("agent_token", "")
    agent_id = config.get("agent_id", "")

    if not server_url or not token:
        return

    try:
        resp = _requests.get(
            f"{server_url}/api/ingest/rules",
            params={"agent_id": agent_id},
            headers=_auth_headers(token),
            timeout=10,
        )
        if resp.status_code == 200:
            new_rules = resp.json()
            with open(BLOCKLIST_FILE, "w", encoding="utf-8") as f:
                json.dump(new_rules, f, indent=2)
            print("[Reporter] Rules synced from server.")
    except Exception as e:
        print(f"[Reporter] Could not fetch rules: {e}. Using cached local rules.")


def _send_heartbeat(config: dict):
    """Tell the server this agent is still online."""
    if not _REQUESTS_AVAILABLE:
        return

    server_url = config.get("server_url", "").rstrip("/")
    token = config.get("agent_token", "")
    agent_id = config.get("agent_id", "")

    if not server_url or not token or not agent_id:
        return

    try:
        _requests.post(
            f"{server_url}/api/agents/{agent_id}/heartbeat",
            json={"hostname": socket.gethostname(), "platform": platform.system()},
            headers=_auth_headers(token),
            timeout=5,
        )
    except Exception:
        pass  # Heartbeat failure is non-critical


class AgentReporter(threading.Thread):
    """Background thread. Start with reporter.start() in simple_blocker.py."""

    def __init__(self):
        super().__init__(daemon=True)
        self._stop_event = threading.Event()
        self._last_heartbeat = 0

    def run(self):
        config = _load_agent_config()
        use_supabase = _is_supabase_mode(config)

        if use_supabase:
            print(f"[Reporter] Started (Supabase mode). Agent: {config.get('agent_name')} | "
                  f"URL: {config.get('supabase_url')}")
            _fetch_rules_supabase(config)
        else:
            print(f"[Reporter] Started (Server mode). Agent: {config.get('agent_name')} | "
                  f"Server: {config.get('server_url')}")
            _fetch_rules(config)

        while not self._stop_event.is_set():
            config = _load_agent_config()
            use_supabase = _is_supabase_mode(config)

            if use_supabase:
                _fetch_rules_supabase(config)
                if time.time() - self._last_heartbeat > _HEARTBEAT_INTERVAL:
                    _send_heartbeat_supabase(config)
                    self._last_heartbeat = time.time()
            else:
                _send_logs(config)
                _fetch_rules(config)

                if time.time() - self._last_heartbeat > _HEARTBEAT_INTERVAL:
                    _send_heartbeat(config)
                    self._last_heartbeat = time.time()

            self._stop_event.wait(_REPORT_INTERVAL)

    def stop(self):
        self._stop_event.set()


# Module-level singleton — imported and started by simple_blocker.py
_reporter_instance: AgentReporter = None


def start():
    global _reporter_instance
    if _reporter_instance is None or not _reporter_instance.is_alive():
        _reporter_instance = AgentReporter()
        _reporter_instance.start()


def stop():
    global _reporter_instance
    if _reporter_instance is not None:
        _reporter_instance.stop()
