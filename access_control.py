#!/usr/bin/env python3
"""
Access Control Engine for ShadowGuard 2.0
Handles per-department and per-device rule enforcement.
Identity comes from agent_config.json — the Windows username is never used.
"""

import json
import socket
import time
import threading
import platform
import subprocess
from pathlib import Path
from datetime import datetime

BLOCKLIST_FILE = Path(__file__).parent / "blocklist.json"
AGENT_CONFIG_FILE = Path(__file__).parent / "agent_config.json"

_CONFIG_LOCK = threading.Lock()


class AccessControlEngine:
    def __init__(self, blocklist_file: Path = BLOCKLIST_FILE):
        self.blocklist_file = blocklist_file
        self._config_cache = None
        self._cache_time = 0
        self._agent_context = None

    # ──────────────────────────────────────────────
    # Config loading
    # ──────────────────────────────────────────────

    def load_config(self) -> dict:
        """Load blocklist config with 5-second cache. Handles old flat-array format."""
        with _CONFIG_LOCK:
            if time.time() - self._cache_time > 5:
                try:
                    if self.blocklist_file.exists():
                        with open(self.blocklist_file, "r") as f:
                            data = json.load(f)
                        # Backwards compat: if old format (flat array), wrap it
                        if isinstance(data, list):
                            data = {"rules": data, "groups": [], "devices": []}
                        self._config_cache = data
                        self._cache_time = time.time()
                except Exception as e:
                    print(f"[AccessControl] Error loading config: {e}")
                    if self._config_cache is None:
                        self._config_cache = {"rules": [], "groups": [], "devices": []}
            return self._config_cache or {"rules": [], "groups": [], "devices": []}

    def load_agent_config(self) -> dict:
        """Load agent identity from agent_config.json."""
        try:
            if AGENT_CONFIG_FILE.exists():
                with open(AGENT_CONFIG_FILE, "r") as f:
                    return json.load(f)
        except Exception as e:
            print(f"[AccessControl] Error loading agent config: {e}")
        return {
            "agent_name": "Unknown Agent",
            "agent_id": "",
            "agent_token": "",
            "department": "General",
            "server_url": "http://localhost:5555",
        }

    # ──────────────────────────────────────────────
    # Agent identity (never uses Windows username)
    # ──────────────────────────────────────────────

    def get_current_context(self) -> dict:
        """
        Return agent identity. Reads agent_config.json — the logged-in Windows
        user is completely irrelevant and never read.
        """
        if self._agent_context is not None:
            return self._agent_context

        agent = self.load_agent_config()
        self._agent_context = {
            "agent_name": agent.get("agent_name", "Unknown Agent"),
            "department": agent.get("department", "General"),
            "agent_id": agent.get("agent_id", ""),
            "agent_token": agent.get("agent_token", ""),
            "server_url": agent.get("server_url", "http://localhost:5555"),
            "hostname": socket.gethostname(),
            "platform": platform.system(),
        }
        return self._agent_context

    # ──────────────────────────────────────────────
    # Rule evaluation
    # ──────────────────────────────────────────────

    def check_request(self, host: str, method: str, context: dict) -> tuple:
        """
        Evaluate rules for a request. Returns (action, reason).
        action is one of: "block", "allow", "isolate"

        Priority order (most specific first):
          1. Device-scoped rules (hostname match)
          2. Department-scoped rules
          3. Global rules (no scope or empty scope)
        """
        config = self.load_config()
        rules = config.get("rules", [])
        hostname = context.get("hostname", "").lower()
        department = context.get("department", "").lower()

        # Build priority buckets
        device_rules = []
        dept_rules = []
        global_rules = []

        for rule in rules:
            domain = rule.get("domain", "")
            if domain not in host:
                continue
            if method not in rule.get("methods", ["GET", "POST"]):
                continue

            scope = rule.get("scope", {})
            scope_devices = [d.lower() for d in scope.get("devices", [])]
            scope_depts = [d.lower() for d in scope.get("departments", [])]

            if scope_devices:
                if hostname in scope_devices:
                    device_rules.append(rule)
            elif scope_depts:
                if department in scope_depts:
                    dept_rules.append(rule)
            else:
                global_rules.append(rule)

        # Evaluate in priority order
        for rule in device_rules + dept_rules + global_rules:
            mode = rule.get("scope", {}).get("mode", "block")
            reason = rule.get("reason", f"Rule matched: {rule.get('domain')}")
            return (mode, reason)

        return ("allow", "")

    # ──────────────────────────────────────────────
    # Config write helpers (used by dashboard server)
    # ──────────────────────────────────────────────

    def _save_config(self, config: dict):
        with _CONFIG_LOCK:
            with open(self.blocklist_file, "w") as f:
                json.dump(config, f, indent=2)
            # Bust cache
            self._cache_time = 0

    def save_rule(self, rule: dict):
        """Add or replace a rule (matched by domain)."""
        config = self.load_config()
        rules = config.get("rules", [])
        rules = [r for r in rules if r.get("domain") != rule.get("domain")]
        rule.setdefault("added_at", datetime.now().isoformat())
        rule.setdefault("scope", {"departments": [], "devices": [], "mode": "block"})
        rules.append(rule)
        config["rules"] = rules
        self._save_config(config)

    def delete_rule(self, domain: str):
        """Remove a rule by domain."""
        config = self.load_config()
        config["rules"] = [r for r in config.get("rules", []) if r.get("domain") != domain]
        self._save_config(config)

    def save_group(self, group: dict):
        """Add or update a group (matched by name)."""
        config = self.load_config()
        groups = config.get("groups", [])
        groups = [g for g in groups if g.get("name") != group.get("name")]
        groups.append(group)
        config["groups"] = groups
        self._save_config(config)

    def delete_group(self, name: str):
        config = self.load_config()
        config["groups"] = [g for g in config.get("groups", []) if g.get("name") != name]
        self._save_config(config)

    def save_device(self, device: dict):
        """Add or update a device (matched by hostname)."""
        config = self.load_config()
        devices = config.get("devices", [])
        devices = [d for d in devices if d.get("hostname") != device.get("hostname")]
        devices.append(device)
        config["devices"] = devices
        self._save_config(config)

    def delete_device(self, hostname: str):
        config = self.load_config()
        config["devices"] = [d for d in config.get("devices", []) if d.get("hostname") != hostname]
        self._save_config(config)

    def get_groups(self) -> list:
        return self.load_config().get("groups", [])

    def get_devices(self) -> list:
        return self.load_config().get("devices", [])

    def get_rules(self) -> list:
        return self.load_config().get("rules", [])
