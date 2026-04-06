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


def _canonical_hostname_key(name: str) -> str:
    """
    Normalize hostnames for comparing agent hostname to scope_devices / group devices.
    macOS often reports short names (e.g. MyMac) while approvals store MyMac.local.
    """
    s = (name or "").strip().lower().rstrip(".")
    if s.endswith(".local"):
        s = s[:-6].rstrip(".")
    return s


def _scope_tuple(rule: dict) -> tuple:
    """Normalize scope for deduplication in save_rule."""
    s = rule.get("scope") or {}
    return (
        tuple(sorted((d.lower() for d in s.get("devices", []) if d))),
        tuple(sorted((d.lower() for d in s.get("departments", []) if d))),
        tuple(sorted((str(g).lower() for g in s.get("groups", []) if g))),
        s.get("mode", "block"),
    )


def _sort_rules_by_mode(rules: list) -> list:
    """allow before isolate before block; longer domain before shorter (more specific first)."""
    order = {"allow": 0, "isolate": 1, "block": 2}
    return sorted(
        rules,
        key=lambda r: (
            order.get((r.get("scope") or {}).get("mode", "block"), 2),
            -len((r.get("domain") or "")),
        ),
    )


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
            "supabase_url": agent.get("supabase_url", ""),
            "supabase_anon_key": agent.get("supabase_anon_key", ""),
            "hostname": socket.gethostname(),
            "platform": platform.system(),
        }
        return self._agent_context

    # ──────────────────────────────────────────────
    # Rule evaluation
    # ──────────────────────────────────────────────

    def _agent_in_named_groups(self, config: dict, group_names: list, context: dict) -> bool:
        """True if agent_id or hostname appears in any listed group."""
        if not group_names:
            return False
        want = {str(n).lower() for n in group_names if n}
        agent_id = (context.get("agent_id") or "").strip()
        hkey = _canonical_hostname_key(context.get("hostname", ""))
        for g in config.get("groups", []):
            if (g.get("name") or "").lower() not in want:
                continue
            for aid in g.get("agent_ids") or []:
                if agent_id and str(aid).strip() == agent_id:
                    return True
            for d in g.get("devices") or []:
                if _canonical_hostname_key(str(d)) == hkey:
                    return True
        return False

    def check_request(self, host: str, method: str, context: dict) -> tuple:
        """
        Evaluate rules for a request. Returns (action, reason).
        action is one of: "block", "allow", "isolate"

        Priority order (most specific first):
          1. Device-scoped rules (hostname match)
          2. Group-scoped rules (agent_id or hostname in named group)
          3. Department-scoped rules
          4. Global rules (no devices, groups, or departments)

        Within each bucket, allow is evaluated before isolate, then block.
        """
        config = self.load_config()
        rules = config.get("rules", [])
        hostname_key = _canonical_hostname_key(context.get("hostname", ""))
        department = context.get("department", "").lower()

        device_rules = []
        group_rules = []
        dept_rules = []
        global_rules = []

        for rule in rules:
            domain = rule.get("domain", "")
            if domain not in host:
                continue
            if method not in rule.get("methods", ["GET", "POST"]):
                continue

            scope = rule.get("scope", {})
            scope_devices = scope.get("devices", []) or []
            scope_device_keys = {_canonical_hostname_key(d) for d in scope_devices if d}
            scope_depts = [d.lower() for d in scope.get("departments", []) if d]
            scope_groups = [str(g).lower() for g in scope.get("groups", []) if g]

            if scope_device_keys:
                if hostname_key in scope_device_keys:
                    device_rules.append(rule)
            elif scope_groups:
                if self._agent_in_named_groups(config, scope_groups, context):
                    group_rules.append(rule)
            elif scope_depts:
                if department in scope_depts:
                    dept_rules.append(rule)
            else:
                global_rules.append(rule)

        ordered = (
            _sort_rules_by_mode(device_rules)
            + _sort_rules_by_mode(group_rules)
            + _sort_rules_by_mode(dept_rules)
            + _sort_rules_by_mode(global_rules)
        )
        for rule in ordered:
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
        """Add or replace a rule: same domain + identical scope bucket replaces; other scopes coexist."""
        config = self.load_config()
        rules = config.get("rules", [])
        new_t = _scope_tuple(rule)
        rules = [
            r for r in rules
            if not (r.get("domain") == rule.get("domain") and _scope_tuple(r) == new_t)
        ]
        rule.setdefault("added_at", datetime.now().isoformat())
        rule.setdefault(
            "scope",
            {"departments": [], "devices": [], "groups": [], "mode": "block"},
        )
        s = rule["scope"]
        s.setdefault("departments", [])
        s.setdefault("devices", [])
        s.setdefault("groups", [])
        s.setdefault("mode", "block")
        rules.append(rule)
        config["rules"] = rules
        self._save_config(config)

    def delete_rule(self, domain: str):
        """Remove a rule by domain."""
        config = self.load_config()
        config["rules"] = [r for r in config.get("rules", []) if r.get("domain") != domain]
        self._save_config(config)

    def save_group(self, group: dict):
        """Add or update a group (matched by name). Supports agent_ids, devices, department."""
        config = self.load_config()
        groups = config.get("groups", [])
        groups = [g for g in groups if g.get("name") != group.get("name")]
        group.setdefault("department", group.get("name", ""))
        group.setdefault("devices", [])
        group.setdefault("agent_ids", [])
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
