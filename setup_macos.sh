#!/bin/bash
# ShadowGuard 2.0 - macOS Setup & Runner
# Usage: sudo -H ./setup_macos.sh   ( -H gives root a sane HOME for pip cache )
#
# What this does:
#   1. Checks for root privileges
#   2. Installs Python dependencies (mitmproxy, requests)
#   3. Generates and trusts the mitmproxy CA certificate
#   4. Sets the macOS system proxy (Wi-Fi)
#   5. Starts the proxy with the blocker script
#   6. Cleans up proxy settings on exit (Ctrl+C)

set -e

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
PORT=8888
INTERFACE="Wi-Fi"

# ── 1. Root check ────────────────────────────────────────────────────────────
if [ "$EUID" -ne 0 ]; then
    echo "[ERROR] This script must be run with sudo."
    echo "  Usage: sudo -H ./setup_macos.sh"
    exit 1
fi

# Mitmproxy certs must live in the *invoking* user's home when using sudo (not /var/root).
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    MITM_HOME="$(eval echo "~$SUDO_USER")"
else
    MITM_HOME="$HOME"
fi

echo "================================================"
echo " ShadowGuard 2.0 - macOS Setup"
echo "================================================"

# ── 2. Python check ─────────────────────────────────────────────────────────
if ! command -v python3 &> /dev/null; then
    echo "[ERROR] Python 3 not found. Install it first:"
    echo "  brew install python3"
    exit 1
fi

PY_VERSION=$(python3 --version 2>&1)
echo "[OK] $PY_VERSION"

# ── 3. Check / install dependencies ──────────────────────────────────────────
MISSING=""
python3 -c "import mitmproxy" 2>/dev/null || MISSING="$MISSING mitmproxy"
python3 -c "import requests"  2>/dev/null || MISSING="$MISSING requests"

if [ -n "$MISSING" ]; then
    echo "[INFO] Installing missing dependencies:$MISSING"
    pip3 install $MISSING --quiet --break-system-packages 2>/dev/null || \
    pip3 install $MISSING --quiet
    echo "[OK] Dependencies installed."
else
    echo "[OK] All dependencies already installed."
fi

if ! command -v mitmdump &> /dev/null; then
    echo "[ERROR] mitmdump not found on PATH. Try: pip3 install mitmproxy"
    exit 1
fi

# ── 4. Generate mitmproxy certificate ────────────────────────────────────────
CONF_DIR="$MITM_HOME/.mitmproxy"
CERT_PATH="$CONF_DIR/mitmproxy-ca-cert.pem"

if [ ! -f "$CERT_PATH" ]; then
    echo "[INFO] Generating mitmproxy CA certificate..."
    mkdir -p "$CONF_DIR"
    mitmdump --listen-port 18888 --set confdir="$CONF_DIR" &
    TEMP_PID=$!
    # Wait until the CA file exists (or timeout); a fixed sleep can race slow disks.
    _t=0
    while [ ! -f "$CERT_PATH" ] && [ "$_t" -lt 30 ]; do
        sleep 1
        _t=$((_t + 1))
    done
    kill -TERM "$TEMP_PID" 2>/dev/null || true
    sleep 1
    kill -KILL "$TEMP_PID" 2>/dev/null || true
    # After SIGTERM/SIGKILL, wait returns non-zero — do not let set -e abort the script.
    wait "$TEMP_PID" 2>/dev/null || true
fi

if [ -f "$CERT_PATH" ]; then
    echo "[OK] Certificate found at $CERT_PATH"
else
    echo "[WARN] Certificate not generated. HTTPS inspection may not work."
fi

# ── 5. Trust the certificate in macOS Keychain ───────────────────────────────
if [ -f "$CERT_PATH" ]; then
    echo "[INFO] Installing certificate into System Keychain (requires password)..."
    security add-trusted-cert -d -r trustRoot \
        -k /Library/Keychains/System.keychain "$CERT_PATH" 2>/dev/null && \
        echo "[OK] Certificate trusted." || \
        echo "[WARN] Could not auto-trust certificate. You may see browser warnings."
    echo "[NOTE] For Firefox: about:config -> security.enterprise_roots.enabled = true"
fi

# ── 6. Detect active network interface ───────────────────────────────────────
ACTIVE_IF=$(networksetup -listallnetworkservices | grep -v "asterisk" | while read svc; do
    state=$(networksetup -getinfo "$svc" 2>/dev/null | grep "^IP address:" | head -1)
    if [ -n "$state" ] && [ "$state" != "IP address: none" ]; then
        echo "$svc"
        break
    fi
done)

if [ -n "$ACTIVE_IF" ]; then
    INTERFACE="$ACTIVE_IF"
fi

echo "[INFO] Using network interface: $INTERFACE"

# ── 7. Set system proxy ─────────────────────────────────────────────────────
echo "[INFO] Setting system proxy to 127.0.0.1:$PORT..."
networksetup -setwebproxy "$INTERFACE" 127.0.0.1 $PORT
networksetup -setsecurewebproxy "$INTERFACE" 127.0.0.1 $PORT
networksetup -setwebproxystate "$INTERFACE" on
networksetup -setsecurewebproxystate "$INTERFACE" on
echo "[OK] System proxy configured."

# ── 8. Cleanup on exit ──────────────────────────────────────────────────────
cleanup() {
    echo ""
    echo "[INFO] Shutting down..."
    networksetup -setwebproxystate "$INTERFACE" off 2>/dev/null
    networksetup -setsecurewebproxystate "$INTERFACE" off 2>/dev/null
    killall mitmdump 2>/dev/null
    echo "[OK] Proxy disabled. Network restored."
}

trap cleanup EXIT INT TERM

# ── 8b. Optional: confirm agent display name (dashboard / Agents list) ───────
CONFIG_JSON="$SCRIPT_DIR/agent_config.json"
if [ -f "$CONFIG_JSON" ]; then
    echo "[INFO] Config file (on disk): $CONFIG_JSON"
    CUR_NAME=$(python3 - "$CONFIG_JSON" <<'PY' 2>/dev/null || true
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    print(json.load(f).get("agent_name") or "")
PY
)
    echo "[INFO] agent_config.json agent_name: ${CUR_NAME:-<empty>}"
    read -r -p "Set or confirm display name for dashboard [Enter to keep]: " NEW_NAME || true
    if [ -n "$NEW_NAME" ]; then
        python3 - "$CONFIG_JSON" "$NEW_NAME" <<'PY'
import json, sys
path, name = sys.argv[1], sys.argv[2]
with open(path, encoding="utf-8") as f:
    d = json.load(f)
d["agent_name"] = name
with open(path, "w", encoding="utf-8") as f:
    json.dump(d, f, indent=2)
PY
        echo "[OK] agent_name updated in agent_config.json"
    fi
fi

# ── 9. Start the proxy ──────────────────────────────────────────────────────
echo ""
echo "================================================"
echo " ShadowGuard 2.0 is running"
echo "================================================"
echo ""
echo " Proxy:       127.0.0.1:$PORT"
echo " Interface:   $INTERFACE"
echo " Config:      $SCRIPT_DIR/agent_config.json"
echo " Rules sync:  Supabase (every 30s)"
echo ""
echo " Press Ctrl+C to stop"
echo "================================================"
echo ""

cd "$SCRIPT_DIR"
mitmdump -s simple_blocker.py --listen-port $PORT --set confdir="$CONF_DIR"
