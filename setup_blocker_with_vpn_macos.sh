#!/bin/bash
# setup_blocker_with_vpn_macos.sh - Shadow IT Control Platform + VPN prevention (macOS)
#
# Same layout as setup_blocker_windows.ps1 (venv, split dashboard logs, mitmproxy CA under ~/.mitmproxy by default,
# system proxy with localhost bypass, auto-detected network service), plus:
#   - POST /api/vpn-add-to-blocklist
#   - monitor_vpn.py in the background
#
# Run as your normal user. Sudo is used for the CA and system proxy only.
#
# Usage:
#   chmod +x setup_blocker_with_vpn_macos.sh
#   ./setup_blocker_with_vpn_macos.sh

set -euo pipefail

echo "Shadow IT Control Platform + VPN prevention (macOS)"
echo "===================================================="
echo "Starting website blocker with VPN detection..."

PORT=8888
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE_DIR="${SHADOWGUARD_BASE_DIR:-$SCRIPT_DIR/.shadowguard}"
BLOCKED_HTML="$SCRIPT_DIR/templates/blocked.html"
VPN_WARNING_HTML="$SCRIPT_DIR/templates/vpn_warning.html"
VENV_DIR="$SCRIPT_DIR/.venv"
CERT_DIR="${SHADOWGUARD_MITMPROXY_CONFDIR:-$HOME/.mitmproxy}"
CERT_PATH="$CERT_DIR/mitmproxy-ca-cert.pem"
LOG_DIR="$BASE_DIR/logs"
DASHBOARD_LOG="$LOG_DIR/dashboard.log"
DASHBOARD_ERR_LOG="$LOG_DIR/dashboard_err.log"
VPN_MONITOR_LOG="$LOG_DIR/vpn_monitor.log"
VPN_MONITOR_ERR_LOG="$LOG_DIR/vpn_monitor_err.log"

if [ -x "$VENV_DIR/bin/python3" ]; then
  VENV_PYTHON="$VENV_DIR/bin/python3"
elif [ -x "$VENV_DIR/bin/python" ]; then
  VENV_PYTHON="$VENV_DIR/bin/python"
else
  VENV_PYTHON="$VENV_DIR/bin/python3"
fi
MITMDUMP="$VENV_DIR/bin/mitmdump"
DASHBOARD_SCRIPT="$SCRIPT_DIR/dashboard.py"
MONITOR_SCRIPT="$SCRIPT_DIR/monitor_vpn.py"

export SHADOWGUARD_BASE_DIR="$BASE_DIR"

mkdir -p "$BASE_DIR" "$CERT_DIR" "$LOG_DIR"

if [ ! -f "$BLOCKED_HTML" ]; then
  echo "WARNING: blocked.html not found at $BLOCKED_HTML"
  echo "WARNING: Using default blocking page"
fi

if [ ! -f "$VPN_WARNING_HTML" ]; then
  echo "WARNING: vpn_warning.html not found at $VPN_WARNING_HTML"
fi

detect_network_service() {
  local active=""
  while IFS= read -r svc; do
    [ -z "$svc" ] && continue
    case "$svc" in
      *"*"*) continue ;;
    esac
    local ip_line
    ip_line=$(networksetup -getinfo "$svc" 2>/dev/null | grep "^IP address:" | head -1 || true)
    if [ -n "$ip_line" ] && [ "$ip_line" != "IP address: none" ]; then
      active="$svc"
      break
    fi
  done < <(networksetup -listallnetworkservices 2>/dev/null | grep -v "asterisk" || true)
  if [ -n "$active" ]; then
    printf '%s' "$active"
  else
    printf '%s' "Wi-Fi"
  fi
}

INTERFACE="$(detect_network_service)"
echo "Using network service: $INTERFACE"

cleanup() {
  echo ""
  echo "Cleaning up..."

  if sudo -n true 2>/dev/null; then
    networksetup -setwebproxystate "$INTERFACE" off 2>/dev/null || true
    networksetup -setsecurewebproxystate "$INTERFACE" off 2>/dev/null || true
  else
    echo "Disabling system proxy (sudo password may be required)..."
    sudo networksetup -setwebproxystate "$INTERFACE" off 2>/dev/null || true
    sudo networksetup -setsecurewebproxystate "$INTERFACE" off 2>/dev/null || true
  fi
  echo "System proxy disabled."

  killall mitmdump 2>/dev/null || true
  echo "mitmdump stopped."

  if [ -n "${DASHBOARD_PID:-}" ] && kill -0 "$DASHBOARD_PID" 2>/dev/null; then
    echo "Stopping dashboard..."
    kill "$DASHBOARD_PID" 2>/dev/null || true
  fi

  if [ -n "${VPN_MONITOR_PID:-}" ] && kill -0 "$VPN_MONITOR_PID" 2>/dev/null; then
    echo "Stopping VPN monitor..."
    kill "$VPN_MONITOR_PID" 2>/dev/null || true
  fi

  echo "Cleanup complete. Proxy, dashboard, and VPN monitor disabled!"
}

trap cleanup EXIT INT TERM

echo "Stopping any existing mitmdump processes..."
killall mitmdump 2>/dev/null || true
sleep 1

echo "Setting up Python virtual environment..."
if [ -d "$VENV_DIR" ]; then
  echo "Using existing virtual environment"
else
  echo "Creating virtual environment..."
  if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: python3 not found. Install Python 3 (e.g. brew install python@3.12)." >&2
    exit 1
  fi
  python3 -m venv "$VENV_DIR"
fi

echo "Installing Python dependencies..."
"$VENV_DIR/bin/pip" install -q -r "$SCRIPT_DIR/requirements.txt"

if [ ! -x "$MITMDUMP" ]; then
  echo "ERROR: mitmdump not found in venv after pip install." >&2
  exit 1
fi

echo "Starting dashboard server..."
cd "$SCRIPT_DIR"
"$VENV_PYTHON" -u "$DASHBOARD_SCRIPT" >"$DASHBOARD_LOG" 2>"$DASHBOARD_ERR_LOG" &
DASHBOARD_PID=$!
sleep 2

if kill -0 "$DASHBOARD_PID" 2>/dev/null; then
  echo "Dashboard running at http://localhost:5555"
  echo "Open http://localhost:5555 in your browser to view statistics"
else
  echo "WARNING: Dashboard failed to start. Check $DASHBOARD_LOG and $DASHBOARD_ERR_LOG"
fi

echo "Adding VPN providers to blocklist via local agent..."
set +e
"$VENV_PYTHON" << 'PYEOF'
import json
import urllib.error
import urllib.request

request = urllib.request.Request(
    "http://127.0.0.1:5555/api/vpn-add-to-blocklist",
    data=b"",
    method="POST",
)

try:
    with urllib.request.urlopen(request, timeout=10) as response:
        payload = json.loads(response.read().decode("utf-8"))
    print(f"Added {payload.get('added', 0)} VPN provider domains to blocklist")
    print(f"Total VPN provider rules available: {payload.get('total_vpn_domains', 0)}")
except Exception as exc:
    print(f"WARNING: VPN blocklist merge failed: {exc}")
    raise SystemExit(1)
PYEOF
VPN_ADD_EXIT=$?
set -e
if [ "$VPN_ADD_EXIT" -ne 0 ]; then
  echo "WARNING: VPN domains may not be on the blocklist until the dashboard is reachable."
fi

echo "Starting VPN monitor..."
"$VENV_PYTHON" -u "$MONITOR_SCRIPT" >"$VPN_MONITOR_LOG" 2>"$VPN_MONITOR_ERR_LOG" &
VPN_MONITOR_PID=$!
sleep 1

if kill -0 "$VPN_MONITOR_PID" 2>/dev/null; then
  echo "VPN monitor active (checking every 60s)"
else
  echo "WARNING: VPN monitor failed to start. Check $VPN_MONITOR_LOG and $VPN_MONITOR_ERR_LOG"
fi

echo "Setting up certificates..."
echo "Using mitmproxy confdir: $CERT_DIR"
"$MITMDUMP" --listen-port "$PORT" --set "confdir=$CERT_DIR" &
CERT_PID=$!
sleep 3
kill "$CERT_PID" 2>/dev/null || true
wait "$CERT_PID" 2>/dev/null || true
echo "Certificate generation complete."

if [ -f "$CERT_PATH" ]; then
  echo "Installing mitmproxy certificate into macOS System keychain (sudo)..."
  if sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$CERT_PATH"; then
    echo "Certificate installed successfully."
  else
    echo "WARNING: Certificate installation failed or was cancelled."
    echo "HTTPS sites may show security warnings."
  fi
else
  echo "WARNING: Certificate not found at $CERT_PATH"
  echo "HTTPS sites may show security warnings."
fi

echo "NOTE: Firefox uses its own trust store; import the CA manually if needed (about:preferences#privacy)."

echo "Configuring macOS system proxy (sudo)..."
sudo networksetup -setwebproxy "$INTERFACE" 127.0.0.1 "$PORT"
sudo networksetup -setsecurewebproxy "$INTERFACE" 127.0.0.1 "$PORT"
sudo networksetup -setproxybypassdomains "$INTERFACE" localhost 127.0.0.1 "*.local"
sudo networksetup -setwebproxystate "$INTERFACE" on
sudo networksetup -setsecurewebproxystate "$INTERFACE" on
echo "System proxy set to 127.0.0.1:$PORT (bypass: localhost, 127.0.0.1)"

echo ""
echo "Ready!"
echo "Features active:"
echo "  - Dynamic blocklist management"
echo "  - VPN provider blocking via the local agent API"
echo "  - Real-time VPN detection"
echo "  - Network monitoring and statistics"
echo ""
echo "Dashboard:   http://localhost:5555"
echo "Admin panel: http://localhost:5555/admin"
echo "VPN status:  http://localhost:5555/api/vpn-status"
echo ""
echo "Press Ctrl+C to stop"
echo "----------------------------------------"

"$MITMDUMP" -s "$SCRIPT_DIR/simple_blocker.py" --listen-port "$PORT" --set "confdir=$CERT_DIR"
