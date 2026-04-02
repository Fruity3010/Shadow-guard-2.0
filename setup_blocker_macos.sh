#!/bin/bash
# setup_blocker_macos.sh - Shadow IT Control Platform (macOS)
# Mirrors setup_blocker_windows.ps1: venv, dashboard, mitmproxy CA, system proxy, simple_blocker.
# mitmproxy confdir defaults to ~/.mitmproxy (same CA as standard mitmproxy / shadowGuard 2.0). Override: SHADOWGUARD_MITMPROXY_CONFDIR.
#
# Run as your normal user (not root). You will be prompted for sudo when trusting the CA
# and when enabling/disabling the system HTTP/HTTPS proxy.
#
# Usage:
#   chmod +x setup_blocker_macos.sh
#   ./setup_blocker_macos.sh

set -euo pipefail

echo "Shadow IT Control Platform (macOS)"
echo "===================================="
echo "Starting website blocker..."

PORT=8888
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE_DIR="${SHADOWGUARD_BASE_DIR:-$SCRIPT_DIR/.shadowguard}"
BLOCKED_HTML="$SCRIPT_DIR/templates/blocked.html"
VENV_DIR="$SCRIPT_DIR/.venv"
CERT_DIR="${SHADOWGUARD_MITMPROXY_CONFDIR:-$HOME/.mitmproxy}"
CERT_PATH="$CERT_DIR/mitmproxy-ca-cert.pem"
LOG_DIR="$BASE_DIR/logs"
DASHBOARD_LOG="$LOG_DIR/dashboard.log"
DASHBOARD_ERR_LOG="$LOG_DIR/dashboard_err.log"

if [ -x "$VENV_DIR/bin/python3" ]; then
  VENV_PYTHON="$VENV_DIR/bin/python3"
elif [ -x "$VENV_DIR/bin/python" ]; then
  VENV_PYTHON="$VENV_DIR/bin/python"
else
  VENV_PYTHON="$VENV_DIR/bin/python3"
fi
MITMDUMP="$VENV_DIR/bin/mitmdump"
DASHBOARD_SCRIPT="$SCRIPT_DIR/dashboard.py"

export SHADOWGUARD_BASE_DIR="$BASE_DIR"

mkdir -p "$BASE_DIR" "$CERT_DIR" "$LOG_DIR"

if [ ! -f "$BLOCKED_HTML" ]; then
  echo "WARNING: blocked.html not found at $BLOCKED_HTML"
  echo "WARNING: Using default blocking page"
fi

# --- Resolve primary network service (Wi-Fi, Ethernet, etc.) ---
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

# --- Cleanup ---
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

  echo "Cleanup complete. Proxy and dashboard disabled!"
}

trap cleanup EXIT INT TERM

echo "Stopping any existing mitmdump processes..."
killall mitmdump 2>/dev/null || true
sleep 1

# --- Virtual environment ---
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

# --- Dashboard ---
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

# --- mitmproxy CA ---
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

# --- System proxy (sudo) ---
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
echo "  - Local machine agent API for remote policy control"
echo "  - Method-specific blocking (GET, POST, etc.)"
echo "  - Real-time statistics and monitoring"
echo "Dashboard:   http://localhost:5555"
echo "Machine API: http://localhost:5555/agent/blocked-sites"
echo "Remote admin is hosted separately and should call this machine agent."
echo "Press Ctrl+C to stop"
echo "----------------------------------------"

"$MITMDUMP" -s "$SCRIPT_DIR/simple_blocker.py" --listen-port "$PORT" --set "confdir=$CERT_DIR"
