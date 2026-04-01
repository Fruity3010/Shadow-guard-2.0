#!/usr/bin/env python3
"""
ShadowGuard 2.0 - Windows Service
Wraps the proxy (mitmdump) and agent reporter as a single
protected Windows Service. User cannot stop or delete this service.

Install (run as Administrator):
    python shadowguard_service.py install
    sc config ShadowGuardProxy start= auto
    sc failure ShadowGuardProxy reset= 60 actions= restart/5000/restart/5000/restart/5000
    sc sdset ShadowGuardProxy "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)"

Uninstall (admin only, via dashboard or run as Administrator):
    python shadowguard_service.py remove
"""

import sys
import os
import subprocess
from pathlib import Path

SCRIPT_DIR = Path(__file__).parent

try:
    import win32serviceutil
    import win32service
    import win32event
    import servicemanager
except ImportError:
    print("ERROR: pywin32 is required. Run: pip install pywin32")
    print("Then run: python Scripts\\pywin32_postinstall.py -install")
    sys.exit(1)


class ShadowGuardService(win32serviceutil.ServiceFramework):
    _svc_name_ = "ShadowGuardProxy"
    _svc_display_name_ = "ShadowGuard IT Control Proxy"
    _svc_description_ = (
        "ShadowGuard 2.0 — Shadow IT monitoring and blocking proxy. "
        "Managed centrally. Do not stop manually."
    )

    def __init__(self, args):
        win32serviceutil.ServiceFramework.__init__(self, args)
        self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
        self.processes = []

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self.hWaitStop)
        for proc in self.processes:
            try:
                proc.terminate()
            except Exception:
                pass

    def SvcDoRun(self):
        servicemanager.LogMsg(
            servicemanager.EVENTLOG_INFORMATION_TYPE,
            servicemanager.PYS_SERVICE_STARTED,
            (self._svc_name_, ""),
        )
        self._run()

    def _run(self):
        python = sys.executable

        # mitmproxy confdir on Windows
        confdir = str(Path(os.environ.get("APPDATA", "C:\\Users\\Public")) / "mitmproxy")

        # 1. Start proxy
        mitm = subprocess.Popen(
            [python, "-m", "mitmproxy.tools.main",
             "--mode", "regular",
             "-s", str(SCRIPT_DIR / "simple_blocker.py"),
             "--listen-port", "8888",
             "--set", f"confdir={confdir}",
             "--set", "ssl_insecure=false"],
            cwd=str(SCRIPT_DIR),
        )

        self.processes = [mitm]

        servicemanager.LogMsg(
            servicemanager.EVENTLOG_INFORMATION_TYPE,
            servicemanager.PYS_SERVICE_STARTED,
            (self._svc_name_, " — proxy running"),
        )

        # Wait for stop signal
        win32event.WaitForSingleObject(self.hWaitStop, win32event.INFINITE)

        servicemanager.LogMsg(
            servicemanager.EVENTLOG_INFORMATION_TYPE,
            servicemanager.PYS_SERVICE_STOPPED,
            (self._svc_name_, ""),
        )


if __name__ == "__main__":
    if len(sys.argv) == 1:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(ShadowGuardService)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        win32serviceutil.HandleCommandLine(ShadowGuardService)
