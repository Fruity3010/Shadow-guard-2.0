#!/usr/bin/env python3
"""
ShadowGuard 2.0 - Watchdog Service
A second Windows Service that monitors ShadowGuardProxy and restarts it if
it stops. Together with SCM failure actions, this creates a two-layer guard:
the SCM restarts ShadowGuardProxy on crash, and the watchdog catches any gaps.

Install (run as Administrator, AFTER installing ShadowGuardProxy):
    python watchdog_service.py install
    sc config ShadowGuardWatchdog start= auto
    sc failure ShadowGuardWatchdog reset= 60 actions= restart/5000/restart/5000/restart/5000
    sc sdset ShadowGuardWatchdog "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)"
"""

import sys
import time

try:
    import win32serviceutil
    import win32service
    import win32event
    import servicemanager
except ImportError:
    print("ERROR: pywin32 is required.")
    sys.exit(1)

TARGET_SERVICE = "ShadowGuardProxy"
CHECK_INTERVAL = 30  # seconds


class ShadowGuardWatchdog(win32serviceutil.ServiceFramework):
    _svc_name_ = "ShadowGuardWatchdog"
    _svc_display_name_ = "ShadowGuard Watchdog"
    _svc_description_ = (
        "Monitors ShadowGuardProxy and restarts it if stopped. "
        "Part of the ShadowGuard 2.0 protection layer."
    )

    def __init__(self, args):
        win32serviceutil.ServiceFramework.__init__(self, args)
        self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
        self.running = True

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        self.running = False
        win32event.SetEvent(self.hWaitStop)

    def SvcDoRun(self):
        servicemanager.LogMsg(
            servicemanager.EVENTLOG_INFORMATION_TYPE,
            servicemanager.PYS_SERVICE_STARTED,
            (self._svc_name_, f" — watching {TARGET_SERVICE}"),
        )
        self._watch()

    def _watch(self):
        while self.running:
            try:
                status = win32serviceutil.QueryServiceStatus(TARGET_SERVICE)
                # status[1] is CurrentState; SERVICE_RUNNING == 4
                if status[1] != win32service.SERVICE_RUNNING:
                    servicemanager.LogMsg(
                        servicemanager.EVENTLOG_WARNING_TYPE,
                        servicemanager.PYS_SERVICE_STARTED,
                        (self._svc_name_,
                         f" — {TARGET_SERVICE} not running (state={status[1]}), restarting..."),
                    )
                    try:
                        win32serviceutil.StartService(TARGET_SERVICE)
                        servicemanager.LogMsg(
                            servicemanager.EVENTLOG_INFORMATION_TYPE,
                            servicemanager.PYS_SERVICE_STARTED,
                            (self._svc_name_, f" — {TARGET_SERVICE} restarted successfully"),
                        )
                    except Exception as start_err:
                        servicemanager.LogMsg(
                            servicemanager.EVENTLOG_ERROR_TYPE,
                            servicemanager.PYS_SERVICE_STARTED,
                            (self._svc_name_, f" — failed to restart: {start_err}"),
                        )
            except Exception as e:
                servicemanager.LogMsg(
                    servicemanager.EVENTLOG_ERROR_TYPE,
                    servicemanager.PYS_SERVICE_STARTED,
                    (self._svc_name_, f" — watchdog error: {e}"),
                )

            # Wait CHECK_INTERVAL seconds or until stop signal
            win32event.WaitForSingleObject(self.hWaitStop, CHECK_INTERVAL * 1000)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(ShadowGuardWatchdog)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        win32serviceutil.HandleCommandLine(ShadowGuardWatchdog)
