"""Native Windows SCM entry point for the shared Engineering Gate authority."""
from __future__ import annotations

import os
from pathlib import Path
import threading

try:
    import win32serviceutil, win32service, servicemanager
except ImportError:
    SharedAuthorityService = None
else:
    def _service_log(state_dir, message):
        if not state_dir:
            return
        try:
            with (Path(state_dir) / "service.log").open("a", encoding="utf-8") as stream:
                stream.write(message + "\n")
        except Exception:
            pass

    class SharedAuthorityService(win32serviceutil.ServiceFramework):
        _svc_name_ = "EngineeringGateSharedAuthority"
        _svc_display_name_ = "Engineering Gate Shared Authority"

        def __init__(self, args):
            self._svc_name_ = args[0]
            super().__init__(args)
            self.stop_event = threading.Event()

        def SvcDoRun(self):
            state_dir = None
            try:
                read = lambda key: win32serviceutil.GetServiceCustomOption(self._svc_name_, key, None)
                data_dir, socket_dir, service_sid, worker_sid, verifier_sid, verifier_runtime, verifier_code = (
                    read("data_dir"), read("socket_dir"), read("service_sid") or read("authority_sid"),
                    read("worker_sid"), read("verifier_sid"), read("verifier_runtime"), read("verifier_code"))
                if not data_dir or not service_sid:
                    raise RuntimeError("service custom options data_dir and service_sid are required")
                state_dir = data_dir
                os.environ["EG_AUTHORITY_SERVICE_SID"] = str(service_sid)
                if worker_sid:
                    os.environ["EG_EXECUTION_WORKER_SID"] = str(worker_sid)
                if verifier_sid:
                    os.environ["EG_VERIFIER_SID"] = str(verifier_sid)
                if verifier_runtime:
                    os.environ["EG_VERIFIER_RUNTIME"] = str(verifier_runtime)
                if verifier_code:
                    os.environ["EG_VERIFIER_CODE"] = str(verifier_code)
                release_version = read("release_version")
                if release_version:
                    os.environ["EG_RELEASE_VERSION"] = str(release_version)
                self.ReportServiceStatus(win32service.SERVICE_START_PENDING)
                try:
                    from engineering_gate_daemon.paths import DaemonPaths
                except ImportError:
                    from ..engineering_gate_daemon.paths import DaemonPaths
                try:
                    from engineering_gate_daemon.service import Daemon
                except ImportError:
                    from ..engineering_gate_daemon.service import Daemon
                paths = DaemonPaths(Path(data_dir), Path(socket_dir) if socket_dir else None)
                Daemon(paths).run(
                    stop_event=self.stop_event,
                    ready_callback=lambda: self.ReportServiceStatus(win32service.SERVICE_RUNNING),
                )
                _service_log(state_dir, "shared authority stopped")
            except BaseException as exc:
                import traceback
                _service_log(state_dir, traceback.format_exc()[-4000:])
                raise

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            self.stop_event.set()


__all__ = ["SharedAuthorityService"]
