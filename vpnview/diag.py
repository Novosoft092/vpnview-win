"""Diagnostic log: what VPNView did and every error, so a user can send one file when
something goes wrong. It never records page contents, cookies or passwords - only
VPNView's own steps, Windows/certutil results and error tracebacks."""

import logging
import logging.handlers
import os
import platform
import sys
import threading

log = logging.getLogger("vpnview")


def setup(path, version):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    h = logging.handlers.RotatingFileHandler(path, maxBytes=2_000_000, backupCount=2, encoding="utf-8")
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s"))
    root = logging.getLogger()
    root.addHandler(h)
    root.setLevel(logging.WARNING)          # other libraries (mitmproxy): warnings and errors only
    log.setLevel(logging.INFO)              # VPNView's own steps

    def excepthook(t, v, tb):
        log.critical("uncaught error", exc_info=(t, v, tb))
    sys.excepthook = excepthook
    threading.excepthook = lambda a: log.error("error in thread %s", a.thread and a.thread.name,
                                                exc_info=(a.exc_type, a.exc_value, a.exc_traceback))

    log.info("==== VPNView %s starting ====", version)
    log.info("Windows: %s | %s | machine %s | Python %s %s", platform.platform(), platform.version(),
             platform.machine(), platform.python_version(), platform.architecture()[0])
    log.info("frozen exe: %s | path: %s", getattr(sys, "frozen", False), sys.executable)
    try:
        import ctypes
        log.info("running as admin: %s", bool(ctypes.windll.shell32.IsUserAnAdmin()))
    except Exception:                       # noqa: BLE001
        pass
