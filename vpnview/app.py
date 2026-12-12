"""
VPNView for Windows - see what a VPN operator can see (VPN view) or everything (Full view)
about YOUR OWN browsing. A visible window: it records only while it says RECORDING, and
it puts your proxy settings back when you press Stop or close it.
"""

import atexit
import os
import shutil
import subprocess
import sys
import threading

from . import __version__, diag, engines, records, winsys
from .diag import log

APP = "VPNView"
HOST, PORT = "127.0.0.1", 8899
ADDR = "%s:%d" % (HOST, PORT)
BASE = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), APP)
LOGS = os.path.join(BASE, "logs")
META_LOG = os.path.join(LOGS, "traffic.jsonl")
FULL_LOG = os.path.join(LOGS, "full_traffic.jsonl")
CONFDIR = os.path.join(BASE, "certificate")
CA_PEM = os.path.join(CONFDIR, "mitmproxy-ca-cert.pem")
CA_CER = os.path.join(CONFDIR, "mitmproxy-ca-cert.cer")
STATE = os.path.join(BASE, "proxy_state.json")
DIAG_LOG = os.path.join(BASE, "vpnview_errors.log")
MAX_ROWS = 5000


class App:
    def __init__(self):
        import tkinter as tk
        from tkinter import ttk
        self.tk, self.ttk = tk, ttk
        self.engine = None
        self.full_used = False
        self.records = []
        self.conn_index = {}      # conn_id -> position in self.records
        self.polls = 0

        self.root = tk.Tk()
        self.root.title("%s %s" % (APP, __version__))
        self.root.report_callback_exception = self.on_error
        self.root.geometry("1250x780")
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

        top = ttk.Frame(self.root, padding=8)
        top.pack(fill="x")
        self.status = tk.Label(top, text="", font=("Segoe UI", 13, "bold"), anchor="w")
        self.status.pack(fill="x")
        self.sub = ttk.Label(top, text="", foreground="#555")
        self.sub.pack(fill="x")

        bar = ttk.Frame(self.root, padding=(8, 0))
        bar.pack(fill="x")
        self.b_meta = ttk.Button(bar, text="Start VPN view", command=self.start_meta)
        self.b_full = ttk.Button(bar, text="Start Full view", command=self.start_full)
        self.b_stop = ttk.Button(bar, text="Stop", command=self.stop)
        for b in (self.b_meta, self.b_full, self.b_stop):
            b.pack(side="left", padx=(0, 6))
        ttk.Separator(bar, orient="vertical").pack(side="left", fill="y", padx=8)
        ttk.Button(bar, text="Summary", command=self.show_summary).pack(side="left", padx=(0, 6))
        ttk.Button(bar, text="Open logs folder", command=self.open_logs).pack(side="left", padx=(0, 6))
        ttk.Button(bar, text="Delete logs", command=self.delete_logs).pack(side="left", padx=(0, 6))
        ttk.Button(bar, text="Remove certificate", command=self.remove_cert).pack(side="left", padx=(0, 6))
        ttk.Button(bar, text="Error log", command=self.open_diag).pack(side="left", padx=(0, 6))

        show = ttk.Frame(self.root, padding=(8, 6))
        show.pack(fill="x")
        ttk.Label(show, text="Show log:").pack(side="left")
        self.which = tk.StringVar(value="meta")
        ttk.Radiobutton(show, text="VPN view (metadata)", variable=self.which, value="meta",
                        command=self.switch_log).pack(side="left", padx=6)
        ttk.Radiobutton(show, text="Full view (headers + bodies)", variable=self.which, value="full",
                        command=self.switch_log).pack(side="left", padx=6)
        ttk.Label(show, text="   Filter host:").pack(side="left")
        self.filter = tk.StringVar()
        e = ttk.Entry(show, textvariable=self.filter, width=30)
        e.pack(side="left", padx=6)
        e.bind("<KeyRelease>", lambda _e: self.rebuild_table())

        pane = ttk.PanedWindow(self.root, orient="vertical")
        pane.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        tf = ttk.Frame(pane)
        cols = ("#", "time", "method", "host", "status", "up", "down", "what")
        self.table = ttk.Treeview(tf, columns=cols, show="headings", selectmode="browse")
        widths = (50, 70, 70, 220, 90, 70, 80, 560)
        for c, w in zip(cols, widths):
            self.table.heading(c, text=c)
            self.table.column(c, width=w, stretch=(c == "what"), anchor="e" if c in ("#", "up", "down") else "w")
        sb = ttk.Scrollbar(tf, orient="vertical", command=self.table.yview)
        self.table.configure(yscrollcommand=sb.set)
        self.table.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.table.bind("<<TreeviewSelect>>", self.on_select)
        pane.add(tf, weight=3)

        df = ttk.Frame(pane)
        self.text = tk.Text(df, wrap="none", font=("Consolas", 10))
        dsy = ttk.Scrollbar(df, orient="vertical", command=self.text.yview)
        dsx = ttk.Scrollbar(df, orient="horizontal", command=self.text.xview)
        self.text.configure(yscrollcommand=dsy.set, xscrollcommand=dsx.set)
        dsy.pack(side="right", fill="y")
        dsx.pack(side="bottom", fill="x")
        self.text.pack(fill="both", expand=True)
        pane.add(df, weight=2)

        self.tail = records.Tail(META_LOG)
        self.recover_after_crash()
        self.set_status()
        self.root.after(500, self.poll)

    # ------------------------------------------------------------------ helpers
    def msg(self, kind, title, text):
        from tkinter import messagebox
        return getattr(messagebox, kind)(title, text, parent=self.root)

    def on_error(self, t, v, tb):
        log.error("error in window action", exc_info=(t, v, tb))
        self.msg("showerror", APP, "Something went wrong:\n%s\n\nDetails were saved to:\n%s\n"
                                   "(button: Error log)" % (v, DIAG_LOG))

    def open_diag(self):
        log.info("user opened the error log")
        os.startfile(DIAG_LOG)                                    # noqa: S606 (Windows only)

    def set_status(self):
        if self.engine is None:
            self.status.config(text="●  OFF - not recording. Your normal proxy settings are in place.", fg="#666")
        elif isinstance(self.engine, engines.FullEngine):
            self.status.config(text="●  RECORDING - FULL view: HTTPS is being DECRYPTED (passwords, cookies, bodies)",
                               fg="#c00000")
        else:
            self.status.config(text="●  RECORDING - VPN view: metadata only, HTTPS is NOT decrypted", fg="#0a7a0a")
        self.sub.config(text="System proxy: %s     Logs: %s" % (winsys.describe(), LOGS))
        running = self.engine is not None
        self.b_meta.state(["disabled"] if running else ["!disabled"])
        self.b_full.state(["disabled"] if running else ["!disabled"])
        self.b_stop.state(["!disabled"] if running else ["disabled"])

    def recover_after_crash(self):
        if os.path.exists(STATE):
            log.warning("previous run did not close cleanly; restoring proxy")
            winsys.restore_proxy(STATE, ADDR)
            log.info("proxy now: %s", winsys.describe())
            self.msg("showinfo", APP, "VPNView did not close cleanly last time.\n"
                                       "Your previous proxy settings have been restored.")

    # ------------------------------------------------------------------ start/stop
    def _start(self, engine):
        log.info("starting %s", engine.name)
        if not engines.port_free(HOST, PORT):
            log.error("port %d already in use", PORT)
            self.msg("showerror", APP, "Port %d is already in use. Is another copy of VPNView running?" % PORT)
            return False
        try:
            engine.start()
        except Exception as e:                                  # noqa: BLE001
            log.exception("engine failed to start")
            engine.stop()
            self.msg("showerror", APP, "Could not start:\n%s" % e)
            return False
        log.info("%s listening on %s", engine.name, ADDR)
        if isinstance(engine, engines.FullEngine):
            log.info("upstream trust: mitmproxy list + %s Windows certificates", engine.windows_cas)
        return True

    def set_proxy(self):
        winsys.enable_proxy(ADDR, STATE)
        log.info("system proxy set: %s", winsys.describe())

    def start_meta(self):
        eng = engines.MetadataEngine(HOST, PORT, META_LOG)
        if not self._start(eng):
            return
        self.set_proxy()
        self.engine = eng
        self.which.set("meta")
        self.switch_log()
        self.set_status()

    def start_full(self):
        ok = self.msg("askyesno", "Full view - read this first",
                      "Full view DECRYPTS your HTTPS traffic so you can see headers and bodies.\n\n"
                      "• Windows must trust VPNView's own certificate. Windows will show a security "
                      "warning - click Yes to allow it.\n"
                      "• While it is trusted, anyone who gets the certificate's private key (in "
                      "%s) could impersonate websites to this PC. Remove it when done "
                      "(Stop offers this).\n"
                      "• The log will contain your passwords, cookies and messages in plain text.\n"
                      "• Apps with certificate pinning (banking apps etc.) will not connect. "
                      "Firefox uses its own certificate store and will show errors.\n\n"
                      "Continue?" % CONFDIR)
        if not ok:
            log.info("user cancelled Full view")
            return
        eng = engines.FullEngine(HOST, PORT, FULL_LOG, CONFDIR)
        if not self._start(eng):
            return
        if not winsys.ca_is_trusted(CA_PEM):
            log.info("asking Windows to trust the certificate")
            accepted, out = winsys.trust_ca(CA_CER)
            log.info("certutil addstore: accepted=%s trusted=%s output: %s",
                     accepted, winsys.ca_is_trusted(CA_PEM), out.strip()[-800:])
            if not accepted or not winsys.ca_is_trusted(CA_PEM):
                eng.stop()
                self.msg("showwarning", APP, "The certificate was not trusted, so Full view was not started.\n\n" + out[-500:])
                return
        self.set_proxy()
        self.engine = eng
        self.full_used = True
        self.which.set("full")
        self.switch_log()
        self.set_status()

    def stop(self, ask_cert=True):
        # proxy settings first, so browsing never points at a stopped proxy
        log.info("stop pressed")
        winsys.restore_proxy(STATE, ADDR)
        log.info("proxy restored: %s", winsys.describe())
        if self.engine:
            eng, self.engine = self.engine, None
            threading.Thread(target=eng.stop, daemon=True).start()
        self.set_status()
        if ask_cert and self.full_used and winsys.ca_is_trusted(CA_PEM):
            if self.msg("askyesno", APP, "Remove VPNView's certificate from Windows now? (recommended)"):
                self.remove_cert()

    def on_close(self):
        if self.engine or (self.full_used and winsys.ca_is_trusted(CA_PEM)):
            self.stop(ask_cert=True)
        else:
            winsys.restore_proxy(STATE, ADDR)
        log.info("window closed")
        self.root.destroy()

    # ------------------------------------------------------------------ certificate & logs
    def remove_cert(self):
        ok, out = winsys.untrust_ca(CA_PEM)
        log.info("certificate removal: ok=%s output: %s", ok, out.strip()[-800:])
        if ok:
            self.msg("showinfo", APP, "VPNView's certificate is no longer trusted by Windows.")
        else:
            self.msg("showwarning", APP, "Could not remove the certificate:\n" + out[-500:])

    def open_logs(self):
        os.makedirs(LOGS, exist_ok=True)
        os.startfile(LOGS)                                        # noqa: S606 (Windows only)

    def delete_logs(self):
        if self.engine:
            self.msg("showinfo", APP, "Stop recording first.")
            return
        if self.msg("askyesno", APP, "Permanently delete all VPNView logs in\n%s ?" % LOGS):
            shutil.rmtree(LOGS, ignore_errors=True)
            self.switch_log()

    # ------------------------------------------------------------------ viewer
    def switch_log(self):
        self.tail.reset(META_LOG if self.which.get() == "meta" else FULL_LOG)
        self.records = []
        self.rebuild_table()

    def rebuild_table(self):
        self.conn_index = {r["conn_id"]: i for i, r in enumerate(self.records) if r.get("conn_id")}
        self.table.delete(*self.table.get_children())
        for i, r in enumerate(self.records):
            self._add_row(i, r)

    def _add_row(self, i, r):
        f = self.filter.get().strip()
        if f and f not in (r.get("dest_host") or ""):
            return
        self.table.insert("", "end", iid=str(i), values=(i + 1,) + records.row(r))

    def poll(self):
        try:
            new = self.tail.read_new()
            fresh = []
            for r in new:                 # a connection's "close" record replaces its "open" one
                i = self.conn_index.get(r.get("conn_id"))
                if i is not None:
                    self.records[i] = r
                    if self.table.exists(str(i)):
                        self.table.item(str(i), values=(i + 1,) + records.row(r))
                else:
                    if r.get("conn_id"):
                        self.conn_index[r["conn_id"]] = len(self.records) + len(fresh)
                    fresh.append(r)
            new = fresh
            if new:
                at_bottom = self.table.yview()[1] > 0.98
                start = len(self.records)
                self.records.extend(new)
                if len(self.records) > MAX_ROWS:
                    self.records = self.records[-MAX_ROWS:]
                    self.rebuild_table()
                else:
                    for j, r in enumerate(new):
                        self._add_row(start + j, r)
                if at_bottom and self.table.get_children():
                    self.table.see(self.table.get_children()[-1])
            self.sub.config(text="System proxy: %s     Logs: %s     Shown: %d"
                            % (winsys.describe(), LOGS, len(self.records)))
            self.polls += 1
            if self.engine and self.polls % 30 == 0:          # every ~30 s while recording
                meta = isinstance(self.engine, engines.MetadataEngine)
                path = META_LOG if meta else FULL_LOG
                from . import proxy
                log.info("activity: %s | proxy %s | log %d bytes | rows shown %d%s",
                         self.engine.name, winsys.describe(),
                         os.path.getsize(path) if os.path.exists(path) else -1, len(self.records),
                         (" | connections %s" % proxy.STATS) if meta else "")
        except Exception as e:                                    # noqa: BLE001
            log.exception("viewer error")
            self.sub.config(text="viewer error: %r" % e)
        self.root.after(1000, self.poll)

    def on_select(self, _e):
        sel = self.table.selection()
        if not sel:
            return
        r = self.records[int(sel[0])]
        self.text.delete("1.0", "end")
        self.text.insert("1.0", records.detail(r))

    def show_summary(self):
        win = self.tk.Toplevel(self.root)
        win.title("Summary - " + ("VPN view" if self.which.get() == "meta" else "Full view"))
        win.geometry("1000x500")
        t = self.tk.Text(win, wrap="none", font=("Consolas", 10))
        t.pack(fill="both", expand=True)
        t.insert("1.0", records.summary(self.records) if self.records else "No records yet.")

    def run(self):
        self.root.mainloop()


# ---------------------------------------------------------------------- self-test

def selftest(out_path):
    """Exercise both engines through real HTTP(S) requests WITHOUT touching system settings
    or the certificate store. Used by the build to check the .exe works."""
    import json
    import ssl
    import tempfile
    import urllib.error
    import urllib.request

    lines, ok = [], True
    tmp = tempfile.mkdtemp(prefix="vpnview-selftest-")

    def fetch(url, port, cafile=None):
        ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": "http://127.0.0.1:%d" % port,
                                         "https": "http://127.0.0.1:%d" % port}),
            urllib.request.HTTPSHandler(context=ctx))
        try:
            with opener.open(url, timeout=30) as resp:
                return resp.status, len(resp.read())
        except urllib.error.HTTPError as e:        # a 403/404 page is still a working request
            return e.code, len(e.read() or b"")

    def check(name, cond, info=""):
        nonlocal ok
        ok = ok and bool(cond)
        lines.append("%s  %s  %s" % ("PASS" if cond else "FAIL", name, info))

    # 1. metadata engine
    mlog = os.path.join(tmp, "meta.jsonl")
    m = engines.MetadataEngine("127.0.0.1", 18899, mlog)
    try:
        m.start()
        check("https via VPN view", 100 <= fetch("https://example.com/secret/path?x=1", 18899)[0] < 600)
        check("http via VPN view", 100 <= fetch("http://example.com/", 18899)[0] < 600)
    except Exception as e:                                         # noqa: BLE001
        check("VPN view requests", False, repr(e))
    finally:
        m.stop()
    import time
    time.sleep(1)
    recs = [json.loads(l) for l in open(mlog, encoding="utf-8")] if os.path.exists(mlog) else []
    tls = [r for r in recs if r.get("method") == "CONNECT"]
    check("TLS record has SNI, no path", tls and tls[0].get("sni") == "example.com"
          and tls[0].get("url_path") is None and "secret" not in json.dumps(tls[0]), json.dumps(tls[:1])[:300])
    opens = [r for r in tls if r.get("event") == "open"]
    closes = [r for r in tls if r.get("event") == "close"]
    check("open connection logged before it closes", opens and closes and opens[0]["conn_id"] == closes[0]["conn_id"]
          and recs.index(opens[0]) < recs.index(closes[0]), "%d open / %d close" % (len(opens), len(closes)))
    plain = [r for r in recs if r.get("visible") == "full_plaintext"]
    check("HTTP record has headers", plain and plain[0].get("request_headers"))

    # 2. full engine (CA trusted only by this test's own SSL context)
    flog = os.path.join(tmp, "full.jsonl")
    conf = os.path.join(tmp, "conf")
    f = engines.FullEngine("127.0.0.1", 18898, flog, conf)
    try:
        f.start()
        pem = os.path.join(conf, "mitmproxy-ca-cert.pem")
        check("certificate generated", os.path.exists(pem))
        check("https via Full view", 100 <= fetch("https://example.com/secret/path?x=1", 18898, cafile=pem)[0] < 600)
    except Exception as e:                                         # noqa: BLE001
        check("Full view requests", False, repr(e))
    finally:
        f.stop()
    time.sleep(1)
    recs = [json.loads(l) for l in open(flog, encoding="utf-8")] if os.path.exists(flog) else []
    check("full record has path + headers + body", recs and recs[0].get("url_path") == "/secret/path"
          and recs[0].get("request_headers") and recs[0].get("response_body") is not None,
          (recs[0].get("url") if recs else "no records"))
    if sys.platform == "win32":
        check("certificate serial readable", bool(winsys.cert_serial(os.path.join(conf, "mitmproxy-ca-cert.pem"))))
        check("Windows certificates added to upstream trust", (f.windows_cas or 0) > 20, "%s certs" % f.windows_cas)

    dpath = os.path.join(tmp, "diag.log")
    diag.setup(dpath, __version__)
    log.info("selftest diag line")
    logging_ok = os.path.exists(dpath) and "selftest diag line" in open(dpath, encoding="utf-8").read()
    check("error log file written", logging_ok)

    lines.append("RESULT: %s" % ("OK" if ok else "FAILED"))
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return ok


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == "--selftest":
        ok = selftest(sys.argv[2])
        os._exit(0 if ok else 1)
    if sys.platform != "win32":
        print("VPNView's window is for Windows. On this OS use:  --selftest <outfile>")
        sys.exit(2)
    diag.setup(DIAG_LOG, __version__)
    log.info("initial proxy: %s", winsys.describe())
    atexit.register(lambda: os.path.exists(STATE) and winsys.restore_proxy(STATE, ADDR))
    try:
        App().run()
    except Exception as e:                                        # noqa: BLE001
        log.critical("VPNView crashed", exc_info=True)
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(None, "VPNView crashed:\n%s\n\nDetails saved to:\n%s"
                                             % (e, DIAG_LOG), APP, 0x10)
        except Exception:                                         # noqa: BLE001
            pass
        raise
