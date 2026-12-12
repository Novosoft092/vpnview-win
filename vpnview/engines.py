"""The two capture engines, each startable/stoppable from the GUI or the self-test."""

import asyncio
import os
import socket
import threading
import time

from . import proxy


def wait_listening(host, port, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def port_free(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        s.close()


class MetadataEngine:
    """proxy.py: relays TLS untouched, logs only what a VPN operator could see."""
    name = "VPN view (metadata only)"

    def __init__(self, host, port, log_path):
        self.host, self.port, self.log_path = host, port, log_path
        self.stop_event = threading.Event()
        self.thread = None

    def start(self):
        ready = threading.Event()
        self.thread = threading.Thread(
            target=proxy.serve_until,
            args=(self.host, self.port, self.log_path, self.stop_event, ready), daemon=True)
        self.thread.start()
        if not ready.wait(10) or not wait_listening(self.host, self.port, 10):
            raise RuntimeError("the metadata proxy did not start on %s:%d" % (self.host, self.port))

    def stop(self):
        self.stop_event.set()
        if self.thread:
            self.thread.join(5)


def build_upstream_ca_bundle(path):
    """certifi's list + every certificate Windows trusts (Root) or has cached (CA:
    intermediates). Windows fetches missing intermediates itself; OpenSSL does not,
    so without this some sites fail with 'unable to get local issuer certificate'.
    Returns the number of Windows certificates added (0 on other systems)."""
    import ssl
    import certifi
    parts = [open(certifi.where(), encoding="ascii", errors="ignore").read()]
    seen, added = set(), 0
    if hasattr(ssl, "enum_certificates"):
        for store in ("ROOT", "CA"):
            try:
                items = ssl.enum_certificates(store)
            except OSError:
                continue
            for der, enc, _trust in items:
                if enc != "x509_asn" or der in seen:
                    continue
                seen.add(der)
                parts.append(ssl.DER_cert_to_PEM_cert(der))
                added += 1
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="ascii") as f:
        f.write("\n".join(parts))
    return added


class FullEngine:
    """mitmproxy, in-process: decrypts HTTPS (needs its CA trusted) and logs everything."""
    name = "FULL view (decrypting)"

    def __init__(self, host, port, log_path, confdir):
        self.host, self.port, self.log_path, self.confdir = host, port, log_path, confdir
        self.loop = None
        self.master = None
        self.thread = None
        self.error = None
        self.windows_cas = None

    def _run(self):
        try:
            from mitmproxy import options
            from mitmproxy.tools.dump import DumpMaster
            from .full_log import FullLog

            async def main():
                bundle = os.path.join(self.confdir, "upstream-trusted-cas.pem")
                self.windows_cas = build_upstream_ca_bundle(bundle)
                opts = options.Options(listen_host=self.host, listen_port=self.port,
                                       confdir=self.confdir, ssl_verify_upstream_trusted_ca=bundle)
                self.master = DumpMaster(opts, with_termlog=False, with_dumper=False)
                self.master.addons.add(FullLog(self.log_path))
                self.loop = asyncio.get_running_loop()
                await self.master.run()

            asyncio.run(main())
        except BaseException as e:            # noqa: BLE001 - reported to the GUI
            self.error = e

    def start(self):
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        if not wait_listening(self.host, self.port, 30):
            raise RuntimeError("mitmproxy did not start: %r" % (self.error,))
        ca = os.path.join(self.confdir, "mitmproxy-ca-cert.pem")
        end = time.time() + 30
        while not os.path.exists(ca) and time.time() < end:   # CA is written on first start
            time.sleep(0.2)
        if not os.path.exists(ca):
            raise RuntimeError("mitmproxy did not create its certificate in %s" % self.confdir)

    def stop(self):
        if self.loop and self.master:
            try:
                self.loop.call_soon_threadsafe(self.master.shutdown)
            except RuntimeError:
                pass
        if self.thread:
            self.thread.join(10)
