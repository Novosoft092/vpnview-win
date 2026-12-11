"""
vpnview/mitm/full_log.py - mitmproxy add-on: log every request/response IN FULL.

This is the "decrypting" mode. It only works because YOU told your Mac to trust
mitmproxy's root certificate (./trust_ca.sh). A VPN operator cannot do this unless you
install their certificate too. That is the whole difference from proxy.py.

One JSON object per HTTP exchange is appended to vpnview/logs/full_traffic.jsonl.
WARNING: this file contains passwords, cookies and tokens in plain text.

Run via ./full_start.sh (or: mitmdump -p 8899 -s mitm/full_log.py)
"""

import json
import os
from datetime import datetime, timezone

from mitmproxy import http

HERE = os.path.dirname(os.path.abspath(__file__))
LOG = os.environ.get("VPNVIEW_FULL_LOG") or os.path.join(os.path.dirname(HERE), "logs", "full_traffic.jsonl")
MAX_BODY = int(os.environ.get("VPNVIEW_MAX_BODY", 256 * 1024))   # bytes of text body kept


def iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="milliseconds") if ts else None


def body(msg):
    """Return (text or None, note). Bodies are decoded (gzip/br) before logging."""
    if msg is None:
        return None, None
    raw = msg.get_content(strict=False) or b""
    if not raw:
        return "", "empty"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        ctype = msg.headers.get("content-type", "?")
        return None, "binary %s, %d bytes, not logged" % (ctype, len(raw))
    if len(text) > MAX_BODY:
        return text[:MAX_BODY], "truncated: %d of %d chars kept" % (MAX_BODY, len(text))
    return text, "complete"


def headers(msg):
    return [[k, v] for k, v in msg.headers.items(multi=True)] if msg is not None else None


class FullLog:
    def __init__(self, log_path=None):
        self.log = log_path or LOG
        os.makedirs(os.path.dirname(self.log), exist_ok=True)

    def _write(self, flow: http.HTTPFlow, error=None):
        req, resp = flow.request, flow.response
        cc, sc = flow.client_conn, flow.server_conn
        req_text, req_note = body(req)
        resp_text, resp_note = body(resp)
        t0 = req.timestamp_start
        t1 = (resp.timestamp_end if resp and resp.timestamp_end else None) or req.timestamp_end
        alpn = cc.alpn.decode("ascii", "replace") if cc.alpn else None
        rec = {
            "ts_start": iso(t0),
            "ts_end": iso(t1),
            "duration_ms": round((t1 - t0) * 1000, 1) if t0 and t1 else None,
            "client_ip": cc.peername[0] if cc.peername else None,
            "client_port": cc.peername[1] if cc.peername else None,
            "method": req.method,
            "scheme": req.scheme,
            "url": req.pretty_url,
            "dest_host": req.pretty_host,
            "dest_port": req.port,
            "dest_ip": sc.peername[0] if sc and sc.peername else None,
            "sni": cc.sni,
            "tls_version": cc.tls_version,
            "alpn": alpn,
            "http_version": req.http_version,
            "url_path": req.path.split("?", 1)[0],
            "query": [[k, v] for k, v in req.query.items(multi=True)] or None,
            "request_headers": headers(req),
            "cookies": req.headers.get_all("cookie") or None,
            "request_body": req_text,
            "request_body_note": req_note,
            "response_status": ("%s %s" % (resp.status_code, resp.reason)) if resp else None,
            "response_headers": headers(resp),
            "set_cookies": resp.headers.get_all("set-cookie") or None if resp else None,
            "response_body": resp_text,
            "response_body_note": resp_note,
            "bytes_sent": len(req.raw_content or b""),
            "bytes_received": len(resp.raw_content or b"") if resp else 0,
            "visible": "decrypted_full" if req.scheme == "https" else "full_plaintext",
        }
        if error:
            rec["error"] = error
        with open(self.log, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def response(self, flow: http.HTTPFlow):
        try:
            self._write(flow)
        except Exception as e:                      # logging must never break browsing
            print("full_log: could not log %s: %r" % (flow.request.pretty_url, e))

    def error(self, flow: http.HTTPFlow):
        try:
            if flow.request:
                self._write(flow, error=str(flow.error))
        except Exception as e:
            print("full_log: could not log error flow: %r" % e)

