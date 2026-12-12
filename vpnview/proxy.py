#!/usr/bin/env python3
"""
vpnview/proxy.py - a local "VPN-view" proxy that logs what a tunnel operator can see.

  * HTTPS (CONNECT): opens a raw TCP socket to the target and relays bytes both ways.
    It NEVER decrypts, never creates or installs a certificate, never alters the TLS
    stream. It only *reads* the first ClientHello (which is sent in the clear by
    design) to pull out SNI / ALPN / offered TLS versions.
  * Plain HTTP (absolute-URI requests): relayed, and since it is plaintext, the full
    request line, headers, response status and response headers are logged too.

Standard library only. Listens on 127.0.0.1:8899 by default.
One JSON object per connection is appended to ./logs/traffic.jsonl.
"""

import argparse
import json
import os
import selectors
import socket
import struct
import sys
import threading
import time
import traceback
from datetime import datetime, timezone
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_LOG = os.path.join(HERE, "logs", "traffic.jsonl")

ENCRYPTED = "encrypted_by_tls"
MAX_HEAD = 64 * 1024          # max size of an HTTP request/response head we buffer
CONNECT_TIMEOUT = 10          # seconds to reach the upstream host
IDLE_TIMEOUT = 300            # close a tunnel after this long with no traffic
BUF = 64 * 1024

_log_lock = threading.Lock()
# Counters only (no hosts), read by the app's error log to show the proxy is busy.
STATS = {"opened": 0, "closed": 0, "errors": 0}
_conn_seq = [0]


# --------------------------------------------------------------------------------------
# TLS ClientHello parser (hand written: record -> handshake -> extensions)
# --------------------------------------------------------------------------------------

TLS_VERSIONS = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}

EXT_SERVER_NAME = 0x0000
EXT_ALPN = 0x0010
EXT_SUPPORTED_VERSIONS = 0x002B


def _is_grease(v):
    # RFC 8701 GREASE values look like 0x0A0A, 0x1A1A, ... 0xFAFA
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


class NeedMore(Exception):
    """The buffer does not yet hold the complete ClientHello."""


class NotTLS(Exception):
    """The bytes are not a TLS handshake / ClientHello."""


def _take(buf, pos, n):
    if pos + n > len(buf):
        raise NotTLS("truncated field")
    return buf[pos:pos + n], pos + n


def extract_handshake(data):
    """Reassemble the first handshake message from one or more TLS records.

    Returns the handshake message bytes (type + 3-byte length + body).
    Raises NeedMore if more bytes are needed, NotTLS if this isn't TLS.
    """
    pos = 0
    hs = b""
    while True:
        if len(data) - pos < 5:
            raise NeedMore()
        ctype, legacy_ver, length = struct.unpack("!BHH", data[pos:pos + 5])
        if ctype != 0x16:                       # 22 = handshake
            raise NotTLS("record type %d is not handshake" % ctype)
        if (legacy_ver >> 8) != 0x03:
            raise NotTLS("record version 0x%04x" % legacy_ver)
        if length == 0 or length > 16384 + 2048:
            raise NotTLS("bad record length %d" % length)
        if len(data) - pos - 5 < length:
            raise NeedMore()
        hs += data[pos + 5:pos + 5 + length]
        pos += 5 + length
        if len(hs) >= 4:
            if hs[0] != 0x01:                   # 1 = ClientHello
                raise NotTLS("handshake type %d is not ClientHello" % hs[0])
            hs_len = int.from_bytes(hs[1:4], "big")
            if len(hs) >= 4 + hs_len:
                return hs[:4 + hs_len]


def parse_client_hello(data):
    """Parse a TLS ClientHello from the raw bytes a client sends first.

    Returns dict(sni, alpn, tls_version, tls_versions_offered, legacy_version).
    """
    hs = extract_handshake(data)
    body = hs[4:]
    p = 0
    legacy, p = _take(body, p, 2)
    legacy = struct.unpack("!H", legacy)[0]
    _, p = _take(body, p, 32)                                   # random
    sid_len, p = _take(body, p, 1)
    _, p = _take(body, p, sid_len[0])                           # session id
    cs_len, p = _take(body, p, 2)
    _, p = _take(body, p, struct.unpack("!H", cs_len)[0])      # cipher suites
    comp_len, p = _take(body, p, 1)
    _, p = _take(body, p, comp_len[0])                          # compression methods

    sni = None
    alpn = None
    versions = None
    if p < len(body):
        ext_total, p = _take(body, p, 2)
        end = p + struct.unpack("!H", ext_total)[0]
        while p + 4 <= end:
            etype, elen = struct.unpack("!HH", body[p:p + 4])
            p += 4
            edata, p = _take(body, p, elen)
            if etype == EXT_SERVER_NAME and len(edata) >= 2:
                q = 2                                           # server_name_list length
                while q + 3 <= len(edata):
                    name_type = edata[q]
                    nlen = struct.unpack("!H", edata[q + 1:q + 3])[0]
                    name = edata[q + 3:q + 3 + nlen]
                    q += 3 + nlen
                    if name_type == 0:                          # host_name
                        sni = name.decode("ascii", "replace")
                        break
            elif etype == EXT_ALPN and len(edata) >= 2:
                q = 2                                           # protocol_name_list length
                alpn = []
                while q < len(edata):
                    plen = edata[q]
                    alpn.append(edata[q + 1:q + 1 + plen].decode("ascii", "replace"))
                    q += 1 + plen
            elif etype == EXT_SUPPORTED_VERSIONS and len(edata) >= 1:
                n = edata[0]
                versions = [
                    struct.unpack("!H", edata[1 + i:3 + i])[0]
                    for i in range(0, n - n % 2, 2)
                    if 3 + i <= len(edata)
                ]

    offered = [v for v in (versions or []) if not _is_grease(v)]
    best = max(offered) if offered else legacy
    return {
        "sni": sni,
        "alpn": alpn,
        "tls_version": TLS_VERSIONS.get(best, "0x%04x" % best),
        "tls_versions_offered": [TLS_VERSIONS.get(v, "0x%04x" % v) for v in offered] or None,
        "client_hello_legacy_version": TLS_VERSIONS.get(legacy, "0x%04x" % legacy),
    }


# --------------------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------------------

def iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="milliseconds")


def write_log(path, record):
    line = json.dumps(record, ensure_ascii=False)
    with _log_lock:
        with open(path, "a", encoding="utf-8") as f:
            f.write(line + "\n")


class EmptyConnection(Exception):
    """Client connected and closed without sending anything (e.g. a port probe)."""


def read_head(sock, initial=b""):
    """Read until the end of an HTTP head (\\r\\n\\r\\n). Returns (head, rest)."""
    buf = initial
    while b"\r\n\r\n" not in buf:
        if len(buf) > MAX_HEAD:
            raise ValueError("HTTP head too large")
        try:
            chunk = sock.recv(BUF)
        except OSError:                 # timeout/reset before any request: an idle spare socket
            if not buf:
                raise EmptyConnection()
            raise
        if not chunk:
            break
        buf += chunk
    head, sep, rest = buf.partition(b"\r\n\r\n")
    if not buf:
        raise EmptyConnection()
    if not sep:
        raise ValueError("connection closed before end of HTTP head")
    return head, rest


def parse_headers(lines):
    out = []
    for line in lines:
        if not line:
            continue
        name, _, value = line.partition(":")
        out.append([name.strip(), value.strip()])
    return out


def open_upstream(host, port):
    """Resolve and connect. Returns (socket, resolved_ip)."""
    err = None
    for family, stype, proto, _, addr in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        s = socket.socket(family, stype, proto)
        s.settimeout(CONNECT_TIMEOUT)
        try:
            s.connect(addr)
            s.settimeout(None)
            return s, addr[0]
        except OSError as e:
            err = e
            s.close()
    raise err or OSError("could not resolve %s" % host)


def split_hostport(text, default_port):
    text = text.strip()
    if text.startswith("["):                                    # [ipv6]:port
        host, _, rest = text[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
    elif text.count(":") == 1:
        host, port = text.split(":")
    else:
        host, port = text, ""
    return host, int(port) if port else default_port


# --------------------------------------------------------------------------------------
# relay
# --------------------------------------------------------------------------------------

class Relay:
    """Bidirectional byte pump with byte counters and optional observers.

    on_client_bytes / on_server_bytes are called with each chunk *before* it is
    forwarded, purely so we can read things (ClientHello, HTTP response head).
    They never modify what is forwarded.
    """

    def __init__(self, client, server, rec, on_client_bytes=None, on_server_bytes=None):
        self.client = client
        self.server = server
        self.rec = rec
        self.on_client = on_client_bytes
        self.on_server = on_server_bytes

    def run(self, t_ref):
        sel = selectors.DefaultSelector()
        sel.register(self.client, selectors.EVENT_READ, "c")
        sel.register(self.server, selectors.EVENT_READ, "s")
        open_dirs = {"c", "s"}
        try:
            while open_dirs:
                events = sel.select(timeout=IDLE_TIMEOUT)
                if not events:
                    self.rec["close_reason"] = "idle_timeout"
                    break
                for key, _ in events:
                    side = key.data
                    src = self.client if side == "c" else self.server
                    dst = self.server if side == "c" else self.client
                    try:
                        chunk = src.recv(BUF)
                    except (ConnectionResetError, OSError):
                        chunk = b""
                    if not chunk:
                        # half-close: pass the EOF on, stop reading this side
                        sel.unregister(src)
                        open_dirs.discard(side)
                        try:
                            dst.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        continue
                    if side == "c":
                        self.rec["bytes_sent"] += len(chunk)
                        if self.on_client:
                            self.on_client(chunk)
                    else:
                        if self.rec["first_response_byte_ms"] is None:
                            self.rec["first_response_byte_ms"] = round((time.time() - t_ref[0]) * 1000, 1)
                        self.rec["bytes_received"] += len(chunk)
                        if self.on_server:
                            self.on_server(chunk)
                    dst.sendall(chunk)
        finally:
            sel.close()


# --------------------------------------------------------------------------------------
# connection handler
# --------------------------------------------------------------------------------------

def base_record(client_addr, t0):
    return {
        "ts_start": iso(t0),
        "ts_end": None,
        "duration_ms": None,
        "client_ip": client_addr[0],
        "client_port": client_addr[1],
        "method": None,
        "dest_host": None,
        "dest_port": None,
        "dest_ip": None,
        "sni": None,
        "tls_version": None,
        "alpn": None,
        "bytes_sent": 0,
        "bytes_received": 0,
        "first_response_byte_ms": None,
        "visible": None,
    }


def handle_connect(client, target, rec, t0, on_open=None):
    host, port = split_hostport(target, 443)
    rec.update(method="CONNECT", dest_host=host, dest_port=port, visible="metadata_only")
    # These are what a tunnel operator CANNOT see. Logged explicitly as null + reason.
    rec.update({
        "url_path": None, "url_path_reason": ENCRYPTED,
        "query": None, "query_reason": ENCRYPTED,
        "request_line": None, "request_line_reason": ENCRYPTED,
        "request_headers": None, "request_headers_reason": ENCRYPTED,
        "cookies": None, "cookies_reason": ENCRYPTED,
        "response_status": None, "response_status_reason": ENCRYPTED,
        "response_headers": None, "response_headers_reason": ENCRYPTED,
        "request_body": None, "request_body_reason": ENCRYPTED,
        "response_body": None, "response_body_reason": ENCRYPTED,
    })
    try:
        upstream, ip = open_upstream(host, port)
    except OSError as e:
        rec["error"] = "upstream connect failed: %s" % e
        client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        return
    rec["dest_ip"] = ip
    try:
        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        t_ref = [time.time()]
        hello = {"buf": b"", "done": False}

        def peek_client_hello(chunk):
            # Read-only look at the cleartext handshake bytes. Never altered, never
            # decrypted: the bytes forwarded are exactly what the client sent.
            if hello["done"]:
                return
            if not hello["buf"]:
                t_ref[0] = time.time()          # TTFB measured from first client byte
            hello["buf"] += chunk
            try:
                info = parse_client_hello(hello["buf"])
                rec["sni"] = info["sni"]
                rec["tls_version"] = info["tls_version"]
                rec["alpn"] = info["alpn"]
                rec["tls_versions_offered"] = info["tls_versions_offered"]
                hello["done"] = True
            except NeedMore:
                if len(hello["buf"]) > 64 * 1024:
                    rec["tls_parse_error"] = "ClientHello larger than 64 KiB"
                    hello["done"] = True
            except NotTLS as e:
                rec["tls_parse_error"] = "not a TLS ClientHello: %s" % e
                hello["done"] = True
            except Exception as e:                                    # noqa: BLE001
                rec["tls_parse_error"] = "parser error: %r" % e
                hello["done"] = True
            if hello["done"]:
                hello["buf"] = b""
                if on_open:
                    on_open()

        Relay(client, upstream, rec, on_client_bytes=peek_client_hello).run(t_ref)
    finally:
        upstream.close()


def handle_http(client, method, uri, version, header_lines, body_start, rec):
    parts = urlsplit(uri)
    if parts.scheme.lower() != "http" or not parts.hostname:
        rec.update(method=method, error="not an absolute http:// URI: %r" % uri)
        client.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        return
    host = parts.hostname
    port = parts.port or 80
    path = parts.path or "/"
    origin_target = path + ("?" + parts.query if parts.query else "")
    req_headers = parse_headers(header_lines)

    rec.update(
        method=method, dest_host=host, dest_port=port, visible="full_plaintext",
        sni=None, sni_reason="no_tls",
        tls_version=None, tls_version_reason="no_tls",
        alpn=None, alpn_reason="no_tls",
        request_line="%s %s %s" % (method, uri, version),
        url_path=path, query=parts.query or None,
        request_headers=req_headers,
        cookies=[v for k, v in req_headers if k.lower() == "cookie"] or None,
        response_status=None, response_headers=None,
        # Bodies ARE readable on the wire for plain HTTP; we just don't store them.
        request_body=None, request_body_reason="plaintext_on_wire_not_stored_by_vpnview",
        response_body=None, response_body_reason="plaintext_on_wire_not_stored_by_vpnview",
    )

    try:
        upstream, ip = open_upstream(host, port)
    except OSError as e:
        rec["error"] = "upstream connect failed: %s" % e
        client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        return
    rec["dest_ip"] = ip
    try:
        # Forward the request in origin-form. Hop-by-hop proxy headers are dropped and
        # Connection: close is set so each logged record is exactly one exchange.
        out = ["%s %s %s" % (method, origin_target, version)]
        for k, v in req_headers:
            if k.lower() in ("proxy-connection", "connection", "keep-alive", "proxy-authorization"):
                continue
            out.append("%s: %s" % (k, v))
        out.append("Connection: close")
        head = ("\r\n".join(out) + "\r\n\r\n").encode("latin-1")
        t_ref = [time.time()]
        upstream.sendall(head + body_start)
        rec["bytes_sent"] += len(head) + len(body_start)

        resp = {"buf": b"", "done": False}

        def peek_response_head(chunk):
            if resp["done"]:
                return
            resp["buf"] += chunk
            if b"\r\n\r\n" in resp["buf"] or len(resp["buf"]) > MAX_HEAD:
                text = resp["buf"].split(b"\r\n\r\n", 1)[0].decode("latin-1")
                lines = text.split("\r\n")
                rec["response_status"] = lines[0]
                rec["response_headers"] = parse_headers(lines[1:])
                resp["done"] = True
                resp["buf"] = b""

        Relay(client, upstream, rec, on_server_bytes=peek_response_head).run(t_ref)
    finally:
        upstream.close()


def handle_client(client, addr, log_path):
    t0 = time.time()
    rec = base_record(addr, t0)
    with _log_lock:
        _conn_seq[0] += 1
        rec["conn_id"] = "%d-%d" % (int(t0), _conn_seq[0])
        STATS["opened"] += 1

    def on_open():
        # an interim copy so the viewer shows the tunnel while it is still open;
        # the final record (same conn_id, event "close") replaces it
        try:
            write_log(log_path, dict(rec, event="open"))
        except Exception:                                             # noqa: BLE001
            traceback.print_exc()
    try:
        client.settimeout(30)
        head, rest = read_head(client)
        client.settimeout(None)
        lines = head.decode("latin-1").split("\r\n")
        try:
            method, target, version = lines[0].split(" ", 2)
        except ValueError:
            raise ValueError("bad request line: %r" % lines[0][:200])
        method = method.upper()
        if method == "CONNECT":
            handle_connect(client, target, rec, t0, on_open)
        else:
            handle_http(client, method, target, version, lines[1:], rest, rec)
    except EmptyConnection:
        rec["skip"] = True
        with _log_lock:
            STATS["opened"] -= 1        # not a real connection
    except Exception as e:                                            # noqa: BLE001
        rec.setdefault("error", "%s: %s" % (type(e).__name__, e))
    finally:
        try:
            client.close()
        except OSError:
            pass
        t1 = time.time()
        rec["ts_end"] = iso(t1)
        rec["duration_ms"] = round((t1 - t0) * 1000, 1)
        rec["event"] = "close"
        with _log_lock:
            STATS["closed"] += 0 if rec.get("skip") else 1
            if rec.get("error"):
                STATS["errors"] += 1
        try:
            if not rec.pop("skip", False):
                write_log(log_path, rec)
        except Exception:                                             # noqa: BLE001
            traceback.print_exc()


def serve(host, port, log_path, quiet=False):
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(256)
    print("vpnview proxy listening on %s:%d, logging to %s" % (host, port, log_path), flush=True)
    print("TLS is relayed byte-for-byte: no decryption, no certificates.", flush=True)
    while True:
        try:
            client, addr = srv.accept()
        except KeyboardInterrupt:
            break
        except OSError as e:
            print("accept error: %s" % e, file=sys.stderr, flush=True)
            time.sleep(0.05)
            continue
        if not quiet:
            print("%s  %s:%d connected" % (iso(time.time()), addr[0], addr[1]), flush=True)
        threading.Thread(target=handle_client, args=(client, addr, log_path), daemon=True).start()
    srv.close()


def serve_until(host, port, log_path, stop_event, ready_event=None):
    """Like serve(), but returns when stop_event is set (used by the Windows app)."""
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind((host, port))
    srv.listen(256)
    srv.settimeout(0.5)
    if ready_event is not None:
        ready_event.set()
    try:
        while not stop_event.is_set():
            try:
                client, addr = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                if stop_event.is_set():
                    break
                time.sleep(0.05)
                continue
            client.settimeout(None)
            threading.Thread(target=handle_client, args=(client, addr, log_path), daemon=True).start()
    finally:
        srv.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8899)
    ap.add_argument("--log", default=DEFAULT_LOG)
    ap.add_argument("--quiet", action="store_true", help="don't print a line per connection")
    a = ap.parse_args()
    try:
        serve(a.host, a.port, a.log, a.quiet)
    except KeyboardInterrupt:
        pass
    print("proxy stopped")


if __name__ == "__main__":
    main()
