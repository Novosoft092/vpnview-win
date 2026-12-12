"""Reading and formatting log records (both log types) for the viewer."""

import json
import os
from collections import OrderedDict


class Tail:
    """Incrementally read new JSON lines from a log file."""

    def __init__(self, path):
        self.path = path
        self.pos = 0
        self.buf = ""

    def reset(self, path=None):
        self.path = path or self.path
        self.pos = 0
        self.buf = ""

    def read_new(self):
        if not os.path.exists(self.path):
            return []
        if os.path.getsize(self.path) < self.pos:      # file was deleted/recreated
            self.reset()
        with open(self.path, encoding="utf-8", errors="replace") as f:
            f.seek(self.pos)
            data = f.read()
            self.pos = f.tell()
        self.buf += data
        lines = self.buf.split("\n")
        self.buf = lines.pop()                           # keep a partial last line
        out = []
        for line in lines:
            if line.strip():
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
        return out


def row(r):
    """(time, method, host, status, up, down, what) for the table."""
    t = (r.get("ts_start") or "")[11:19]
    host = r.get("dest_host") or ""
    if r.get("visible") == "metadata_only":
        status = "TLS open" if r.get("event") == "open" else "TLS (hidden)"
        what = "SNI=%s  %s" % (r.get("sni"), r.get("tls_version") or "")
    else:
        status = (r.get("response_status") or ("ERR" if r.get("error") else "")).split(" ")[0]
        what = r.get("url") or r.get("request_line") or ""
    if r.get("error") and r.get("visible") == "metadata_only":
        status = "ERR"
    return (t, r.get("method") or "", host, status,
            r.get("bytes_sent") or 0, r.get("bytes_received") or 0, what)


def _headers(title, hs):
    out = ["  %s:" % title]
    for k, v in hs or []:
        out.append("    %s: %s" % (k, v))
    return out


def _body(title, text, note, limit):
    out = ["  %s  [%s]" % (title, note)]
    if text:
        if limit and len(text) > limit:
            text = text[:limit] + "\n... (%d more characters)" % (len(text) - limit)
        out += ["    " + line for line in text.splitlines()]
    return out


def detail(r, limit=20000):
    """Full human-readable text of one record."""
    if r.get("url"):                                    # full (decrypted) record
        L = ["%s   (%s, %s)" % (r["ts_start"], r["visible"], r.get("tls_version") or "no TLS"),
             "REQUEST   %s %s  %s" % (r["method"], r["url"], r.get("http_version")),
             "  server: %s:%s (%s)  sni=%s  alpn=%s" % (r["dest_host"], r["dest_port"], r.get("dest_ip"),
                                                       r.get("sni"), r.get("alpn"))]
        if r.get("query"):
            L.append("  query: " + "; ".join("%s=%s" % (k, v) for k, v in r["query"]))
        L += _headers("request headers", r.get("request_headers"))
        L += _body("request body", r.get("request_body"), r.get("request_body_note"), limit)
        L.append("")
        L.append("RESPONSE  %s   (%s ms)" % (r.get("response_status") or "none: %s" % r.get("error"),
                                            r.get("duration_ms")))
        L += _headers("response headers", r.get("response_headers"))
        L += _body("response body", r.get("response_body"), r.get("response_body_note"), limit)
        return "\n".join(L)

    # metadata record: every field, with the "why null" reason next to it
    L = ["What a VPN operator sees for this connection:", ""]
    for k, v in r.items():
        if k.endswith("_reason"):
            continue
        if isinstance(v, list) and v and isinstance(v[0], list):
            L.append("%-24s" % k)
            L += ["    %s: %s" % (a, b) for a, b in v]
            continue
        shown = json.dumps(v, ensure_ascii=False) if not isinstance(v, str) else v
        reason = r.get(k + "_reason")
        if v is None and reason:
            shown = "null   <- %s" % reason
        L.append("%-24s %s" % (k, shown))
    return "\n".join(L)


def summary(records):
    hosts = OrderedDict()
    kinds = {}
    for r in records:
        h = hosts.setdefault(r.get("sni") or r.get("dest_host") or "?",
                             {"n": 0, "up": 0, "down": 0, "first": "", "last": ""})
        h["n"] += 1
        h["up"] += r.get("bytes_sent") or 0
        h["down"] += r.get("bytes_received") or 0
        ts = (r.get("ts_start") or "")[:19]
        h["first"] = min(h["first"] or ts, ts)
        h["last"] = max(h["last"], ts)
        kinds[r.get("visible")] = kinds.get(r.get("visible"), 0) + 1
    rows = sorted(hosts.items(), key=lambda kv: kv[1]["up"] + kv[1]["down"], reverse=True)
    w = max([9] + [len(k) for k in hosts])
    L = ["%-*s  %6s  %12s  %12s  %-19s  %-19s" % (w, "host", "count", "bytes up", "bytes down", "first", "last"),
         "-" * (w + 80)]
    for host, h in rows:
        L.append("%-*s  %6d  %12d  %12d  %-19s  %-19s" % (w, host, h["n"], h["up"], h["down"], h["first"], h["last"]))
    L.append("")
    L.append("total: %d   " % len(records) + "   ".join("%s: %d" % (k, v) for k, v in kinds.items()))
    return "\n".join(L)
