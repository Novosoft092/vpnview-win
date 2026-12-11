"""
Windows system integration for VPNView. No admin rights needed:

* System proxy: the per-user WinINet settings in
  HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings
  (the same thing as Settings > Network > Proxy). Chrome and Edge follow it.
  The previous values are saved to a state file and put back exactly on restore.
* Certificate trust (Full view only): the CURRENT USER "Root" store via certutil.
  Windows itself shows a security warning that the user must accept.
"""

import json
import os
import subprocess
import sys

IS_WINDOWS = sys.platform == "win32"
KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
VALUES = ("ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL")
NO_WINDOW = 0x08000000  # CREATE_NO_WINDOW: don't flash a console for certutil


# ---------------------------------------------------------------- system proxy

def _read_all():
    import winreg
    out = {}
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY) as k:
        for name in VALUES:
            try:
                val, typ = winreg.QueryValueEx(k, name)
                out[name] = [val, typ]
            except FileNotFoundError:
                out[name] = None
    return out


def _write(name, value_type, value):
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY, 0, winreg.KEY_SET_VALUE) as k:
        if value is None:
            try:
                winreg.DeleteValue(k, name)
            except FileNotFoundError:
                pass
        else:
            winreg.SetValueEx(k, name, 0, value_type, value)


def _refresh():
    """Tell running apps (Chrome, Edge, ...) that the proxy settings changed."""
    import ctypes
    wininet = ctypes.windll.wininet
    wininet.InternetSetOptionW(0, 39, 0, 0)   # INTERNET_OPTION_SETTINGS_CHANGED
    wininet.InternetSetOptionW(0, 37, 0, 0)   # INTERNET_OPTION_REFRESH


def describe():
    if not IS_WINDOWS:
        return "(not Windows)"
    v = _read_all()
    on = v["ProxyEnable"] and v["ProxyEnable"][0] == 1
    server = v["ProxyServer"][0] if v["ProxyServer"] else "-"
    pac = v["AutoConfigURL"][0] if v["AutoConfigURL"] else "-"
    return "proxy %s, server %s, PAC %s" % ("ON" if on else "off", server, pac)


def enable_proxy(addr, state_file):
    """Point the user's system proxy at addr ("127.0.0.1:8899"). Saves old values once."""
    import winreg
    if not os.path.exists(state_file):
        os.makedirs(os.path.dirname(state_file), exist_ok=True)
        with open(state_file, "w", encoding="utf-8") as f:
            json.dump(_read_all(), f)
    _write("ProxyServer", winreg.REG_SZ, addr)
    _write("ProxyOverride", winreg.REG_SZ, "<local>")
    _write("AutoConfigURL", None, None)      # a PAC script would override the manual proxy
    _write("ProxyEnable", winreg.REG_DWORD, 1)
    _refresh()


def restore_proxy(state_file, addr):
    """Put back exactly what was there before. Safe to call any time, any number of times."""
    import winreg
    if os.path.exists(state_file):
        with open(state_file, encoding="utf-8") as f:
            saved = json.load(f)
        for name in VALUES:
            item = saved.get(name)
            if item is None:
                _write(name, None, None)
            else:
                _write(name, item[1], item[0])
        os.remove(state_file)
    else:
        cur = _read_all()
        if cur["ProxyServer"] and cur["ProxyServer"][0] == addr:
            _write("ProxyEnable", winreg.REG_DWORD, 0)
    _refresh()


# ---------------------------------------------------------------- certificate

def _certutil(*args):
    r = subprocess.run(["certutil", "-user"] + list(args), capture_output=True, text=True,
                       creationflags=NO_WINDOW)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def cert_serial(pem_path):
    """Serial number (hex) of the CA cert, so we only ever touch OUR certificate."""
    from cryptography import x509
    with open(pem_path, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
    return format(cert.serial_number, "x")


def ca_is_trusted(pem_path):
    if not os.path.exists(pem_path):
        return False
    code, _ = _certutil("-verifystore", "Root", cert_serial(pem_path))
    return code == 0


def trust_ca(cer_path):
    """Add to CurrentUser\\Root. Windows shows its own warning; returns True if accepted."""
    code, out = _certutil("-addstore", "Root", cer_path)
    return code == 0, out


def untrust_ca(pem_path):
    if not os.path.exists(pem_path):
        return True, "no certificate file"
    serial = cert_serial(pem_path)
    out_all = ""
    for _ in range(5):                       # remove every copy
        code, out = _certutil("-delstore", "Root", serial)
        out_all += out
        if code != 0 or not ca_is_trusted(pem_path):
            break
    return not ca_is_trusted(pem_path), out_all
