# VPNView for Windows

See what a VPN operator can see about **your own** browsing, or everything.

* **VPN view** (green): relays HTTPS untouched, with no decryption and no certificates. It logs
  only what any VPN or proxy operator sees: the site name (SNI), IP, timing and byte counts.
  Plain-HTTP sites show in full, for contrast.
* **Full view** (red): decrypts HTTPS with an embedded mitmproxy, so you see every URL,
  header, cookie, and request/response body. Windows must trust VPNView's own
  certificate first. Windows shows a security warning, and you click **Yes**.

## Use

1. Download `VPNView.exe` (from the GitHub Actions run, artifact *VPNView-windows*).
2. Double-click it. Windows SmartScreen may warn because the exe is unsigned:
   choose *More info → Run anyway*.
3. Click **Start VPN view** or **Start Full view**, browse in Chrome or Edge, and watch the table.
   Click a row to see its details.
4. Click **Stop** (or close the window). Your previous proxy settings are put back.
   After Full view it offers to remove the certificate: say **Yes**.

No admin rights are needed. VPNView changes only *your user's* proxy setting and *your
user's* certificate store, and both are undone on Stop or close. If it ever crashes,
the next start restores your proxy settings automatically.

Files are stored in `%LOCALAPPDATA%\VPNView\`:
`logs\traffic.jsonl` (VPN view), `logs\full_traffic.jsonl` (Full view) and `certificate\`.

**The Full view log contains your passwords, cookies and messages in plain text.** Use
*Delete logs* when you are done, and never share that file.

Notes: Firefox uses its own certificate store, so Full view shows certificate errors
there. Use Chrome or Edge. Apps with certificate pinning (banking apps etc.) refuse
Full view, which is expected.

## Build

* GitHub: every push runs `.github/workflows/build-windows.yml`. It builds the exe,
  self-tests both modes and uploads `VPNView.exe`.
* Locally on Windows: install Python 3.12+, then double-click `build.bat`.
* Self-test (any OS, no system changes): `python VPNView.py --selftest out.txt`
