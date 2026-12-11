@echo off
REM Build VPNView.exe on a Windows PC (needs Python 3.12+ from python.org).
python -m pip install --upgrade pyinstaller mitmproxy || goto :err
pyinstaller --noconfirm --onefile --windowed --name VPNView --collect-all mitmproxy --collect-all mitmproxy_rs --collect-submodules vpnview VPNView.py || goto :err
dist\VPNView.exe --selftest selftest.txt
type selftest.txt
echo.
echo Done: dist\VPNView.exe
pause
exit /b 0
:err
echo Build failed.
pause
exit /b 1
