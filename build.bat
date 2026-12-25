@echo off
cd /d "%~dp0"
set V=1.12.17
if not exist sing-box.exe (
  curl -L -f -o sb.zip https://github.com/SagerNet/sing-box/releases/download/v%V%/sing-box-%V%-windows-amd64.zip || goto fail
  tar -xf sb.zip || goto fail
  copy sing-box-%V%-windows-amd64\sing-box.exe . || goto fail
)
set FONT=
if exist font.ttf set FONT=--add-data "font.ttf;."
py -m pip install -r requirements.txt pyinstaller || goto fail
py -m PyInstaller --noconfirm --onefile --windowed --uac-admin --name ParvazVPN --icon logo.ico --add-binary "sing-box.exe;." --add-data "logo.png;." --add-data "flags;flags" %FONT% parvaz_vpn.py || goto fail
echo Done: dist\ParvazVPN.exe
if not defined CI pause
exit /b 0
:fail
echo Build failed.
if not defined CI pause
exit /b 1
