<p align="center"><img src="logo.png" width="140"></p>

# Parvaz VPN

A Windows proxy/VPN client written in Python (PySide6) on top of [sing-box](https://github.com/SagerNet/sing-box). Made by CARBON.

## Features
- Loads a subscription (ss, vmess, vless, trojan, hysteria2, anytls) and names servers by country
- Parallel real-delay testing, one-click connect to the fastest server
- VPN (TUN) or proxy-only mode (default port 10019)
- TLS fragment, custom SNI, custom DNS, direct routing for Iranian sites, split tunneling, ad blocking
- 7 languages, animated UI

## Download
Get `ParvazVPN.exe` from the Releases page. It asks for administrator rights.

## Build
Install Python 3.12 on Windows, then run `build.bat`. Optionally put your own `font.ttf` next to it.

Run from source: `pip install -r requirements.txt`, put `sing-box.exe` 1.12.x next to the script, then `python parvaz_vpn.py`.

## Security notes
- The default servers are public, third-party ones ([whitedns-sub](https://github.com/iampedii/whitedns-sub)). Their operators are unknown and can see where you connect. Do not rely on them for sensitive activity.
- There is no kill switch: if the VPN stops, traffic goes out directly.
- "SNI spoof" turns off certificate verification.
- This project gives no guarantee of anonymity.

## فارسی
کلاینت VPN ویندوز بر پایه‌ی sing-box. فایل exe را از بخش Releases دانلود کنید. سرورهای پیش‌فرض عمومی و ناشناس‌اند و برای کارهای حساس مناسب نیستند.

## Credits and license
[sing-box](https://github.com/SagerNet/sing-box) (GPL-3.0), [Qt for Python](https://doc.qt.io/qtforpython-6/) (LGPL), [flag-icons](https://github.com/lipis/flag-icons) (MIT, see `flags/LICENSE`).

This project is licensed under GPL-3.0.
