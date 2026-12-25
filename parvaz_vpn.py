"""Parvaz VPN - pip install PySide6 ; put sing-box.exe (1.12+) next to this file."""
import base64, ctypes, json, math, random, os, re, socket, subprocess, sys, threading, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit, parse_qs, unquote, quote
from PySide6.QtCore import *
from PySide6.QtGui import *
from PySide6.QtWidgets import *
from PySide6.QtSvg import QSvgRenderer

SUB = "https://raw.githubusercontent.com/iampedii/whitedns-sub/refs/heads/main/base64.txt"
BASE = Path(sys.argv[0]).resolve().parent
STORE, CONF = BASE / "parvaz.json", BASE / "run.json"
ASSETS = Path(getattr(sys, "_MEIPASS", BASE))
TEST = "https://www.google.com/generate_204"

def b64(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "ignore")

def parse(link):
    """link -> (old name, sing-box outbound); raises on unsupported input"""
    scheme = link.split("://")[0]
    if scheme == "vmess":
        j = json.loads(b64(link[8:]))
        o = dict(type="vmess", server=j["add"], server_port=int(j["port"]), uuid=j["id"],
                 security=j.get("scy") or "auto", alter_id=int(j.get("aid") or 0))
        q = dict(type=j.get("net"), path=j.get("path"), host=j.get("host"), sni=j.get("sni"),
                 security=j.get("tls"), serviceName=j.get("path"))
        name = j.get("ps", "")
    else:
        body, _, frag = link.partition("#")
        name = unquote(frag)
        if scheme == "ss" and "@" not in body:
            body = "ss://" + b64(body[5:].split("?")[0])
        u = urlsplit(body)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        user = unquote(u.netloc.rsplit("@", 1)[0])
        o = dict(server=u.hostname, server_port=u.port)
        if scheme == "ss":
            if "plugin" in q: raise ValueError("plugin")
            method, pw = (user if ":" in user else b64(user)).split(":", 1)
            o.update(type="shadowsocks", method=method, password=pw)
        elif scheme == "vless":
            o.update(type="vless", uuid=user, flow=q.get("flow", ""))
        elif scheme in ("trojan", "anytls"):
            o.update(type=scheme, password=user)
            q.setdefault("security", "tls")
        elif scheme in ("hysteria2", "hy2"):
            o.update(type="hysteria2", password=user)
            q["security"] = "tls"
            if q.get("obfs"): o["obfs"] = dict(type=q["obfs"], password=q.get("obfs-password", ""))
        else: raise ValueError(scheme)
    if o["type"] != "shadowsocks" and q.get("security") in ("tls", "reality"):
        tls = dict(enabled=True, server_name=q.get("sni") or q.get("host") or o["server"],
                   insecure=q.get("allowInsecure") == "1" or q.get("insecure") == "1")
        if q.get("alpn"): tls["alpn"] = q["alpn"].split(",")
        if q.get("fp") or q["security"] == "reality":
            if o["type"] != "hysteria2": tls["utls"] = dict(enabled=True, fingerprint=q.get("fp") or "chrome")
        if q["security"] == "reality":
            tls["reality"] = dict(enabled=True, public_key=q["pbk"], short_id=q.get("sid", ""))
        o["tls"] = tls
    net = q.get("type")
    if net == "ws":
        o["transport"] = dict(type="ws", path=q.get("path") or "/", headers={"Host": q["host"]} if q.get("host") else {})
    elif net == "grpc":
        o["transport"] = dict(type="grpc", service_name=q.get("serviceName") or "")
    elif net == "httpupgrade":
        o["transport"] = dict(type="httpupgrade", path=q.get("path") or "/", host=q.get("host") or "")
    elif net in ("xhttp", "kcp", "quic"): raise ValueError(net)
    return name, o

def country(name):
    f = [chr(ord(c) - 0x1F1E6 + 65) for c in name if 0x1F1E6 <= ord(c) <= 0x1F1FF]
    if len(f) < 2: return "??", "Unknown"
    cc = f[0] + f[1]
    t = QLocale.codeToTerritory(cc)
    return cc, cc if t == QLocale.AnyTerritory else QLocale.territoryToString(t)

def load(links):
    out, count = [], {}
    for link in links:
        try: old, ob = parse(link)
        except Exception: continue
        cc, land = country(old)
        count[cc] = count.get(cc, 0) + 1
        out.append(dict(link=link, ob=ob, cc=cc, land=land, n=count[cc], ms=None))
    for s in out:
        s["name"] = f'{s["land"]} #{s["n"]}' if count[s["cc"]] > 1 else s["land"]
    return out

def renamed(s):
    if s["link"].startswith("vmess://"):
        j = json.loads(b64(s["link"][8:])); j["ps"] = s["name"]
        return "vmess://" + base64.b64encode(json.dumps(j).encode()).decode()
    return s["link"].split("#")[0] + "#" + quote(s["name"])

def config(s, o):
    s = dict(s, ob=tune(s["ob"], o))
    rules = [{"action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"},
             {"ip_is_private": True, "outbound": "direct"},
             {"process_name": ["sing-box.exe"], "outbound": "direct"}]
    sets = []
    def rset(tag, repo, **action):
        sets.append(dict(type="remote", tag=tag, format="binary", download_detour="proxy",
            url=f"https://raw.githubusercontent.com/SagerNet/{repo}/rule-set/{tag}.srs"))
        rules.append(dict(rule_set=tag, **action))
    if o["ads"]: rset("geosite-category-ads-all", "sing-geosite", action="reject")
    split = lambda t: [x.strip() for x in t.split(",") if x.strip()]
    if split(o["apps"]): rules.append(dict(process_name=split(o["apps"]), outbound="direct"))
    if split(o["sites"]): rules.append(dict(domain_suffix=split(o["sites"]), outbound="direct"))
    if o["iran"]:
        rset("geosite-category-ir", "sing-geosite", outbound="direct")
        rset("geoip-ir", "sing-geoip", outbound="direct")
    inbounds = [dict(type="mixed", listen="127.0.0.1", listen_port=o["port"])]
    if o["mode"] == "vpn": inbounds.append(dict(type="tun", address=["172.19.0.1/30", "fdfe:dcba:9876::1/126"], auto_route=True, strict_route=True))
    return dict(log={"level": "info", "output": str(BASE / "core.log")},
        dns={"servers": [dict(type="https", tag="remote", server=o["dns"], detour="proxy"),
                         resolver(o)], "final": "remote"},
        inbounds=inbounds, outbounds=[dict(s["ob"], tag="proxy"), dict(type="direct", tag="direct")],
        route=dict(rules=rules, rule_set=sets, final="proxy", auto_detect_interface=True,
                   default_domain_resolver="local"))

BLUE, GREEN, RED, GRAY = "#007AFF", "#34C759", "#FF3B30", "#8E8E93"
NEW = [("startup", True, "Ping test on launch"), ("best", False, "Connect to fastest after test"),
       ("every", 0, "Auto re-test (minutes, 0 = off)"), ("hide", False, "Hide failed servers"),
       ("workers", 40, "Parallel requests per core"), ("cores", 3, "Parallel test cores"),
       ("timeout", 5, "Test timeout (seconds)"), ("tcp", True, "Quick TCP pre-check"),
       ("tcpwait", 2, "TCP timeout (seconds)"), ("limit", 0, "Stop after N working (0 = all)")]
RANGE = dict(every=(0, 1440), workers=(1, 100), cores=(1, 6), timeout=(1, 30), tcpwait=(1, 10), limit=(0, 5000), port=(1024, 65535))

STYLE = f"""
*{{color:#111114;font-size:14px}}
QMainWindow,QDialog{{background:qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 #E3ECFF,stop:.45 #F4F2FB,stop:1 #F2F2F7)}}
#page,QStackedWidget,QScrollArea>QWidget#qt_scrollarea_viewport{{background:transparent}}
QScrollArea,QListWidget{{background:transparent;border:0;outline:0}}
#card,#bar{{background:rgba(255,255,255,225);border:1px solid white;border-bottom:3px solid #D9DEF0;border-radius:22px}}
#line{{background:#EDEDF2}}
QToolButton{{border:0;border-radius:16px;padding:6px;color:{GRAY};font-size:12px}}
QToolButton:checked{{background:#EAF3FF;color:{BLUE}}}
#seg{{background:#E9E9EF;border-radius:11px}}
#seg QPushButton{{background:transparent;color:#111114;border-radius:9px;padding:5px 10px}}
#seg QPushButton:checked{{background:white}}
#step{{background:#E9E9EF;border-radius:11px}}
#step QPushButton{{background:white;border-radius:8px;padding:0;font-size:18px}}
#step QLabel{{background:transparent;color:#111114;font-weight:bold}}
QLineEdit,QSpinBox,QComboBox{{background:#E9E9EF;border:0;border-radius:10px;padding:7px 10px;min-width:80px}}
QPushButton{{background:white;color:{BLUE};border:0;border-radius:14px;padding:10px}}
QPushButton:pressed{{background:#DCDCE4}}
QPushButton:checked{{background:#E5F1FF}}
QScrollBar:vertical{{width:5px;background:transparent}}
QScrollBar::handle{{background:#C7C7CC;border-radius:2px;min-height:40px}}
QScrollBar::add-line,QScrollBar::sub-line{{height:0}}
QComboBox QAbstractItemView,QMenu{{background:white}}
"""

LANGS = [("English","en"),("فارسی","fa"),("中文","zh"),("한국어","ko"),("Русский","ru"),("Español","es"),("العربية","ar")]
LANG = "en"
TR = {r.split("|")[0]: dict(zip(("fa","zh","ko","ru","es","ar"), r.split("|")[1:])) for r in """Home|خانه|首页|홈|Главная|Inicio|الرئيسية
Servers|سرورها|服务器|서버|Серверы|Servidores|الخوادم
Settings|تنظیمات|设置|설정|Настройки|Ajustes|الإعدادات
Search|جستجو|搜索|검색|Поиск|Buscar|بحث
Ping test|تست پینگ|测速|핑 테스트|Тест пинга|Probar ping|اختبار
Stop|توقف|停止|중지|Стоп|Parar|إيقاف
Update|به‌روزرسانی|更新|업데이트|Обновить|Actualizar|تحديث
Working|سالم|可用|작동|Рабочие|Activos|تعمل
Best ping|بهترین پینگ|最低延迟|최저 핑|Лучший пинг|Mejor ping|أفضل بينغ
CONNECTED|متصل|已连接|연결됨|ПОДКЛЮЧЕНО|CONECTADO|متصل
CONNECTING|در حال اتصال|连接中|연결 중|ПОДКЛЮЧЕНИЕ|CONECTANDO|جارٍ الاتصال
TESTING|در حال تست|测试中|테스트 중|ПРОВЕРКА|PROBANDO|جارٍ الاختبار
DISCONNECTED|قطع|未连接|연결 안 됨|ОТКЛЮЧЕНО|DESCONECTADO|غير متصل
Not connected|متصل نیستید|未连接|연결 안 됨|Нет соединения|Sin conexión|غير متصل
Tap the button to connect|برای اتصال دکمه را بزنید|点击按钮连接|버튼을 눌러 연결|Нажмите для подключения|Toca para conectar|اضغط للاتصال
Connected|متصل شد|已连接|연결됨|Подключено|Conectado|تم الاتصال
No response, try another server|پاسخی نیست، سرور دیگری را امتحان کنید|无响应，请换服务器|응답 없음, 다른 서버 선택|Нет ответа, выберите другой|Sin respuesta, prueba otro|لا استجابة، جرّب آخر
Finding a working server…|در حال یافتن سرور سالم…|正在寻找可用服务器…|서버 찾는 중…|Ищем рабочий сервер…|Buscando servidor…|جارٍ البحث عن خادم…
working servers|سرور سالم|个可用服务器|개 서버 작동|рабочих серверов|servidores activos|خوادم تعمل
Ping test on launch|تست هنگام اجرا|启动时测速|시작 시 테스트|Тест при запуске|Probar al abrir|اختبار عند التشغيل
Connect to fastest after test|اتصال به سریع‌ترین|测速后连接最快|가장 빠른 서버 연결|Подключить самый быстрый|Conectar al más rápido|الاتصال بالأسرع
Re-test every (min)|تکرار تست (دقیقه)|重测间隔（分）|재테스트 (분)|Повтор (мин)|Repetir (min)|إعادة (دقيقة)
Hide failed servers|پنهان‌کردن خراب‌ها|隐藏失败节点|실패 서버 숨기기|Скрыть нерабочие|Ocultar fallidos|إخفاء الفاشلة
Requests per core|درخواست هر هسته|每核并发|코어당 요청|Запросов на ядро|Peticiones por núcleo|طلبات لكل نواة
Parallel test cores|هسته‌های هم‌زمان|并行核心|병렬 코어|Параллельных ядер|Núcleos paralelos|أنوية متوازية
Test timeout (s)|مهلت تست (ثانیه)|超时（秒）|제한 시간 (초)|Таймаут (с)|Espera (s)|المهلة (ث)
Quick TCP pre-check|پیش‌بررسی TCP|TCP 预检|TCP 사전 확인|Проверка TCP|Precomprobar TCP|فحص TCP
TCP timeout (s)|مهلت TCP|TCP 超时|TCP 제한 시간|Таймаут TCP|Espera TCP|مهلة TCP
Stop after working (0 = all)|توقف بعد از تعداد سالم|找到数量后停止|N개 후 중지|Стоп после N|Parar tras N|توقف بعد N
Test URL|لینک تست|测试链接|테스트 URL|URL теста|URL de prueba|رابط الاختبار
Mode|حالت|模式|모드|Режим|Modo|الوضع
Proxy port|پورت پروکسی|代理端口|프록시 포트|Порт прокси|Puerto proxy|منفذ البروكسي
Connect to last server on launch|اتصال خودکار به آخرین سرور|启动时连接上次节点|마지막 서버 자동 연결|Подключать последний|Conectar al último|الاتصال بآخر خادم
Iranian sites direct|سایت‌های ایرانی مستقیم|伊朗网站直连|이란 사이트 직접|Иранские сайты напрямую|Sitios iraníes directos|المواقع الإيرانية مباشرة
Block ads|مسدودسازی تبلیغات|拦截广告|광고 차단|Блок рекламы|Bloquear anuncios|حجب الإعلانات
Bypass apps|برنامه‌های مستقیم|直连应用|제외 앱|Приложения в обход|Apps excluidas|تطبيقات مستثناة
Bypass domains|دامنه‌های مستقیم|直连域名|제외 도메인|Домены в обход|Dominios excluidos|نطاقات مستثناة
TLS fragment|تکه‌کردن TLS|TLS 分片|TLS 조각화|Фрагментация TLS|Fragmentar TLS|تجزئة TLS
SNI spoof (skip cert check)|جعل SNI (بدون بررسی گواهی)|SNI 伪装（跳过验证）|SNI 위장 (인증 생략)|Подмена SNI (без проверки)|Falsear SNI (sin verificar)|تزييف SNI (دون تحقق)
Find fastest White DNS|یافتن سریع‌ترین White DNS|寻找最快 White DNS|가장 빠른 DNS 찾기|Найти быстрый DNS|Buscar DNS rápido|أسرع DNS
Language|زبان|语言|언어|Язык|Idioma|اللغة
View log|مشاهده لاگ|查看日志|로그 보기|Журнал|Ver registro|السجل
Quit Parvaz VPN|خروج از برنامه|退出程序|종료|Выход|Salir|خروج""".splitlines()}
def T(x):
    return TR.get(x, {}).get(LANG, x)

LABEL = dict(startup="Ping test on launch", best="Connect to fastest after test", every="Re-test every (min)",
    hide="Hide failed servers", workers="Requests per core", cores="Parallel test cores", timeout="Test timeout (s)",
    tcp="Quick TCP pre-check", tcpwait="TCP timeout (s)", limit="Stop after working (0 = all)", test="Test URL",
    mode="Mode", port="Proxy port", auto="Connect to last server on launch", iran="Iranian sites direct", ads="Block ads",
    apps="Bypass apps", sites="Bypass domains", dns="DNS", sni="SNI", spoof="SNI spoof (skip cert check)",
    frag="TLS fragment", white="White DNS", whitelist="White DNS IP", lang="Language")

FLAGS = {}
def flag(cc, size):
    """round country flag (Windows has no flag emoji)"""
    if (cc, size) not in FLAGS:
        pix = QPixmap(size*2, size*2); pix.fill(Qt.transparent); p = QPainter(pix); p.setRenderHint(QPainter.Antialiasing)
        clip = QPainterPath(); clip.addEllipse(0, 0, size*2, size*2); p.setClipPath(clip)
        svg = ASSETS / "flags" / f"{cc.lower()}.svg"
        if svg.exists(): QSvgRenderer(str(svg)).render(p)
        else:
            p.fillRect(pix.rect(), QColor("#8E8E93")); p.setPen(QColor("white")); p.drawText(pix.rect(), Qt.AlignCenter, cc)
        p.end(); pix.setDevicePixelRatio(2); FLAGS[(cc, size)] = pix
    return FLAGS[(cc, size)]

def tune(ob, o):
    """Iran options applied to one outbound"""
    ob = json.loads(json.dumps(ob)); tls = ob.get("tls")
    if tls and "reality" not in tls:
        if o["sni"]:
            tr = ob.get("transport", {})
            if tr.get("type") == "ws" and not tr.get("headers"): tr["headers"] = {"Host": tls["server_name"]}
            tls["server_name"] = o["sni"]
            if o["spoof"]: tls["insecure"] = True
    if tls and o["frag"] and ob["type"] != "hysteria2": tls["fragment"] = tls["record_fragment"] = True
    return ob

def resolver(o):
    ips = [x.strip() for x in o["whitelist"].split(",") if x.strip()]
    if o["white"] and ips: return dict(type="udp", tag="local", server=o["whiteip"] if o["whiteip"] in ips else ips[0])
    return dict(type="local", tag="local")

class Overlay(QWidget):
    """connect animation: spinner, then a green tick (or red cross)"""
    def __init__(self, parent):
        super().__init__(parent); self.setAttribute(Qt.WA_TransparentForMouseEvents); self.hide()
        self.ok, self.since = None, 0
        timer = QTimer(self); timer.timeout.connect(self.update); timer.start(16)
    def start(self):
        self.ok, self.since = None, time.time(); self.setGeometry(self.parent().rect()); self.raise_(); self.show()
    def finish(self, ok):
        self.ok, self.since = ok, time.time()
    def paintEvent(self, _):
        p = QPainter(self); p.setRenderHint(QPainter.Antialiasing); age = time.time() - self.since
        if self.ok is not None and age > 1.6: return self.hide()
        mid = QPointF(self.width()/2, self.height()/2)
        p.fillRect(self.rect(), QColor(20, 24, 50, 70))
        p.setPen(Qt.NoPen); p.setBrush(QColor(255, 255, 255, 245)); p.drawEllipse(mid, 82, 82)
        color = QColor(BLUE if self.ok is None else GREEN if self.ok else RED)
        p.setBrush(Qt.NoBrush); p.setPen(QPen(color, 9, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        ring = QRectF(mid.x()-56, mid.y()-56, 112, 112)
        if self.ok is None: return p.drawArc(ring, int(-age*360*16), 250*16)
        k = min(age / .45, 1); p.drawArc(ring, 90*16, int(-360*16*k))
        pts = [(-26, 2), (-8, 20), (28, -18)] if self.ok else [(-20, -20), (20, 20), (0, 0), (20, -20), (-20, 20)]
        path = QPainterPath(mid + QPointF(*pts[0]))
        for x, y in pts[1:]: path.lineTo(mid + QPointF(x, y))
        part = QPainterPath(path.pointAtPercent(0))
        for i in range(1, int(k*40) + 1): part.lineTo(path.pointAtPercent(i/40))
        p.drawPath(part)

class Switch(QAbstractButton):
    def __init__(self, on):
        super().__init__(); self.setCheckable(True); self.setChecked(on); self.setFixedSize(51, 31)
        self.x = float(on)
        self.anim = QVariantAnimation(self, duration=180, easingCurve=QEasingCurve.OutCubic)
        self.anim.valueChanged.connect(lambda v: (setattr(self, "x", v), self.update()))
        self.toggled.connect(lambda v: (self.anim.setStartValue(self.x), self.anim.setEndValue(float(v)), self.anim.start()))
    def paintEvent(self, _):
        p = QPainter(self); p.setRenderHint(QPainter.Antialiasing); p.setPen(Qt.NoPen)
        p.setBrush(QColor(GREEN if self.isChecked() else "#D1D1D6")); p.drawRoundedRect(self.rect(), 15.5, 15.5)
        p.setBrush(QColor("white")); p.drawEllipse(QRectF(2 + self.x*20, 2, 27, 27))

class Stepper(QFrame):
    valueChanged = Signal(int)
    def __init__(self, value, low, high):
        super().__init__(objectName="step"); self.setFixedSize(124, 34)
        h = QHBoxLayout(self); h.setContentsMargins(3, 3, 3, 3); h.setSpacing(0)
        self.n, self.low, self.high = value, low, high
        self.num = QLabel(str(value), alignment=Qt.AlignCenter)
        for text, step in (("−", -1), ("+", 1)):
            b = QPushButton(text, autoRepeat=True); b.setFixedSize(30, 28)
            b.clicked.connect(lambda _=False, d=step: self.bump(d))
            if step == 1: h.addWidget(self.num, 1)
            h.addWidget(b)
    def bump(self, d):
        big = 100 if self.high > 10000 else 5 if self.high > 1000 else 1
        self.n = min(self.high, max(self.low, self.n + d*big))
        self.num.setText(str(self.n)); self.valueChanged.emit(self.n)
    def value(self):
        return self.n

class Segment(QFrame):
    changed = Signal()
    def __init__(self, items, current):
        super().__init__(objectName="seg"); self.data = current
        h = QHBoxLayout(self); h.setContentsMargins(3, 3, 3, 3); h.setSpacing(2)
        for text, data in items:
            b = QPushButton(text, checkable=True, autoExclusive=True, checked=data == current)
            b.clicked.connect(lambda _=False, d=data: (setattr(self, "data", d), self.changed.emit())); h.addWidget(b)
    def currentData(self):
        return self.data

def tab_icon(kind):
    icon = QIcon()
    for state, color in ((QIcon.Off, GRAY), (QIcon.On, BLUE)):
        pix = QPixmap(48, 48); pix.fill(Qt.transparent)
        p = QPainter(pix); p.setRenderHint(QPainter.Antialiasing)
        p.setPen(QPen(QColor(color), 4, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        if kind == 0:
            p.drawPolygon(QPolygonF([QPointF(x, y) for x, y in ((5, 22), (43, 6), (33, 41), (22, 30))]))
            p.drawLine(22, 30, 43, 6)
        elif kind == 1:
            for y in (8, 29): p.drawRoundedRect(QRectF(7, y, 34, 12), 5, 5)
        else:
            for y, x in ((11, 31), (24, 16), (37, 28)):
                p.drawLine(7, y, 41, y); p.setBrush(QColor("white")); p.drawEllipse(QPointF(x, y), 5, 5)
        p.end(); icon.addPixmap(pix, QIcon.Normal, state)
    return icon

class Network(QWidget):
    """drifting dots joined by lines; they flee from and link to the mouse"""
    def __init__(self):
        super().__init__()
        self.dots = [[random.random()*440, random.random()*800, random.uniform(-.5, .5), random.uniform(-.5, .5)] for _ in range(65)]
        timer = QTimer(self); timer.timeout.connect(self.tick); timer.start(33)
    def tick(self):
        if self.window().isMinimized(): return
        m, w, h = self.mapFromGlobal(QCursor.pos()), max(self.width(), 1), max(self.height(), 1)
        for d in self.dots:
            d[0] = (d[0] + d[2]) % w; d[1] = (d[1] + d[3]) % h
            dx, dy = d[0] - m.x(), d[1] - m.y(); dist = math.hypot(dx, dy)
            if 0 < dist < 90:
                push = (90 - dist) / 18; d[0] += dx/dist*push; d[1] += dy/dist*push
        self.update()
    def paintEvent(self, _):
        p = QPainter(self); p.setRenderHint(QPainter.Antialiasing)
        pts = [QPointF(d[0], d[1]) for d in self.dots]
        mouse = QPointF(self.mapFromGlobal(QCursor.pos()))
        def line(a, b, reach, color):
            dist = math.hypot(a.x()-b.x(), a.y()-b.y())
            if dist < reach:
                c = QColor(color); c.setAlpha(int(140*(1 - dist/reach)))
                p.setPen(QPen(c, 1.2)); p.drawLine(a, b)
        for i, a in enumerate(pts):
            for b in pts[i+1:]: line(a, b, 85, "#5A6CF0")
            if self.rect().contains(mouse.toPoint()): line(a, mouse, 150, "#AF52DE")
        p.setPen(Qt.NoPen); p.setBrush(QColor(80, 100, 235, 120))
        for a in pts: p.drawEllipse(a, 2.6, 2.6)

class Ring(QAbstractButton):
    """big power button; turns into a comet loader with a percentage while testing"""
    def __init__(self):
        super().__init__(); self.setFixedSize(230, 230); self.setCursor(Qt.PointingHandCursor)
        self.on, self.progress, self.t, self.count = False, None, 0, 0
        timer = QTimer(self); timer.timeout.connect(self.tick); timer.start(16)
    def tick(self):
        self.t += 1
        if self.isVisible(): self.update()
    def paintEvent(self, _):
        p = QPainter(self); p.setRenderHint(QPainter.Antialiasing); mid = QPointF(115, 115)
        color = QColor(GREEN if self.on else BLUE)
        p.setPen(Qt.NoPen)
        breathe = 4 * math.sin(self.t / 30)
        for radius, alpha in ((103 + breathe, 25), (90 + breathe/2, 40)):
            color.setAlpha(alpha); p.setBrush(color); p.drawEllipse(mid, radius, radius)
        color.setAlpha(255)
        g = QLinearGradient(0, 35, 0, 195); g.setColorAt(0, color.lighter(135)); g.setColorAt(1, color)
        p.setBrush(g); p.drawEllipse(mid, 76 - 4*self.isDown(), 76 - 4*self.isDown())
        if self.progress is not None:
            sweep = QConicalGradient(mid, -self.t * 5)
            sweep.setColorAt(0, QColor("#AF52DE")); sweep.setColorAt(.3, QColor("#5AC8FA")); sweep.setColorAt(.75, QColor(90, 200, 250, 0)); sweep.setColorAt(1, QColor("#AF52DE"))
            p.setBrush(Qt.NoBrush); p.setPen(QPen(QBrush(sweep), 11, Qt.SolidLine, Qt.RoundCap)); p.drawEllipse(mid, 95, 95)
        else:
            for k, (radius, c, speed) in enumerate(((109, "#5A6CF0", 1.1), (109, "#AF52DE", 1.1), (96, "#32ADE6", -1.7))):
                a = math.radians(self.t*speed + k*170)
                p.setPen(Qt.NoPen); p.setBrush(QColor(c)); p.drawEllipse(mid + QPointF(math.cos(a)*radius, math.sin(a)*radius), 5, 5)
        if self.count:
            p.setPen(QColor("white")); f = self.font(); f.setPointSize(40); f.setBold(True); p.setFont(f)
            p.drawText(self.rect(), Qt.AlignCenter, str(self.count))
        else:
            p.setPen(QPen(QColor("white"), 9, Qt.SolidLine, Qt.RoundCap))
            p.drawArc(QRectF(87, 90, 56, 56), 125*16, 290*16); p.drawLine(115, 80, 115, 112)

class Row(QStyledItemDelegate):
    def sizeHint(self, option, index):
        return QSize(100, 64)
    def paint(self, p, option, index):
        cc, name, fav, active, ms = index.data(Qt.UserRole + 1)
        p.save(); p.setLayoutDirection(Qt.LeftToRight); p.setRenderHint(QPainter.Antialiasing); p.setPen(Qt.NoPen)
        r = QRectF(option.rect).adjusted(2, 3, -8, -3)
        p.setBrush(QColor("#E5F1FF" if active else "white")); p.drawRoundedRect(r, 16, 16)
        dot = QRectF(r.left() + 12, r.center().y() - 19, 38, 38)
        p.drawPixmap(dot.topLeft(), flag(cc, 38))
        p.setPen(QColor("#111114"))
        p.drawText(r.adjusted(62, 0, -80, 0), Qt.AlignVCenter, ("★ " if fav else "") + name)
        if ms is not None:
            p.setPen(QColor(GREEN if ms else RED))
            p.drawText(r.adjusted(0, 0, -14, 0), Qt.AlignRight | Qt.AlignVCenter, f"{ms} ms" if ms else "null")
        p.restore()

class Bus(QObject):
    done = Signal(object)

class App(QMainWindow):
    def __init__(self):
        super().__init__()
        try: self.db = json.loads(STORE.read_text("utf-8"))
        except Exception: self.db = {}
        self.o = dict(test=TEST, ads=False, iran=False, mode="vpn", port=10019, auto=False, apps="", sites="", last="")
        self.o.update({k: v for k, v, _ in NEW})
        self.o.update(lang="en", dns="1.1.1.1", sni="", spoof=False, frag=False, white=False, whiteip="",
                      whitelist="178.22.122.100, 185.51.200.2, 185.55.225.25")
        self.o.update(self.db.get("o", {}))
        global LANG
        LANG = self.o["lang"]
        self.fav = set(self.db.get("fav", []))
        self.servers = load(self.db.get("links", []))
        self.proc, self.cur, self.since, self.online = None, None, 0, False
        self.quitting, self.subtab = False, 0
        self.testing, self.testers, self.stop = False, set(), threading.Event()
        self.done = self.total = self.ok = 0
        self.tested_at = time.time()
        self.good, self.want, self.update_after = self.db.get("good", []), False, False
        self.bus = Bus(); self.bus.done.connect(lambda f: f())
        self.setWindowTitle("Parvaz VPN"); self.resize(420, 780); self.setMinimumSize(390, 680)
        self.build()
        timer = QTimer(self); timer.timeout.connect(self.tick); timer.start(300)
        self.fill()
        if not self.servers: self.refresh(self.ping)
        elif self.o["startup"]: self.update_after = True; QTimer.singleShot(0, self.ping)
        if self.o["auto"]:
            last = next((s for s in self.servers if s["link"] == self.o["last"]), None)
            if last: QTimer.singleShot(200, lambda: self.connect_to(last))

    def build(self):
        QApplication.instance().setLayoutDirection(Qt.RightToLeft if LANG in ("fa", "ar") else Qt.LeftToRight)
        root = Network(); self.setCentralWidget(root)
        outer = QVBoxLayout(root); outer.setContentsMargins(6, 8, 6, 12); outer.setSpacing(0)
        self.stack = QStackedWidget(); outer.addWidget(self.stack)
        self.home(); self.server_page(); self.settings_page()
        bar = QFrame(objectName="bar"); tabs = QHBoxLayout(bar); wrap = QHBoxLayout(); wrap.setContentsMargins(14, 0, 14, 4); wrap.addWidget(bar); outer.addLayout(wrap)
        self.tabs = []
        for i, label in enumerate((T("Home"), T("Servers"), T("Settings"))):
            b = QToolButton(text=label, checkable=True, autoExclusive=True, checked=i == 0)
            b.setIcon(tab_icon(i)); b.setIconSize(QSize(24, 24)); b.setToolButtonStyle(Qt.ToolButtonTextUnderIcon)
            b.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
            b.clicked.connect(lambda _=False, i=i: self.stack.setCurrentIndex(i)); tabs.addWidget(b); self.tabs.append(b)
        self.over = Overlay(root)

    def page(self, title):
        w = QWidget(); v = QVBoxLayout(w); v.setContentsMargins(14, 0, 14, 18); v.setSpacing(10)
        if title:
            head = QLabel(title); head.setStyleSheet("font-size:30px;font-weight:bold"); v.addWidget(head)
        self.stack.addWidget(w); return v

    def button(self, layout, text, fn):
        b = QPushButton(text); b.clicked.connect(fn); layout.addWidget(b); return b

    def home(self):
        v = self.page(None)
        logo = QLabel(alignment=Qt.AlignCenter)
        logo.setPixmap(QPixmap(str(ASSETS / "logo.png")).scaled(110, 110, Qt.KeepAspectRatio, Qt.SmoothTransformation))
        v.addWidget(logo)
        self.state = QLabel(alignment=Qt.AlignCenter); v.addWidget(self.state, 0, Qt.AlignHCenter); v.addStretch()
        self.ring = Ring(); self.ring.clicked.connect(self.toggle); v.addWidget(self.ring, 0, Qt.AlignHCenter)
        v.addStretch()
        card = QFrame(objectName="card"); c = QVBoxLayout(card); c.setContentsMargins(18, 16, 18, 16)
        self.country = QLabel(alignment=Qt.AlignCenter); c.addWidget(self.country); self.country.hide()
        self.status = QLabel(T("Not connected"), alignment=Qt.AlignCenter); self.status.setStyleSheet("font-size:20px;font-weight:bold")
        self.info = QLabel(T("Tap the button to connect"), alignment=Qt.AlignCenter, wordWrap=True)
        self.info.setStyleSheet(f"color:{GRAY}")
        c.addWidget(self.status); c.addWidget(self.info); v.addWidget(card)
        tiles = QHBoxLayout(); tiles.setSpacing(10); v.addLayout(tiles); self.stats = []
        for title, a, b in (("Servers", "#4FA3FF", "#3B5BDB"), ("Working", "#4CD964", "#12996B"), ("Best ping", "#C77DFF", "#7048E8")):
            tile = QFrame(objectName="tile"); t = QVBoxLayout(tile)
            tile.setStyleSheet(f"#tile{{background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 {a},stop:1 {b});border-bottom:3px solid {b};border-radius:20px}}")
            num = QLabel("–", alignment=Qt.AlignCenter); num.setStyleSheet("font-size:20px;font-weight:bold;color:white")
            name = QLabel(T(title), alignment=Qt.AlignCenter); name.setStyleSheet("font-size:11px;color:white")
            t.addWidget(num); t.addWidget(name); tiles.addWidget(tile); self.stats.append(num)
        made = QLabel("made by CARBON", alignment=Qt.AlignCenter); made.setStyleSheet("color:rgba(60,60,90,90);font-size:11px")
        v.addWidget(made)

    def server_page(self):
        v = self.page(T("Servers"))
        self.search = QLineEdit(placeholderText=T("Search")); self.search.textChanged.connect(self.fill); v.addWidget(self.search)
        h = QHBoxLayout(); v.addLayout(h)
        self.test_btn = self.button(h, T("Ping test"), self.ping)
        self.button(h, T("Update"), lambda: self.refresh())
        self.bar = QProgressBar(textVisible=False); self.bar.setFixedHeight(5); v.addWidget(self.bar)
        self.bar.setStyleSheet(f"QProgressBar{{background:#E1E1E8;border:0;border-radius:2px}}QProgressBar::chunk{{background:{BLUE};border-radius:2px}}")
        self.list = QListWidget(); self.list.setItemDelegate(Row(self.list)); v.addWidget(self.list)
        self.list.setVerticalScrollMode(QAbstractItemView.ScrollPerPixel)
        self.list.itemPressed.connect(self.pressed)
        self.list.setContextMenuPolicy(Qt.CustomContextMenu); self.list.customContextMenuRequested.connect(self.menu)

    def settings_page(self):
        v = self.page(T("Settings"))
        self.pages = QStackedWidget()
        tabs = Segment((("Test", 0), ("Network", 1), ("IRAN", 2), ("General", 3)), self.subtab)
        tabs.changed.connect(lambda: (setattr(self, "subtab", tabs.currentData()), self.pages.setCurrentIndex(self.subtab)))
        v.addWidget(tabs); v.addWidget(self.pages)
        def tab(keys):
            area = QScrollArea(widgetResizable=True); self.pages.addWidget(area)
            area.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
            body = QWidget(objectName="page"); area.setWidget(body); col = QVBoxLayout(body); col.setContentsMargins(0, 0, 6, 0)
            card = QFrame(objectName="card"); c = QVBoxLayout(card); c.setContentsMargins(16, 6, 16, 6); c.setSpacing(0)
            col.addWidget(card)
            for n, key in enumerate(keys.split()):
                val = self.o[key]
                if n:
                    line = QFrame(objectName="line"); line.setFixedHeight(1); c.addWidget(line)
                row = QWidget(); row.setMinimumHeight(48); c.addWidget(row)
                wide = key in ("test", "apps", "sites", "sni", "whitelist")
                h = QVBoxLayout(row) if wide else QHBoxLayout(row); h.setContentsMargins(0, 8, 0, 8)
                h.addWidget(QLabel(T(LABEL[key]), wordWrap=True), 0 if wide else 1)
                if isinstance(val, bool):
                    w = Switch(val); signal = w.toggled
                elif key == "mode":
                    w = Segment((("VPN", "vpn"), ("Proxy", "proxy")), val); signal = w.changed
                elif key in ("lang", "dns"):
                    w = QComboBox()
                    for name, data in (LANGS if key == "lang" else [("Cloudflare", "1.1.1.1"), ("Google", "8.8.8.8"), ("Quad9", "9.9.9.9")]):
                        w.addItem(name, data)
                    w.setCurrentIndex(w.findData(val)); signal = w.currentIndexChanged
                elif isinstance(val, int):
                    w = Stepper(val, *RANGE[key]); signal = w.valueChanged
                else:
                    w = QLineEdit(val); w.setCursorPosition(0); signal = w.textChanged
                signal.connect(lambda *_, k=key, w=w: self.change(k, w)); h.addWidget(w)
            col.addStretch(); return col
        tab(" ".join([k for k, _, _ in NEW] + ["test"]))
        tab("mode port auto ads apps sites")
        col = tab("dns sni spoof frag white whitelist iran")
        self.button(col, T("Find fastest White DNS"), self.find_dns)
        col = tab("lang")
        self.button(col, T("View log"), self.log)
        self.button(col, T("Quit Parvaz VPN"), self.quit_app).setStyleSheet(f"color:{RED}")
        self.pages.setCurrentIndex(self.subtab)

    def find_dns(self):
        ips = [x.strip() for x in self.o["whitelist"].split(",") if x.strip()]
        query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06google\x03com\x00\x00\x01\x00\x01"
        def one(ip):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as x:
                    x.settimeout(2); t = time.time(); x.sendto(query, (ip, 53)); x.recv(512); return time.time() - t, ip
            except OSError: return 99, ip
        def work():
            best = min(map(one, ips), default=(99, ""))
            def apply():
                if best[0] < 99: self.o["whiteip"] = best[1]; self.save()
                msg = f"{best[1]}  •  {int(best[0]*1000)} ms" if best[0] < 99 else "DNS: null"
                QMessageBox.information(self, "White DNS", msg)
            self.bus.done.emit(apply)
        threading.Thread(target=work, daemon=True).start()

    def rebuild(self):
        self.build(); self.stack.setCurrentIndex(2); self.tabs[2].setChecked(True); self.fill()

    def quit_app(self):
        self.quitting = True; self.close()

    def change(self, key, w):
        self.o[key] = (w.isChecked() if isinstance(w, Switch) else w.currentData() if isinstance(w, (Segment, QComboBox))
                       else w.value() if isinstance(w, Stepper) else w.text())
        self.save()
        if key == "hide": self.fill()
        if key == "lang":
            global LANG
            LANG = self.o["lang"]; QTimer.singleShot(0, self.rebuild)

    def save(self):
        STORE.write_text(json.dumps(dict(o=self.o, good=self.good[:40], fav=list(self.fav), links=[s["link"] for s in self.servers])), "utf-8")

    def fill(self):
        q = self.search.text().lower(); at = self.list.verticalScrollBar().value(); self.list.clear()
        for s in sorted(self.servers, key=lambda s: (0, s["ms"], s["n"]) if s["ms"] else (1, s["link"] not in self.fav, s["land"], s["n"])):
            if q not in s["name"].lower() or (self.o["hide"] and s["ms"] == 0): continue
            item = QListWidgetItem(); item.setData(Qt.UserRole, s["link"])
            active = bool(self.cur) and self.cur["link"] == s["link"]
            item.setData(Qt.UserRole + 1, (s["cc"], s["name"], s["link"] in self.fav, active, s["ms"]))
            self.list.addItem(item)
        self.list.verticalScrollBar().setValue(at)

    def find(self, item):
        return next((s for s in self.servers if s["link"] == item.data(Qt.UserRole)), None)

    def pressed(self, item):
        s = self.find(item)
        if s and QApplication.mouseButtons() & Qt.LeftButton and not (self.cur and self.cur["link"] == s["link"]):
            self.connect_to(s); QTimer.singleShot(0, self.fill)

    def menu(self, point):
        item = self.list.itemAt(point)
        if not item: return
        s = self.find(item); m = QMenu(self)
        m.addAction("Favorite", lambda: (self.fav.symmetric_difference_update([s["link"]]), self.save(), self.fill()))
        m.addAction("Copy link", lambda: QApplication.clipboard().setText(renamed(s)))
        m.exec(self.list.mapToGlobal(point))

    def refresh(self, then=None):
        if self.testing: return
        self.info.setText("Updating servers…")
        def work():
            try:
                raw = urllib.request.urlopen(SUB, timeout=20).read().decode()
                if "://" not in raw: raw = b64("".join(raw.split()))
                new = load(raw.split())
                if not new: raise ValueError("no servers found")
                def apply():
                    old = {x["link"]: x["ms"] for x in self.servers}
                    for x in new: x["ms"] = old.get(x["link"])
                    self.servers = new; self.save(); self.fill(); self.info.setText(f"{len(new)} servers loaded")
                    if then: then()
                self.bus.done.emit(apply)
            except Exception as e:
                msg = f"Update failed: {e}"
                self.bus.done.emit(lambda: (self.info.setText(msg), then and self.servers and then()))
        threading.Thread(target=work, daemon=True).start()

    def opener(self, port):
        proxy = f"http://127.0.0.1:{port}"
        return urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))

    def ping(self):
        if self.testing:
            self.stop.set()
            for proc in list(self.testers): proc.kill()
            return
        exe = ASSETS / "sing-box.exe"
        if not exe.exists(): return self.info.setText("sing-box.exe not found")
        o, lock = dict(self.o), threading.Lock()
        rank = {link: i for i, link in enumerate(self.good)}
        todo = sorted(self.servers, key=lambda s: rank.get(s["link"], len(rank)))
        for s in todo: s["ms"] = None
        self.testing, self.done, self.ok, self.total = True, 0, 0, len(todo)
        self.stop.clear()
        def result(s, ms):
            if self.stop.is_set(): return
            with lock:
                s["ms"] = ms; self.done += 1; self.ok += bool(ms)
                if o["limit"] and self.ok >= o["limit"]: self.stop.set()
        def alive(s):
            if self.stop.is_set(): return False
            if not o["tcp"] or s["ob"]["type"] == "hysteria2" or (self.proc and o["mode"] == "vpn"): return True
            try: socket.create_connection((s["ob"]["server"], s["ob"]["server_port"]), o["tcpwait"]).close(); return True
            except OSError: result(s, 0); return False
        def check(job):
            s, port = job
            if self.stop.is_set(): return
            try:
                t = time.time(); self.opener(port).open(o["test"], timeout=o["timeout"]).read(64)
                result(s, max(1, int((time.time()-t)*1000)))
            except Exception: result(s, 0)
        def core(batch, path):
            if not batch or self.stop.is_set(): return
            socks = [socket.socket() for _ in batch]
            for x in socks: x.bind(("127.0.0.1", 0))
            ports = [x.getsockname()[1] for x in socks]
            for x in socks: x.close()
            n = range(len(batch))
            path.write_text(json.dumps(dict(log={"disabled": True},
                dns={"servers": [resolver(o)]},
                inbounds=[dict(type="mixed", tag=f"i{i}", listen="127.0.0.1", listen_port=ports[i]) for i in n],
                outbounds=[dict(tune(batch[i]["ob"], o), tag=f"o{i}") for i in n],
                route=dict(rules=[dict(inbound=f"i{i}", outbound=f"o{i}") for i in n],
                           auto_detect_interface=True, default_domain_resolver="local"))), "utf-8")
            proc = subprocess.Popen([str(exe), "run", "-c", str(path)], creationflags=0x08000000)
            self.testers.add(proc); ready = False
            for _ in range(60):
                if proc.poll() is not None: break
                try: socket.create_connection(("127.0.0.1", ports[-1]), .2).close(); ready = True; break
                except OSError: time.sleep(.05)
            if ready:
                with ThreadPoolExecutor(o["workers"]) as ex: list(ex.map(check, zip(batch, ports)))
            proc.kill(); proc.wait(); self.testers.discard(proc)
            if not ready:
                if len(batch) == 1: result(batch[0], 0)
                else: core(batch[:len(batch)//2], path); core(batch[len(batch)//2:], path)
        first = 20 if rank else 60
        chunks = [todo[:first]] + [todo[i:i+60] for i in range(first, len(todo), 60)]
        def group(i):
            if self.stop.is_set(): return
            batch = chunks[i]
            if i or not rank:
                with ThreadPoolExecutor(60) as ex: ok = list(ex.map(alive, batch))
                batch = [s for s, a in zip(batch, ok) if a]
            path = BASE / f"test{i}.json"
            core(batch, path); path.unlink(missing_ok=True)
        def work():
            try:
                with ThreadPoolExecutor(o["cores"]) as ex: list(ex.map(group, range(len(chunks))))
            finally: self.bus.done.emit(self.finished)
        threading.Thread(target=work, daemon=True).start()

    def finished(self):
        self.testing, self.tested_at = False, time.time(); self.fill()
        self.info.setText(f"{self.ok} " + T("working servers"))
        good = [s for s in self.servers if s["ms"]]
        if good: self.good = [s["link"] for s in sorted(good, key=lambda s: s["ms"])]
        elif self.want: self.want = False; self.info.setText("No working server found")
        self.save()
        if self.update_after:
            self.update_after = False
            links = {s["link"] for s in self.servers}
            self.refresh(None if good else lambda: links != {s["link"] for s in self.servers} and self.ping())
        if self.o["best"] and good:
            s = min(good, key=lambda s: s["ms"])
            if not self.cur or s["link"] != self.cur["link"]: self.connect_to(s)

    def tick(self):
        self.ring.progress = self.done / max(self.total, 1) if self.testing else None
        self.ring.on = self.online
        good = [x["ms"] for x in self.servers if x["ms"]]
        text, color = (("CONNECTED", GREEN) if self.online else ("CONNECTING", "#FF9500") if self.proc or self.want
                       else ("TESTING", BLUE) if self.testing else ("DISCONNECTED", GRAY))
        self.state.setText("●  " + T(text) + (f"  {int(self.done*100/max(self.total, 1))}%" if self.testing else ""))
        self.ring.count = len(good) if self.testing or not self.proc else 0
        self.country.setVisible(bool(self.cur))
        if self.cur: self.country.setPixmap(flag(self.cur["cc"], 44))
        self.state.setStyleSheet(f"background:white;color:{color};border-radius:12px;padding:6px 16px;font-size:12px;font-weight:bold")
        for label, value in zip(self.stats, (len(self.servers), len(good), f"{min(good)} ms" if good else "–")):
            label.setText(str(value))
        self.test_btn.setText(T("Stop") if self.testing else T("Ping test"))
        self.bar.setVisible(self.testing)
        if self.testing:
            self.bar.setMaximum(self.total); self.bar.setValue(self.done); self.fill()
            self.info.setText(f"Testing {self.done}/{self.total}  •  {self.ok} working")
            good = sorted((x for x in self.servers if x["ms"]), key=lambda x: x["ms"])
            if good: self.good = [x["link"] for x in good]
            if good and self.want: self.want = False; self.connect_to(good[0])
        elif self.o["every"] and time.time() - self.tested_at > self.o["every"] * 60:
            self.ping()
        if self.proc and self.proc.poll() is not None:
            self.disconnect(); self.info.setText("Core stopped, see the log")
        elif self.online:
            self.status.setText(f'{self.cur["name"]}  •  ' + time.strftime("%H:%M:%S", time.gmtime(time.time()-self.since)))

    def toggle(self):
        if self.proc: return self.disconnect()
        if self.want:
            self.want = False; return self.info.setText("Cancelled")
        good = [s for s in self.servers if s["ms"]]
        if good: return self.connect_to(min(good, key=lambda s: s["ms"]))
        self.want = True; self.info.setText(T("Finding a working server…"))
        if not self.testing:
            if self.servers: self.ping()
            else: self.refresh(self.ping)

    def connect_to(self, s):
        self.disconnect()
        exe = ASSETS / "sing-box.exe"
        if not exe.exists(): return self.info.setText("sing-box.exe not found")
        CONF.write_text(json.dumps(config(s, self.o)), "utf-8")
        self.proc = subprocess.Popen([str(exe), "run", "-c", str(CONF), "-D", str(BASE)], creationflags=0x08000000)
        self.cur, self.since, self.o["last"] = s, time.time(), s["link"]; self.save()
        self.status.setText("…"); self.over.start()
        o = dict(self.o)
        def check():
            time.sleep(1.5)
            try:
                t = time.time(); self.opener(o["port"]).open(o["test"], timeout=10)
                ok, msg = True, T("Connected") + f"  •  {int((time.time()-t)*1000)} ms"
            except Exception:
                ok, msg = False, T("No response, try another server")
            def apply():
                if self.cur is s:
                    self.online = ok; self.info.setText(msg); self.status.setText(s["name"]); self.over.finish(ok)
            self.bus.done.emit(apply)
        threading.Thread(target=check, daemon=True).start()

    def disconnect(self):
        if self.proc: self.proc.terminate(); self.proc.wait(5)
        self.proc, self.cur, self.online = None, None, False
        self.over.hide()
        self.status.setText(T("Not connected")); self.info.setText(T("Tap the button to connect"))

    def log(self):
        f = BASE / "core.log"
        d = QDialog(self); d.resize(600, 450); box = QPlainTextEdit(readOnly=True)
        box.setPlainText(f.read_text("utf-8", "ignore")[-20000:] if f.exists() else "No log yet")
        QVBoxLayout(d).addWidget(box); d.exec()

    def closeEvent(self, e):
        if not self.quitting:
            e.ignore(); return self.showMinimized()
        self.save(); self.stop.set()
        for proc in list(self.testers): proc.kill()
        self.disconnect(); e.accept()

if __name__ == "__main__":
    if os.name == "nt" and not ctypes.windll.shell32.IsUserAnAdmin():
        args = sys.argv[1:] if getattr(sys, "frozen", False) else [str(Path(sys.argv[0]).resolve())] + sys.argv[1:]
        ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, subprocess.list2cmdline(args), str(BASE), 1)
        sys.exit()
    app = QApplication(sys.argv)
    fid = QFontDatabase.addApplicationFont(str(ASSETS / "font.ttf"))
    if fid >= 0: app.setFont(QFont(QFontDatabase.applicationFontFamilies(fid)[0], 10))
    app.setWindowIcon(QIcon(str(ASSETS / "logo.png"))); app.setStyleSheet(STYLE)
    if os.name == "nt": ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("parvaz.vpn")
    win = App(); win.show()
    app.commitDataRequest.connect(lambda _: setattr(win, "quitting", True)); sys.exit(app.exec())
