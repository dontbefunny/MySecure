"""Koruma Merkezi: açık kaynak güvenlik araçlarını tek yerden izler.

MySecure bu araçların işini yeniden yapmaz; kurulu olup olmadıklarını, çalışıp
çalışmadıklarını, ayarlarının zayıflatılıp zayıflatılmadığını kontrol eder ve
verilerini (ör. LuLu kuralları) kendi şüphe puanlamasıyla birlikte gösterir.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import os
import plistlib
import re

from .nskeyed import unarchive
from .util import run, sign_info, which

OS_DIR = "/Library/Objective-See"

TOOLS = [
    {
        "key": "lulu", "name": "LuLu", "by": "Objective-See", "license": "GPL-3.0", "tier": "önerilen",
        "role": "Giden bağlantı güvenlik duvarı: bir program internete ilk kez bağlanırken size sorar.",
        "install": "brew install --cask lulu", "repo": "https://github.com/objective-see/LuLu",
        "apps": ["/Applications/LuLu.app"], "procs": ["LuLu", "com.objective-see.lulu.extension"],
    },
    {
        "key": "blockblock", "name": "BlockBlock", "by": "Objective-See", "license": "GPL-3.0", "tier": "önerilen",
        "role": "Kalıcılık izleme: bir program açılışta çalışmak üzere kendini kaydederken anında uyarır.",
        "install": "brew install --cask blockblock", "repo": "https://github.com/objective-see/BlockBlock",
        "apps": ["/Applications/BlockBlock Helper.app", f"{OS_DIR}/BlockBlock/BlockBlock.app"], "procs": ["BlockBlock"],
    },
    {
        "key": "oversight", "name": "OverSight", "by": "Objective-See", "license": "GPL-3.0", "tier": "önerilen",
        "role": "Kamera ve mikrofon: bir program kamerayı veya mikrofonu açtığında hangi program olduğunu söyler.",
        "install": "brew install --cask oversight", "repo": "https://github.com/objective-see/OverSight",
        "apps": ["/Applications/OverSight.app"], "procs": ["OverSight"],
    },
    {
        "key": "clamav", "name": "ClamAV", "by": "Cisco Talos", "license": "GPL-2.0", "tier": "çekirdek",
        "role": "Virüs imza taraması (MySecure'un Zararlı Yazılım taraması kullanır).",
        "install": "brew install clamav && freshclam", "repo": "https://github.com/Cisco-Talos/clamav",
        "bins": ["clamscan"],
    },
    {
        "key": "yara", "name": "YARA", "by": "VirusTotal", "license": "BSD-3", "tier": "çekirdek",
        "role": "Apple XProtect kurallarıyla desen taraması (MySecure kullanır).",
        "install": "brew install yara", "repo": "https://github.com/VirusTotal/yara",
        "bins": ["yara"],
    },
    {
        "key": "pearcleaner", "name": "Pearcleaner", "by": "alienator88", "license": "Apache-2.0", "tier": "bakım",
        "role": "Uygulama kaldırıcı: bir uygulamayı tüm destek dosyaları, önbellekleri ve ayarlarıyla eksiksiz siler.",
        "install": "brew install --cask pearcleaner", "repo": "https://github.com/alienator88/Pearcleaner",
        "apps": ["/Applications/Pearcleaner.app"], "procs": [],
    },
    {
        "key": "mas", "name": "mas", "by": "mas-cli", "license": "MIT", "tier": "bakım",
        "role": "Mac App Store uygulamalarının güncellemelerini kontrol eder (MySecure Güncellemeler sayfası kullanır).",
        "install": "brew install mas", "repo": "https://github.com/mas-cli/mas",
        "bins": ["mas"],
    },
    {
        "key": "stats", "name": "Stats", "by": "exelban", "license": "MIT", "tier": "bakım",
        "role": "Menü çubuğunda işlemci, bellek, disk, ağ ve sıcaklık izleme.",
        "install": "brew install --cask stats", "repo": "https://github.com/exelban/stats",
        "apps": ["/Applications/Stats.app"], "procs": ["Stats"], "optional_running": True,
    },
    {
        "key": "grandperspective", "name": "GrandPerspective", "by": "Erwin Bonsma", "license": "GPL-2.0", "tier": "bakım",
        "role": "Disk haritası: diskinizi neyin doldurduğunu görsel olarak gösterir.",
        "install": "brew install --cask grandperspective", "repo": "https://sourceforge.net/projects/grandperspectiv/",
        "apps": ["/Applications/GrandPerspective.app"], "procs": [],
    },
    {
        "key": "lynis", "name": "Lynis", "by": "CISOfy", "license": "GPL-3.0", "tier": "bakım",
        "role": "Sistem sağlamlaştırma denetimi: güvenlik ayarlarını yüzlerce kurala göre kontrol eder ve öneri verir.",
        "install": "brew install lynis", "repo": "https://github.com/CISOfy/lynis",
        "bins": ["lynis"],
    },
    {
        "key": "dnsmonitor", "name": "DNSMonitor", "by": "Objective-See", "license": "GPL-3.0", "tier": "isteğe bağlı",
        "role": "Hangi programın hangi alan adlarını sorguladığını kaydeder (gizli bağlantıları ortaya çıkarır).",
        "install": "brew install --cask dnsmonitor", "repo": "https://github.com/objective-see/DNSMonitor",
        "apps": ["/Applications/DNSMonitor.app"], "procs": ["DNSMonitor"],
    },
    {
        "key": "knockknock", "name": "KnockKnock", "by": "Objective-See", "license": "GPL-3.0", "tier": "isteğe bağlı",
        "role": "Kalıcı yazılımları derinlemesine listeler; MySecure'un Başlangıç Öğeleri kontrolüne ikinci görüş.",
        "install": "brew install --cask knockknock", "repo": "https://github.com/objective-see/KnockKnock",
        "apps": ["/Applications/KnockKnock.app"], "procs": [],
    },
    {
        "key": "ransomwhere", "name": "RansomWhere", "by": "Objective-See", "license": "GPL-3.0", "tier": "isteğe bağlı",
        "role": "Fidye yazılımı koruması: tanınmayan bir program dosyalarınızı hızla şifrelemeye başlarsa durdurur ve size sorar.",
        "install": "brew install --cask ransomwhere", "repo": "https://github.com/objective-see/RansomWhere",
        "apps": [f"{OS_DIR}/RansomWhere", "/Library/LaunchDaemons/com.objective-see.ransomwhere.plist"], "procs": ["RansomWhere"],
    },
    {
        "key": "whatsyoursign", "name": "WhatsYourSign", "by": "Objective-See", "license": "GPL-3.0", "tier": "isteğe bağlı",
        "role": "Finder'da sağ tık › Signing Info: bir dosyayı açmadan önce imzasını ve kimin yaptığını gösterir.",
        "install": "brew install --cask whatsyoursign", "repo": "https://github.com/objective-see/WhatsYourSign",
        "apps": ["/Applications/WhatsYourSign.app"], "procs": [],
    },
    {
        "key": "santa", "name": "Santa", "by": "North Pole Security (Google'dan devam)", "license": "Apache-2.0", "tier": "isteğe bağlı",
        "role": "İleri düzey: hangi programların çalışabileceğini denetler. Varsayılan izleme modunda engellemez, yalnızca kaydeder.",
        "install": "brew install --cask santa", "repo": "https://github.com/northpolesec/santa",
        "apps": ["/Applications/Santa.app"], "procs": ["santad", "com.northpolesec.santa.daemon"], "optional_running": True,
    },
    {
        "key": "latest", "name": "Latest", "by": "Max Langer", "license": "GPL-3.0", "tier": "bakım",
        "role": "App Store ve Homebrew dışında kurduğunuz uygulamaların (ör. web'den indirilenler) güncellemelerini bulur.",
        "install": "brew install --cask latest", "repo": "https://github.com/mangerlahn/Latest",
        "apps": ["/Applications/Latest.app"], "procs": [],
    },
    {
        "key": "czkawka", "name": "Czkawka", "by": "qarmin", "license": "MIT", "tier": "bakım",
        "role": "Kopya dosyaları, benzer fotoğrafları, boş klasörleri ve bozuk dosyaları bulur; silme kararı sizindir. Arayüz için: krokiet.",
        "install": "brew install czkawka", "repo": "https://github.com/qarmin/czkawka",
        "bins": ["czkawka_cli"],
    },
    {
        "key": "keepassxc", "name": "KeePassXC", "by": "KeePassXC Team", "license": "GPL-3.0", "tier": "veri koruma",
        "role": "Çevrimdışı parola yöneticisi: parolalarınızı bu Mac'te, şifreli bir dosyada saklar; buluta göndermez.",
        "install": "brew install --cask keepassxc", "repo": "https://github.com/keepassxreboot/keepassxc",
        "apps": ["/Applications/KeePassXC.app"], "procs": [],
    },
    {
        "key": "cryptomator", "name": "Cryptomator", "by": "Skymatic", "license": "GPL-3.0", "tier": "veri koruma",
        "role": "Bulut klasörlerinizi (iCloud, Dropbox, Google Drive) yüklemeden önce bu Mac'te şifreler.",
        "install": "brew install --cask cryptomator", "repo": "https://github.com/cryptomator/cryptomator",
        "apps": ["/Applications/Cryptomator.app"], "procs": [],
    },
    {
        "key": "vorta", "name": "Vorta", "by": "BorgBase", "license": "GPL-3.0", "tier": "veri koruma",
        "role": "Şifreli ve sürümlü yedekleme (BorgBackup arayüzü): dosya kaybına ve fidye yazılımına karşı ikinci güvence.",
        "install": "brew install --cask vorta", "repo": "https://github.com/borgbase/vorta",
        "apps": ["/Applications/Vorta.app"], "procs": [],
    },
    {
        "key": "secretive", "name": "Secretive", "by": "Max Goedjen", "license": "MIT", "tier": "veri koruma",
        "role": "Geliştiriciler için: SSH anahtarlarını Mac'in Secure Enclave çipinde saklar; anahtar kopyalanıp çalınamaz.",
        "install": "brew install --cask secretive", "repo": "https://github.com/maxgoedjen/secretive",
        "apps": ["/Applications/Secretive.app"], "procs": [],
    },
]


def _version(app: str) -> str | None:
    try:
        with open(os.path.join(app, "Contents/Info.plist"), "rb") as fh:
            return plistlib.load(fh).get("CFBundleShortVersionString")
    except Exception:
        return None


def _prefs(tool: str) -> dict:
    try:
        with open(f"{OS_DIR}/{tool}/preferences.plist", "rb") as fh:
            return plistlib.load(fh)
    except Exception:
        return {}


def tool_status() -> list[dict]:
    rc, ps_out, _ = run(["ps", "-axo", "comm="], timeout=10)
    rc, ext, _ = run(["systemextensionsctl", "list"], timeout=10)
    out = []
    for t in TOOLS:
        s = {k: t[k] for k in ("key", "name", "by", "license", "tier", "role", "install", "repo")}
        issues: list[tuple[str, str]] = []  # (seviye, mesaj)
        if "bins" in t:
            path = next((which(b) for b in t["bins"] if which(b)), None)
            s["installed"] = bool(path)
            s["running"] = None  # komut satırı aracı; sürekli çalışmaz
            s["path"] = path
            if path:
                rc, v, _ = run([path, "--version"], timeout=10)
                s["version"] = (v.strip().splitlines() or [""])[0][:60]
                if t["key"] == "clamav":
                    m = re.search(r"/(\d+)/(.+)$", v.strip())
                    if m:
                        from datetime import datetime
                        try:
                            age = (datetime.now() - datetime.strptime(m.group(2).strip(), "%a %b %d %H:%M:%S %Y")).days
                            s["version"] = f"imzalar {age} gün önce"
                            if age > 7:
                                issues.append(("medium", f"Virüs imzaları {age} günlük; güncelleyin (freshclam)."))
                        except ValueError:
                            pass
        else:
            app = next((a for a in t["apps"] if os.path.exists(a)), None)
            s["installed"] = bool(app)
            s["path"] = app
            s["version"] = _version(app) if app else None
            s["running"] = any(p in ps_out for p in t["procs"]) if t["procs"] else None

        # Araca özel sağlık kontrolleri
        if t["key"] == "lulu" and s["installed"]:
            ext_lines = [l for l in ext.splitlines() if "lulu" in l.lower()]
            if not any("activated enabled" in l for l in ext_lines):
                issues.append(("high", "Ağ uzantısı onaylanmamış; trafik filtrelenmiyor."))
                s["running"] = False
            p = _prefs("LuLu")
            if p.get("disabled"):
                issues.append(("high", "LuLu ayarlardan devre dışı bırakılmış."))
            if p.get("passiveMode"):
                issues.append(("medium", "Pasif modda: yeni bağlantılar size sorulmadan " + ("engelleniyor." if p.get("passiveModeAction") else "izinli.")))
            if p.get("blockMode"):
                issues.append(("info", "Engelleme modu açık: kural dışındaki tüm bağlantılar engelleniyor."))
        if t["key"] == "blockblock" and s["installed"]:
            p = _prefs("BlockBlock")
            if p.get("disabled"):
                issues.append(("high", "BlockBlock ayarlardan devre dışı bırakılmış."))
            if p.get("passiveMode"):
                issues.append(("medium", "Pasif modda: uyarı göstermeden yalnızca kaydediyor."))
            if p and not p.get("gotFullDiskAccess"):
                issues.append(("medium", "Tam Disk Erişimi yok; bazı kalıcılık konumlarını izleyemiyor. "
                                          "System Settings › Privacy & Security › Full Disk Access › BlockBlock'u açın."))
        if t["key"] == "oversight" and s["installed"]:
            try:
                with open(os.path.expanduser("~/Library/Preferences/com.objective-see.oversight.plist"), "rb") as fh:
                    op = plistlib.load(fh)
            except Exception:
                op = {}
            if op and not op.get("startAtLogin"):
                issues.append(("medium", "Girişte başlamıyor; Mac yeniden açılınca kamera/mikrofon izlenmez. "
                                          "Menü çubuğundaki OverSight simgesi › Preferences › 'Start at Login'i işaretleyin."))
        if t.get("optional_running") and s["running"] is False:
            s["running"] = None  # açık olması şart değil
        if s["installed"] and s["running"] is False and not any(l == "high" for l, _ in issues):
            issues.append(("medium", f"{t['name']} kurulu ama çalışmıyor. Siz kapatmadıysanız bir program durdurmuş olabilir."))
        s["issues"] = [{"level": l, "text": m} for l, m in issues]
        if not s["installed"]:
            s["state"] = "missing"
        elif any(l in ("high", "medium") for l, _ in issues):
            s["state"] = "warn"
        else:
            s["state"] = "ok"
        out.append(s)
    return out


# ------------------------------------------------------------------ LuLu kuralları
RULE_TYPES = {0: "Apple (varsayılan)", 1: "Apple", 2: "Kurulu uygulama (otomatik)", 3: "Sizin kararınız", 4: "Sizin kararınız"}


def lulu_rules() -> list[dict]:
    try:
        data = open(f"{OS_DIR}/LuLu/rules.plist", "rb").read()
        root = unarchive(data)
    except Exception:
        return []
    out = []
    for key, entry in (root or {}).items():
        for r in (entry or {}).get("rules") or []:
            path = r.get("path") or ""
            exe = path
            if path.endswith(".app"):
                # paketin ana çalıştırılabilir dosyası
                try:
                    with open(os.path.join(path, "Contents/Info.plist"), "rb") as fh:
                        exe = os.path.join(path, "Contents/MacOS", plistlib.load(fh).get("CFBundleExecutable", ""))
                except Exception:
                    pass
            si = sign_info(exe) if exe and os.path.exists(exe) else {"signed": False, "apple": False}
            allow = r.get("action") == 1
            level = 1 if si.get("apple") else 2
            note = ""
            if not os.path.exists(exe or "/nonexistent"):
                level, note = (3 if allow else 2), "dosya artık yok"
            elif not si.get("signed"):
                level, note = (4 if allow else 2), "imzasız programa izin verilmiş" if allow else "imzasız (engelli)"
            elif si.get("adhoc"):
                level, note = (3 if allow else 2), "ad-hoc imzalı"
            out.append({
                "name": r.get("name") or os.path.basename(path),
                "path": path,
                "allow": allow,
                "type": RULE_TYPES.get(r.get("type"), f"tür {r.get('type')}"),
                "endpoint": f"{r.get('endpointAddr') or '*'}:{r.get('endpointPort') or '*'}",
                "signer": (r.get("csInfo") or {}).get("signatureAuthorities", [None])[0] if r.get("csInfo") else None,
                "level": level,
                "note": note,
                "temporary": bool(r.get("expiration") or r.get("pid")),
            })
    out.sort(key=lambda x: (-x["level"], not x["allow"], x["name"].lower()))
    return out


# ------------------------------------------------------------------ klavye dinleyicileri (keylogger kontrolü)
class _TapInfo(ctypes.Structure):
    _fields_ = [("eventTapID", ctypes.c_uint32), ("tapPoint", ctypes.c_uint32), ("options", ctypes.c_uint32),
                ("eventsOfInterest", ctypes.c_uint64), ("tappingProcess", ctypes.c_int32),
                ("processBeingTapped", ctypes.c_int32), ("enabled", ctypes.c_bool),
                ("minUsecLatency", ctypes.c_float), ("avgUsecLatency", ctypes.c_float), ("maxUsecLatency", ctypes.c_float)]


KEY_MASK = (1 << 10) | (1 << 11)  # kCGEventKeyDown | kCGEventKeyUp


def keyboard_taps() -> list[dict]:
    """Klavye olaylarını dinleyen programlar (ReiKey'in yaptığı kontrolün küçük bir uyarlaması)."""
    from .procmon import pid_path
    try:
        cg = ctypes.CDLL(ctypes.util.find_library("CoreGraphics"))
        n = ctypes.c_uint32(0)
        cg.CGGetEventTapList(0, None, ctypes.byref(n))
        arr = (_TapInfo * max(n.value, 1))()
        cg.CGGetEventTapList(n, arr, ctypes.byref(n))
    except Exception:
        return []
    seen: dict[str, dict] = {}
    for t in arr[: n.value]:
        if not t.eventsOfInterest & KEY_MASK:
            continue
        path = pid_path(t.tappingProcess) or f"pid {t.tappingProcess}"
        e = seen.setdefault(path, {"path": path, "name": os.path.basename(path), "pid": t.tappingProcess,
                                   "enabled": False, "modify": False, "target": t.processBeingTapped})
        e["enabled"] |= bool(t.enabled)
        e["modify"] |= t.options == 0  # 0 = olayları değiştirebilir, 1 = yalnızca dinler
    out = []
    for e in seen.values():
        p = e["path"]
        si = sign_info(p) if p.startswith("/") and not p.startswith(("/System/", "/usr/")) else {"apple": True, "signed": True}
        if p.startswith(("/System/", "/usr/")) or si.get("apple"):
            level, note = 1, "Apple sistem servisi"
        elif not si.get("signed"):
            level, note = 5, "İMZASIZ bir program tuşlarınızı dinliyor"
        elif si.get("adhoc"):
            level, note = 4, "geliştirici kimliği olmayan bir program tuşlarınızı dinliyor"
        else:
            level, note = 2, f"imzalı: {si.get('authority')}"
        if not e["enabled"] and level > 1:
            level = max(1, level - 1)
            note += " (şu an pasif)"
        e.update(level=level, note=note)
        out.append(e)
    out.sort(key=lambda x: -x["level"])
    return out


def overview() -> dict:
    tools = tool_status()
    return {
        "tools": tools,
        "lulu_rules": lulu_rules() if any(t["key"] == "lulu" and t["installed"] for t in tools) else [],
        "keytaps": keyboard_taps(),
    }


# --------------------------------------------------------------------------- #
# MySecure'un ve bağlı araçların Mac'ten aldığı güç
# --------------------------------------------------------------------------- #
_disk_fp: dict = {"time": 0.0, "data": {}}


def _observer_conf() -> dict:
    for f in ("observer.json", "crophelper.json"):
        try:
            import json
            return json.load(open(os.path.expanduser(f"~/.mysecure/{f}")))
        except Exception:
            continue
    return {}


def _bundle_path() -> str:
    p = os.path.abspath(__file__)
    i = p.find(".app/")
    return p[: i + 4] if i > 0 else os.path.dirname(os.path.dirname(p))


def _components() -> list[dict]:
    """Her bileşen: ad, işlem yolu eşleşmeleri, diskteki konumları."""
    home = os.path.expanduser("~")
    obs = _observer_conf()
    obs_app = obs.get("app") or ("/".join(obs["path"].split("/")[:-3]) if obs.get("path") else "")
    if obs and not obs.get("data_dir") and obs_app.endswith("/Crop Helper.app"):
        obs["data_dir"] = f"{home}/Library/Application Support/CropHelper"
    brew = "/opt/homebrew" if os.path.isdir("/opt/homebrew") else "/usr/local"
    return [
        {"key": "mysecure", "name": "MySecure", "role": "Uygulama + tarama motoru",
         "match": ["/MySecure.app/"], "disk": [f"{home}/.mysecure", _bundle_path()], "tree": True},
        {"key": "observer", "name": (obs.get("name") or (os.path.basename(obs_app)[:-4] if obs_app else "Gizli gözlemci")) + " (gözlemci)", "role": "30 dakikada bir kısa süre çalışır",
         "match": [obs_app + "/"] if obs_app else [], "disk": [p for p in (obs_app, obs.get("data_dir", "")) if p]},
        {"key": "lulu", "name": "LuLu", "role": "Güvenlik duvarı (uygulama + ağ uzantısı)",
         "match": ["/LuLu.app/", "com.objective-see.lulu.extension"], "disk": ["/Applications/LuLu.app"]},
        {"key": "blockblock", "name": "BlockBlock", "role": "Kalıcılık izleyici",
         "match": ["/BlockBlock.app/", "/BlockBlock Helper.app/"], "disk": ["/Library/Objective-See/BlockBlock", "/Applications/BlockBlock Helper.app"]},
        {"key": "oversight", "name": "OverSight", "role": "Kamera / mikrofon izleyici",
         "match": ["/OverSight.app/"], "disk": ["/Applications/OverSight.app"]},
        {"key": "clamav", "name": "ClamAV", "role": "Virüs imzaları (yalnızca tarama sırasında çalışır)",
         "match": ["/clamscan", "/clamd", "/freshclam"], "disk": [f"{brew}/var/lib/clamav"]},
        {"key": "stats", "name": "Stats", "role": "Menü çubuğu sistem göstergesi",
         "match": ["/Stats.app/"], "disk": ["/Applications/Stats.app"]},
    ]


def _disk_sizes(comps: list[dict]) -> dict:
    import time
    if time.time() - _disk_fp["time"] < 600 and _disk_fp["data"]:
        return _disk_fp["data"]
    from .util import du_bytes
    data = {c["key"]: sum(du_bytes(p, timeout=60) for p in c["disk"] if os.path.exists(p)) for c in comps}
    _disk_fp.update(time=time.time(), data=data)
    return data


def footprint() -> dict:
    """MySecure ve bağlı araçların şu anki işlemci, bellek ve disk kullanımı."""
    comps = _components()
    rc, out, _ = run(["ps", "-axo", "pid=,ppid=,pcpu=,rss=,comm="], timeout=10)
    procs = []
    for line in out.splitlines():
        parts = line.split(None, 4)
        if len(parts) == 5:
            try:
                procs.append((int(parts[0]), int(parts[1]), float(parts[2]), int(parts[3]) * 1024, parts[4]))
            except ValueError:
                pass
    kids: dict[int, list[int]] = {}
    for pid, ppid, *_ in procs:
        kids.setdefault(ppid, []).append(pid)
    by_pid = {p[0]: p for p in procs}
    ncpu = os.cpu_count() or 1
    rc, mem, _ = run(["sysctl", "-n", "hw.memsize"], timeout=5)
    mem_total = int(mem.strip() or 0)
    sys_cpu = sum(p[2] for p in procs) / ncpu
    disk = _disk_sizes(comps)
    rows = []
    for c in comps:
        pids = {p[0] for p in procs if any(m and m in p[4] for m in c["match"])}
        if c.get("tree"):  # tarama motoru ve onun başlattığı clamscan/yara/du gibi alt işlemler
            stack = list(pids)
            while stack:
                for k in kids.get(stack.pop(), []):
                    if k not in pids:
                        pids.add(k)
                        stack.append(k)
        cpu = sum(by_pid[p][2] for p in pids) / ncpu
        rss = sum(by_pid[p][3] for p in pids)
        installed = any(os.path.exists(p) for p in c["disk"])
        if not installed and not pids:
            continue
        rows.append({"key": c["key"], "name": c["name"], "role": c["role"], "running": bool(pids), "procs": len(pids),
                     "cpu": round(cpu, 2), "ram": rss, "disk": disk.get(c["key"], 0)})
    tot = {"cpu": round(sum(r["cpu"] for r in rows), 2), "ram": sum(r["ram"] for r in rows), "disk": sum(r["disk"] for r in rows)}
    st = os.statvfs("/")
    return {"rows": rows, "total": tot, "ncpu": ncpu, "mem_total": mem_total, "sys_cpu": round(sys_cpu, 1),
            "disk_total": st.f_blocks * st.f_frsize,
            "note": "İşlemci yüzdesi Mac'in tüm çekirdeklerine göredir. MySecure penceresini çizen macOS WebKit işlemi bu tabloya dahil değildir (genelde 50-150 MB)."}
