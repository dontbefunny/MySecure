"""MySecure tarama motoru.

Her modül bir Finding listesi üretir. Hiçbir modül kendi başına bir şey silmez;
yalnızca raporlar. Eylemler (çöpe taşıma, karantina) server.py üzerinden,
kullanıcı onayıyla yapılır.
"""
from __future__ import annotations

import glob
import json
import os
import plistlib
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable

from . import deepcheck
from .util import HOME, du_bytes, fingerprint, human, run, short, sign_info, which

SEVERITY_WEIGHT = {"critical": 25, "high": 12, "medium": 5, "low": 1, "info": 0}

XPROTECT_DIR = "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Resources"

# Bilinen adware / PUP aile adları (LaunchAgent label veya dosya adında geçerse)
KNOWN_BAD = [
    r"com\.pcv\.", r"genieo", r"vsearch", r"conduit", r"spigot", r"mughthesec", r"installmac",
    r"crossrider", r"myshopcoupon", r"shlayer", r"bundlore", r"pirrit", r"adload", r"searchmine",
    r"mackeeper", r"zeobit", r"advancedmaccleaner", r"macupdater\.helper", r"searchbaron",
    r"com\.adobe\.flash\.?player\.update(r)?\.agent", r"chumsearch", r"safefinder", r"operatorm",
    r"com\.mcp\.", r"com\.avsoft", r"com\.qwant\.helper", r"installcore", r"bnodlero",
]
KNOWN_BAD_RE = re.compile("|".join(KNOWN_BAD), re.I)

SUSPICIOUS_DIR_RE = re.compile(
    r"^(/tmp/|/private/tmp/|/var/tmp/|/private/var/tmp/|/Users/Shared/|/Library/Caches/)|/Downloads/|/\.Trash/"
)
HIDDEN_COMPONENT_RE = re.compile(r"/\.[^/]+/")
DEV_PATH_RE = re.compile(
    r"^(/opt/homebrew/|/usr/local/|/opt/local/)|/\.(nvm|cargo|rustup|pyenv|rbenv|asdf|bun|deno|volta|local|vscode|cursor|docker|orbstack|npm|conda|sdkman|gradle|m2|ollama)/|/(miniconda3|anaconda3|miniforge3|go|Library/Python)/"
)
DANGEROUS_SHELL_RE = re.compile(
    r"(curl|wget)[^\n|;]*\|\s*(ba|z)?sh|base64\s+(-d|--decode|-D)|eval\s*\$\(\s*(curl|wget)|\bnc\b.*-e\s|/dev/tcp/|python[0-9.]*\s+-c\s+['\"].*(socket|urllib|exec)|osascript\s+-e.*(do shell script|password)",
    re.I,
)
INTERPRETERS = {"sh", "bash", "zsh", "dash", "python", "python3", "perl", "ruby", "node", "osascript", "env"}


@dataclass
class Finding:
    module: str
    severity: str  # critical | high | medium | low | info
    title: str
    detail: str = ""
    path: str | None = None
    size: int | None = None
    actions: list[str] = field(default_factory=list)  # reveal | trash | quarantine | disable_agent | clean_trash | freshclam
    advice: str = ""
    id: str = ""
    paths: list[str] = field(default_factory=list)  # birden çok dosyayı kapsayan bulgular için
    source: str = ""  # bulguyu hangi tarama katmanı buldu (deepcheck.method_info id'leri)

    def __post_init__(self):
        if not self.id:
            self.id = fingerprint(self.module, self.title, self.path or "")


# --------------------------------------------------------------------------- #
# 1. Sistem güvenlik ayarları
# --------------------------------------------------------------------------- #
def scan_security(ctx) -> list[Finding]:
    f: list[Finding] = []
    m = "security"

    rc, out, _ = run(["csrutil", "status"])
    if "enabled" not in out:
        f.append(Finding(m, "critical", "Sistem Bütünlük Koruması (SIP) kapalı",
                         out.strip(), advice="Kurtarma modunda `csrutil enable` çalıştırarak açın."))
    else:
        f.append(Finding(m, "info", "SIP açık", "System Integrity Protection etkin."))

    rc, out, _ = run(["spctl", "--status"])
    if "enabled" not in out:
        f.append(Finding(m, "critical", "Gatekeeper kapalı",
                         "İmzasız ve doğrulanmamış uygulamalar uyarı olmadan açılabilir.",
                         advice="Terminal: `sudo spctl --global-enable`"))
    else:
        f.append(Finding(m, "info", "Gatekeeper açık", out.strip()))

    rc, out, _ = run(["fdesetup", "status"])
    if "On" not in out:
        f.append(Finding(m, "high", "FileVault disk şifrelemesi kapalı",
                         "Bilgisayar çalınırsa diskteki veriler okunabilir.",
                         advice="Sistem Ayarları › Gizlilik ve Güvenlik › FileVault"))
    else:
        f.append(Finding(m, "info", "FileVault açık", out.strip()))

    rc, out, _ = run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
    if "enabled" not in out.lower():
        f.append(Finding(m, "medium", "Güvenlik duvarı kapalı",
                         "Gelen bağlantılar filtrelenmiyor.",
                         advice="Sistem Ayarları › Ağ › Güvenlik Duvarı"))
    else:
        f.append(Finding(m, "info", "Güvenlik duvarı açık", out.strip()))
        rc, out2, _ = run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getstealthmode"])
        if "enabled" not in out2.lower() and "on" not in out2.lower():
            f.append(Finding(m, "low", "Gizli mod (stealth) kapalı",
                             "Bilgisayarınız ping gibi keşif isteklerine yanıt veriyor.",
                             advice="Güvenlik Duvarı › Seçenekler › Gizli modu aç"))

    def pref(domain, key):
        rc, out, _ = run(["defaults", "read", domain, key])
        return out.strip() if rc == 0 else None

    su = "/Library/Preferences/com.apple.SoftwareUpdate"
    if pref(su, "AutomaticCheckEnabled") == "0":
        f.append(Finding(m, "medium", "Otomatik güncelleme kontrolü kapalı",
                         advice="Sistem Ayarları › Genel › Yazılım Güncelleme › Otomatik Güncellemeler"))
    if pref(su, "CriticalUpdateInstall") == "0" or pref(su, "ConfigDataInstall") == "0":
        f.append(Finding(m, "high", "Güvenlik yanıtları / XProtect güncellemeleri otomatik kurulmuyor",
                         "Apple'ın zararlı yazılım imza güncellemeleri gecikebilir.",
                         advice="Yazılım Güncelleme › Otomatik Güncellemeler › 'Güvenlik Yanıtları ve sistem dosyaları' açık olmalı"))

    try:
        with open(f"{XPROTECT_DIR}/XProtect.meta.plist", "rb") as fh:
            meta = plistlib.load(fh)
        ver = meta.get("Version")
        mtime = os.path.getmtime(f"{XPROTECT_DIR}/XProtect.meta.plist")
        age = (time.time() - mtime) / 86400
        sev = "medium" if age > 60 else "info"
        f.append(Finding(m, sev, f"XProtect sürümü {ver}",
                         f"Son güncelleme {datetime.fromtimestamp(mtime):%d.%m.%Y} ({age:.0f} gün önce)."))
    except Exception:
        pass

    # Uzak erişim servisleri (port dinlenip dinlenmediğine bakarak)
    listening = ctx.get("listening") or _listening_ports()
    ctx["listening"] = listening
    ports = {p["port"] for p in listening}
    if 22 in ports:
        f.append(Finding(m, "medium", "Uzaktan Oturum Açma (SSH) açık",
                         "22 numaralı port dinleniyor. Kullanmıyorsanız kapatın.",
                         advice="Sistem Ayarları › Genel › Paylaşma › Uzaktan Oturum Açma"))
    if 5900 in ports:
        f.append(Finding(m, "medium", "Ekran Paylaşımı / VNC açık",
                         "5900 numaralı port dinleniyor.",
                         advice="Sistem Ayarları › Genel › Paylaşma › Ekran Paylaşımı"))
    if 445 in ports:
        f.append(Finding(m, "low", "Dosya Paylaşımı (SMB) açık", "445 numaralı port dinleniyor."))

    rc, out, _ = run(["profiles", "list"], timeout=15)
    if rc == 0 and "ManagedSettings" in out and "There are 1 " in out:
        f.append(Finding(m, "info", "Ekran Süresi profili yüklü",
                         "Apple'ın Ekran Süresi / içerik kısıtlaması özelliğinin kendi oluşturduğu profil. Zararsızdır.\n" + out.strip()[:400]))
    elif rc == 0 and out.strip() and "There are no configuration profiles" not in out:
        f.append(Finding(m, "medium", "Yapılandırma profili yüklü",
                         "Profiller proxy, sertifika veya tarayıcı ayarlarını değiştirebilir. Tanıdığınız bir kurum profili değilse inceleyin.\n" + out.strip()[:800],
                         advice="Sistem Ayarları › Genel › Aygıt Yönetimi"))

    # Koruma Merkezi: açık kaynak güvenlik araçlarının durumu
    from .integrations import tool_status
    sevmap = {"high": "high", "medium": "medium", "info": "info"}
    for t in tool_status():
        if t["tier"] in ("isteğe bağlı", "bakım") and not t["installed"]:
            continue
        if not t["installed"]:
            f.append(Finding(m, "low", f"{t['name']} kurulu değil", t["role"],
                             advice=f"Terminal: `{t['install']}` · Koruma Merkezi sayfasında ayrıntılar var."))
            continue
        if not t["issues"]:
            f.append(Finding(m, "info", f"{t['name']} etkin", t["role"], t.get("path")))
        for i in t["issues"]:
            f.append(Finding(m, sevmap.get(i["level"], "medium"), f"{t['name']}: {i['text'].split(';')[0].rstrip('.')}",
                             i["text"], t.get("path"), actions=["reveal"] if t.get("path") else []))

    # Lynis: son denetimin sonuçları (denetim düğmeyle ayrıca çalıştırılır)
    from . import lynis
    f.extend(lynis.findings(Finding))

    # Gizlilik izinleri ve sistem uzantıları
    for src, fn in (("tcc", deepcheck.scan_permissions), ("extensions", deepcheck.scan_extensions)):
        try:
            res = fn(Finding)
        except Exception as e:
            res = [Finding(m, "low", "İzin/uzantı denetimi başarısız", repr(e))]
        for x in res:
            x.source = src
        f.extend(res)

    if ctx.get("deep"):
        rc, out, err = run(["softwareupdate", "-l"], timeout=90, merge_err=True)
        items = re.findall(r"^\s*\* Label: (.+)$", out, re.M)
        if items:
            f.append(Finding(m, "medium", f"{len(items)} bekleyen sistem güncellemesi",
                             "\n".join(items), advice="Yazılım Güncelleme'den kurun."))
    return f


def realtime_status() -> dict:
    """LuLu ve BlockBlock kurulu mu, çalışıyor mu?"""
    rc, procs, _ = run(["ps", "-axo", "comm="], timeout=10)
    rc, ext, _ = run(["systemextensionsctl", "list"], timeout=10)
    res = {}
    lulu_app = next((p for p in ("/Applications/LuLu.app",) if os.path.exists(p)), None)
    lulu_ext = [l.strip() for l in ext.splitlines() if "lulu" in l.lower()]
    lulu_active = any("activated enabled" in l for l in lulu_ext)
    res["lulu"] = {"installed": bool(lulu_app or lulu_ext), "running": lulu_active and "LuLu" in procs,
                   "path": lulu_app, "detail": "\n".join(lulu_ext) or "Ağ uzantısı bulunamadı"}
    bb_paths = [p for p in ("/Applications/BlockBlock Helper.app", "/Library/Objective-See/BlockBlock/BlockBlock.app",
                            "/Applications/BlockBlock.app") if os.path.exists(p)]
    bb_run = "BlockBlock" in procs
    res["blockblock"] = {"installed": bool(bb_paths), "running": bb_run, "path": bb_paths[0] if bb_paths else None,
                         "detail": "İzleyici çalışıyor" if bb_run else "BlockBlock işlemi çalışmıyor"}
    return res


# --------------------------------------------------------------------------- #
# 2. Açılışta çalışan öğeler (kalıcılık)
# --------------------------------------------------------------------------- #
def _observer_info() -> dict:
    for name in ("observer.json", "crophelper.json"):
        try:
            c = json.loads((HOME / ".mysecure" / name).read_text())
            c.setdefault("name", "Crop Helper")
            return c
        except Exception:
            continue
    return {}


def _agent_target(pl: dict) -> tuple[str | None, list[str]]:
    args = pl.get("ProgramArguments") or []
    prog = pl.get("Program") or (args[0] if args else None)
    return prog, [str(a) for a in args]


def scan_persistence(ctx) -> list[Finding]:
    f: list[Finding] = []
    m = "persistence"
    dirs = [
        (HOME / "Library/LaunchAgents", True),
        (Path("/Library/LaunchAgents"), False),
        (Path("/Library/LaunchDaemons"), False),
    ]
    targets: list[str] = []
    for d, user_owned in dirs:
        if not d.exists():
            continue
        for p in sorted(d.iterdir()):
            if p.suffix != ".plist" and not p.name.startswith("."):
                continue
            ps = str(p)
            kind = "LaunchDaemon (root)" if "LaunchDaemons" in ps else "LaunchAgent"
            acts = ["reveal"] + (["disable_agent"] if user_owned else [])
            try:
                with open(p, "rb") as fh:
                    pl = plistlib.load(fh)
            except Exception as e:
                f.append(Finding(m, "medium", f"Okunamayan başlangıç öğesi: {p.name}", str(e), ps, actions=acts))
                continue
            label = str(pl.get("Label", p.stem))
            prog, args = _agent_target(pl)
            obs = _observer_info()
            if obs and ps == obs.get("plist") and prog == obs.get("path"):
                import hashlib
                ok = os.path.exists(prog) and hashlib.sha256(Path(prog).read_bytes()).hexdigest() == obs.get("sha256")
                if ok:
                    f.append(Finding(m, "info", f"MySecure gizli gözlemcisi: {obs.get('name', label)}",
                                     "Sizin kurduğunuz gözlemci. Parmak izi doğrulandı.", ps, actions=["reveal"]))
                else:
                    f.append(Finding(m, "critical", f"Gizli gözlemci DEĞİŞTİRİLMİŞ: {obs.get('name', label)}",
                                     "Gözlemcinin dosyası kurulumdaki parmak iziyle eşleşmiyor veya silinmiş.", ps, actions=["reveal"],
                                     advice="Siz yeniden derlemediyseniz biri gözlemciye müdahale etmiş olabilir. stealth/install.sh ile yeniden kurun."))
                continue
            joined = " ".join(args) if args else (prog or "")
            reasons, sev = [], "info"

            if p.name.startswith("."):
                reasons.append("gizli (nokta ile başlayan) plist dosyası"); sev = "high"
            if KNOWN_BAD_RE.search(label) or KNOWN_BAD_RE.search(p.name) or (prog and KNOWN_BAD_RE.search(prog)):
                reasons.append("bilinen adware/PUP ailesine benzeyen isim"); sev = "high"
            if DANGEROUS_SHELL_RE.search(joined):
                reasons.append("internetten kod indirip çalıştıran / gizlenmiş komut"); sev = "critical"

            exe = prog
            if prog and os.path.basename(prog) in INTERPRETERS and len(args) > 1:
                # yorumlayıcı + script: script dosyasını hedef al
                cand = next((a for a in args[1:] if a.startswith("/") and os.path.isfile(a)), None)
                if cand:
                    exe = cand
                    if prog.endswith("osascript") or not cand.endswith((".py", ".sh", ".rb", ".pl", ".js")):
                        pass
            if exe and not os.path.exists(exe):
                reasons.append("hedef dosya artık yok (artık/yetim kayıt)")
                sev = max(sev, "low", key=lambda s: SEVERITY_WEIGHT[s])
                f.append(Finding(m, sev, f"{kind}: {label}", "; ".join(reasons) + f"\nKomut: {joined}", ps, actions=acts,
                                 advice="Kaldırılmış bir uygulamadan kalmış olabilir; güvenle devre dışı bırakılabilir."))
                continue
            if exe:
                targets.append(exe)
                si = sign_info(exe)
                if si["apple"]:
                    pass
                elif not si["signed"]:
                    sev = max(sev, "high" if SUSPICIOUS_DIR_RE.search(exe) or HIDDEN_COMPONENT_RE.search(exe) else "medium",
                              key=lambda s: SEVERITY_WEIGHT[s])
                    reasons.append("hedef dosya imzasız")
                elif si["adhoc"] and not DEV_PATH_RE.search(exe):
                    sev = max(sev, "low", key=lambda s: SEVERITY_WEIGHT[s]); reasons.append("yalnızca ad-hoc imzalı")
                elif not si["valid"]:
                    sev = max(sev, "medium" if si["team"] else "high", key=lambda s: SEVERITY_WEIGHT[s])
                    reasons.append("imza doğrulanamadı (uygulama kendini güncellemiş olabilir)" if si["team"] else "imza geçersiz / bozulmuş")
                if SUSPICIOUS_DIR_RE.search(exe):
                    sev = max(sev, "medium" if si["team"] else "high", key=lambda s: SEVERITY_WEIGHT[s]); reasons.append("alışılmadık konumdan çalışıyor")
                signer = si["authority"] or "imzasız"
            else:
                signer = "?"
            detail = (("⚠ " + "; ".join(reasons) + "\n") if reasons else "") + f"İmza: {signer}\nKomut: {joined}"
            f.append(Finding(m, sev, f"{kind}: {label}", detail, ps, actions=acts,
                             advice="Tanımıyorsanız devre dışı bırakın; tanıdığınız bir uygulamaya aitse dokunmayın." if sev != "info" else ""))

    # cron
    rc, out, _ = run(["crontab", "-l"])
    if rc == 0:
        lines = [l for l in out.splitlines() if l.strip() and not l.strip().startswith("#")]
        for l in lines:
            sev = "critical" if DANGEROUS_SHELL_RE.search(l) else "low"
            f.append(Finding(m, sev, "Zamanlanmış görev (crontab)", l, advice="`crontab -e` ile düzenleyebilirsiniz."))
    for sp in glob.glob("/Library/StartupItems/*"):
        f.append(Finding(m, "medium", f"Eski tip StartupItem: {os.path.basename(sp)}",
                         "Modern macOS'ta kullanılmaz; çoğunlukla eski veya istenmeyen yazılımdır.", sp, actions=["reveal"]))

    # Kabuk başlangıç dosyaları
    for rcname in (".zshrc", ".zprofile", ".zshenv", ".bash_profile", ".bashrc", ".profile", ".zlogin"):
        rp = HOME / rcname
        if not rp.is_file():
            continue
        try:
            for i, line in enumerate(rp.read_text(errors="replace").splitlines(), 1):
                if line.strip().startswith("#"):
                    continue
                if DANGEROUS_SHELL_RE.search(line):
                    f.append(Finding(m, "high", f"Şüpheli komut: ~/{rcname}:{i}", line.strip()[:400], str(rp), actions=["reveal"],
                                     advice="Her terminal açılışında çalışır. Siz eklemediyseniz satırı silin."))
        except OSError:
            pass
    ctx["agent_targets"] = targets
    return f


# --------------------------------------------------------------------------- #
# 3. Çalışan işlemler ve ağ
# --------------------------------------------------------------------------- #
def _listening_ports() -> list[dict]:
    rc, out, _ = run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-iUDP"], timeout=20)
    res, seen = [], set()
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 9:
            continue
        cmd, pid, name = parts[0], parts[1], parts[8]
        mm = re.search(r":(\d+)$", name)
        if not mm:
            continue
        port = int(mm.group(1))
        addr = name.rsplit(":", 1)[0]
        key = (pid, port, addr)
        if key in seen:
            continue
        seen.add(key)
        res.append({"cmd": cmd, "pid": int(pid), "port": port, "addr": addr, "proto": parts[7]})
    return res


def scan_processes(ctx) -> list[Finding]:
    f: list[Finding] = []
    m = "processes"
    rc, out, _ = run(["ps", "-axo", "pid=,user=,comm="], timeout=15)
    procs: dict[str, list[tuple[int, str]]] = {}
    for line in out.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 3 or not parts[2].startswith("/"):
            continue
        pid, user, path = int(parts[0]), parts[1], parts[2]
        if path.startswith(("/System/", "/usr/libexec/", "/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/", "/Library/Apple/")):
            continue
        procs.setdefault(path, []).append((pid, user))

    paths = list(procs)
    with ThreadPoolExecutor(8) as ex:
        infos = dict(zip(paths, ex.map(sign_info, paths)))

    for path, si in infos.items():
        pids = ", ".join(str(p) for p, _ in procs[path][:5])
        user = procs[path][0][1]
        name = os.path.basename(path)
        reasons, sev = [], None
        susp_loc = bool(SUSPICIOUS_DIR_RE.search(path))
        if not os.path.exists(path):
            if path.startswith("/Applications/"):
                continue  # uygulama arka planda güncellenmiş, yeniden başlatma bekliyor
            reasons.append("diskte dosyası silinmiş halde çalışıyor"); sev = "high"
        elif "/Wrapper/" in path and path.startswith("/private/var/folders/"):
            continue  # Apple Silicon üzerinde çalışan iPhone/iPad uygulaması
        elif not si["signed"]:
            if DEV_PATH_RE.search(path):
                continue  # Homebrew/nvm vb. geliştirici araçları
            sev = "high" if susp_loc or HIDDEN_COMPONENT_RE.search(path) else "medium"
            reasons.append("imzasız")
        elif not si["valid"] and not si["adhoc"]:
            pid = procs[path][0][0]
            rc, out, _ = run(["codesign", "--verify", "-v", str(pid)], timeout=15, merge_err=True)
            if "dynamically valid" not in out:  # çalışan kodun imzası da geçersiz
                sev = "high"; reasons.append("çalışan kodun imzası doğrulanamadı")
        if susp_loc:
            sev = "medium" if si["team"] else "high"; reasons.append("alışılmadık konumdan çalışıyor")
        if KNOWN_BAD_RE.search(path):
            sev = "critical"; reasons.append("bilinen adware/PUP ismi")
        if sev:
            f.append(Finding(m, sev, f"Şüpheli işlem: {name}",
                             f"⚠ {'; '.join(reasons)}\nPID: {pids} · Kullanıcı: {user}\nYol: {path}",
                             path, actions=["reveal"] + (["quarantine"] if os.path.isfile(path) and sev in ("high", "critical") else []),
                             advice="Etkinlik Monitörü'nden işlemi sonlandırıp dosyayı inceleyin."))

    # Klavye dinleyicileri (keylogger kontrolü)
    from .integrations import keyboard_taps
    for k in keyboard_taps():
        if k["level"] >= 4:
            f.append(Finding(m, "critical" if k["level"] == 5 else "high", f"Klavyeyi dinleyen program: {k['name']}",
                             f"{k['note']}\nYol: {k['path']}\nPID: {k['pid']}", k["path"] if k["path"].startswith("/") else None,
                             actions=["reveal"], advice="Tanımıyorsanız kapatın; Sistem Ayarları › Gizlilik ve Güvenlik › Girdi İzleme listesinden iznini kaldırın."))
        elif k["level"] >= 2:
            f.append(Finding(m, "info", f"Klavyeyi dinleyen program: {k['name']}", f"{k['note']}\nYol: {k['path']}"))

    # Dış ağa açık portlar
    listening = ctx.get("listening") or _listening_ports()
    ctx["listening"] = listening
    grouped: dict[str, set] = {}
    for p in listening:
        if p["addr"] in ("127.0.0.1", "[::1]", "localhost"):
            continue
        if p["proto"] != "TCP":
            continue
        grouped.setdefault(p["cmd"], set()).add(p["port"])
    for cmd, ports in sorted(grouped.items()):
        f.append(Finding(m, "info", f"Ağa açık servis: {cmd}",
                         f"Tüm ağ arayüzlerinde dinlenen TCP portları: {', '.join(map(str, sorted(ports)))}",
                         advice="Tanımadığınız bir servis dışarıdan bağlantı kabul ediyorsa inceleyin."))
    return f


# --------------------------------------------------------------------------- #
# 4. Zararlı yazılım taraması (XProtect YARA + ClamAV)
# --------------------------------------------------------------------------- #
def _malware_targets(ctx) -> list[str]:
    t = [HOME / "Downloads", HOME / "Desktop", Path("/Users/Shared"), Path("/private/tmp"), HOME / "Library/LaunchAgents"]
    if ctx.get("deep"):
        t += [HOME / "Documents", HOME / "Library/Application Support", Path("/Applications"), HOME / "Applications"]
    out = [str(p) for p in t if p.exists()]
    out += [p for p in ctx.get("agent_targets", []) if os.path.isfile(p)]
    return out


SKIP_DIRS = {".git", "node_modules", ".Trash", "Caches", "Containers", "Group Containers", "__pycache__", ".venv", "venv", "DerivedData"}
SKIP_EXT = {".mp4", ".mov", ".mkv", ".avi", ".mp3", ".wav", ".flac", ".heic", ".raw", ".psd", ".iso", ".vmdk", ".qcow2", ".ipsw"}
CACHE_FILE = HOME / ".mysecure" / "scan_cache.json"


def _collect_files(targets: list[str], deep: bool) -> list[tuple[str, float, int]]:
    """Taranacak dosyaları toplar. Hızlı modda İndirilenler/Masaüstü'nde yalnızca son 90 günün dosyaları."""
    limit = (300 if deep else 120) * 1024 * 1024
    recent_cut = time.time() - 90 * 86400
    recent_only = {str(HOME / "Downloads"), str(HOME / "Desktop")} if not deep else set()
    files: dict[str, tuple[str, float, int]] = {}
    for t in targets:
        if os.path.isfile(t):
            try:
                st = os.stat(t); files[t] = (t, st.st_mtime, st.st_size)
            except OSError:
                pass
            continue
        only_recent = t in recent_only
        for root, dirs, names in os.walk(t, onerror=lambda e: None):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for n in names:
                if os.path.splitext(n)[1].lower() in SKIP_EXT:
                    continue
                fp = os.path.join(root, n)
                try:
                    st = os.lstat(fp)
                except OSError:
                    continue
                if not (st.st_mode & 0o170000 == 0o100000) or st.st_size == 0 or st.st_size > limit:
                    continue
                if only_recent and st.st_mtime < recent_cut:
                    continue
                files[fp] = (fp, st.st_mtime, st.st_size)
    return list(files.values())


def _engine_versions(clam: str | None) -> str:
    xp = ""
    try:
        with open(f"{XPROTECT_DIR}/XProtect.meta.plist", "rb") as fh:
            xp = str(plistlib.load(fh).get("Version"))
    except Exception:
        pass
    cv = ""
    if clam:
        rc, ver, _ = run([clam, "--version"])
        cv = ver.strip()
    fi = deepcheck.forge_info()
    return f"{xp}|{cv}|{fi['version'] if fi else ''}"


def _classify(sig: str, path: str) -> tuple[str, str, str]:
    """(önem, başlık, açıklama) döner."""
    generic = re.search(r"Packed|Heuristics|Suspicious|Generic|Agent-\d", sig, re.I)
    pua = re.search(r"PUA|Adware|Riskware|Tool", sig, re.I)
    windows = sig.startswith(("Win.", "Win32", "W32")) or path.lower().endswith((".exe", ".dll", ".scr", ".msi"))
    notes = []
    if windows:
        notes.append("Windows dosyası: Mac'te doğrudan çalışmaz, ancak Windows bir cihaza aktarılırsa tehlikeli olabilir.")
    if generic:
        notes.append("Genel/paketleyici imzası: paketlenmiş (PyInstaller, UPX vb.) meşru programlarda yanlış alarm verebilir. Dosyayı kendiniz derlediyseniz veya güvenilir kaynaktan aldıysanız muhtemelen zararsızdır.")
    if pua:
        return "medium", f"İstenmeyen yazılım: {sig}", " ".join(notes)
    if generic or windows:
        return "high", f"Olası tehdit: {sig}", " ".join(notes)
    return "critical", f"Zararlı yazılım: {sig}", ""


def scan_malware(ctx) -> list[Finding]:
    f: list[Finding] = []
    m = "malware"
    targets = _malware_targets(ctx)
    progress: Callable[[str], None] = ctx.get("sub_progress", lambda s: None)
    found: dict[str, Finding] = {}
    clam = which("clamscan")
    yara = which("yara")

    progress("Dosyalar listeleniyor…")
    all_files = _collect_files(targets, ctx.get("deep", False))
    engines = _engine_versions(clam)
    try:
        cache = json.loads(CACHE_FILE.read_text())
        if cache.get("engines") != engines:
            cache = {"engines": engines, "clean": {}}
    except Exception:
        cache = {"engines": engines, "clean": {}}
    clean = cache["clean"]
    todo = [fp for fp, mt, sz in all_files if clean.get(fp) != [mt, sz]]
    cached = len(all_files) - len(todo)

    listfile = HOME / ".mysecure" / "scanlist.txt"
    listfile.parent.mkdir(parents=True, exist_ok=True)
    listfile.write_text("\n".join(todo))

    def add(path, sev, title, detail, src=""):
        if path in found:
            return
        found[path] = Finding(m, sev, title, detail, path, source=src,
                              size=os.path.getsize(path) if os.path.isfile(path) else None,
                              actions=["reveal", "quarantine"],
                              advice="Kaynağından emin değilseniz karantinaya alın. Yanlış alarmsa 'Yok Say' deyin; karantinadan geri de yükleyebilirsiniz.")

    rule = f"{XPROTECT_DIR}/XProtect.yara"
    if yara and os.path.exists(rule):
        if todo:
            progress(f"Apple XProtect kuralları ile {len(todo)} dosya taranıyor…")
            rc, out, err = run([yara, "-w", "-N", "-p", "4", "-a", "900", "--scan-list", rule, str(listfile)], timeout=1000)
            for line in out.splitlines():
                mm = re.match(r"^(\S+)\s+(/.+)$", line)
                if mm:
                    add(mm.group(2), "critical", f"Zararlı yazılım (XProtect): {mm.group(1)}", f"Apple XProtect imzası eşleşti.\nDosya: {mm.group(2)}", "xprotect")
        forge = deepcheck.FORGE_COMPILED
        if todo and deepcheck.forge_info():
            progress(f"YARA-Forge kuralları ile {len(todo)} dosya taranıyor…")
            rc, out, err = run([yara, "-C", "-w", "-m", "-p", "4", "-a", "900", "--scan-list", str(forge), str(listfile)], timeout=1800)
            for line in out.splitlines():
                mm = re.match(r"^(\S+) \[(.*)\] (/.+)$", line)
                if not mm:
                    continue
                rname, meta, fpath = mm.groups()
                sc = re.search(r"\bscore\s*=\s*(\d+)", meta)
                desc = re.search(r'\bdescription\s*=\s*"((?:[^"\\]|\\.)*)"', meta)
                score = int(sc.group(1)) if sc else 60
                add(fpath, "high" if score >= 75 else "medium", f"Şüpheli dosya (YARA-Forge): {rname}",
                    (f"{desc.group(1)}\n" if desc else "") + f"Topluluk kuralı eşleşti (puan {score}/100).\nDosya: {fpath}\n\n"
                    "Bu kurallar desen arar; meşru programlarda yanlış alarm verebilir. Dosyayı tanıyorsanız 'Yok Say' deyin.", "forge")
    else:
        f.append(Finding(m, "low", "YARA bulunamadı", "XProtect kurallarıyla tarama yapılamadı.", advice="`brew install yara`"))

    if clam:
        mm = re.search(r"/(\d+)/(.+)$", engines.split("|", 1)[1])
        if mm:
            try:
                dbdate = datetime.strptime(mm.group(2).strip(), "%a %b %d %H:%M:%S %Y")
                age = (datetime.now() - dbdate).days
                if age > 7:
                    f.append(Finding(m, "medium" if age > 30 else "low", "ClamAV virüs imzaları eski",
                                     f"İmza veritabanı {dbdate:%d.%m.%Y} tarihli ({age} gün önce). Yeni tehditler tanınmayabilir ve eski imzalar daha çok yanlış alarm üretir.",
                                     actions=["freshclam"], advice="'İmzaları güncelle' ile freshclam çalıştırın, sonra yeniden tarayın."))
            except ValueError:
                pass
        if todo:
            progress(f"ClamAV ile {len(todo)} dosya taranıyor ({cached} dosya önceki taramadan temiz)…")
            rc, out, err = run([clam, "-i", "--no-summary", "--max-filesize=300M", "--max-scansize=400M",
                                f"--file-list={listfile}"], timeout=3600)
            for line in out.splitlines():
                mm = re.match(r"^(.+): (.+) FOUND$", line)
                if mm:
                    path, sig = mm.groups()
                    sev, title, note = _classify(sig, path)
                    add(path, sev, title, f"ClamAV imzası eşleşti.\nDosya: {path}" + (f"\n\n{note}" if note else ""), "clamav")
            if rc == 2 and not out:
                f.append(Finding(m, "low", "ClamAV taraması hata verdi", (err or "")[:600]))
    else:
        f.append(Finding(m, "low", "ClamAV bulunamadı", advice="`brew install clamav`"))

    # Önbelleği güncelle: tehdit bulunmayan dosyalar bir dahaki taramada atlanır
    for fp, mt, sz in all_files:
        if fp not in found:
            clean[fp] = [mt, sz]
    try:
        CACHE_FILE.write_text(json.dumps(cache))
    except OSError:
        pass
    listfile.unlink(missing_ok=True)
    f.extend(found.values())
    ctx["malware_stats"] = {"files": len(all_files), "scanned": len(todo), "cached": cached}

    # İndirilenlerde karantina bayrağı taşıyan imzasız uygulamalar
    dl = HOME / "Downloads"
    if dl.exists():
        for app in list(dl.glob("*.app")) + list(dl.glob("*/*.app")):
            si = sign_info(str(app))
            if not si["signed"] or not si["valid"]:
                f.append(Finding(m, "medium", f"İmzasız uygulama: {app.name}",
                                 f"Geliştirici imzası yok veya geçersiz.\n{short(str(app))}", str(app),
                                 actions=["reveal", "trash"], advice="Kaynağından emin değilseniz açmayın."))

    for name, fn, src in (("Apple XProtect Remediator sonuçları okunuyor…", lambda: deepcheck.scan_xprotect_remediator(Finding, 14 if ctx.get("deep") else 7), "xpr"),
                          ("Uygulama imzaları doğrulanıyor…", lambda: deepcheck.scan_integrity(Finding, progress), "gatekeeper"),
                          ("İndirme geçmişi okunuyor…", lambda: deepcheck.scan_downloads(Finding, 30), "quarantine")):
        progress(name)
        try:
            res = fn()
        except Exception as e:
            res = [Finding(m, "low", f"{name.rstrip('…')} başarısız", repr(e))]
        for x in res:
            x.source = src
        f.extend(res)

    if not [x for x in f if x.severity in ("critical", "high")]:
        f.append(Finding(m, "info", "Zararlı yazılım bulunamadı", ""))
    st = ctx.get("malware_stats", {})
    f.append(Finding(m, "info", f"{st.get('files', 0)} dosya kontrol edildi",
                     f"Yeni/değişen {st.get('scanned', 0)} dosya tarandı, {st.get('cached', 0)} dosya önceki taramadan temizdi.\n"
                     + ("Hızlı modda İndirilenler ve Masaüstü'nde son 90 günün dosyalarına bakılır.\n" if not ctx.get("deep") else "")
                     + "Taranan konumlar:\n" + "\n".join(short(t) for t in targets[:14])))
    return f


# --------------------------------------------------------------------------- #
# 5. Tarayıcı uzantıları ve hosts dosyası
# --------------------------------------------------------------------------- #
RISKY_PERMS = {"<all_urls>", "webRequest", "webRequestBlocking", "nativeMessaging", "proxy", "debugger",
               "management", "cookies", "history", "declarativeNetRequest", "scripting", "tabs"}


def _ext_name(manifest: dict, ext_dir: Path) -> str:
    name = manifest.get("name", "?")
    if name.startswith("__MSG_"):
        key = name[6:-2]
        for loc in (manifest.get("default_locale", "en"), "en", "en_US", "tr"):
            mp = ext_dir / "_locales" / loc / "messages.json"
            if mp.is_file():
                try:
                    msgs = json.loads(mp.read_text(errors="replace"))
                    for k, v in msgs.items():
                        if k.lower() == key.lower():
                            return v.get("message", name)
                except Exception:
                    pass
    return name


def scan_browser(ctx) -> list[Finding]:
    f: list[Finding] = []
    m = "browser"
    browsers = {
        "Chrome": HOME / "Library/Application Support/Google/Chrome",
        "Brave": HOME / "Library/Application Support/BraveSoftware/Brave-Browser",
        "Edge": HOME / "Library/Application Support/Microsoft Edge",
        "Arc": HOME / "Library/Application Support/Arc/User Data",
        "Opera": HOME / "Library/Application Support/com.operasoftware.Opera",
        "Vivaldi": HOME / "Library/Application Support/Vivaldi",
    }
    for bname, root in browsers.items():
        if not root.exists():
            continue
        try:
            ext_roots = list(root.glob("*/Extensions"))
        except PermissionError:
            f.append(Finding(m, "low", f"{bname} uzantıları okunamadı (izin yok)",
                             "macOS bu klasöre erişimi engelledi.",
                             advice="Sistem Ayarları › Gizlilik ve Güvenlik › Tam Disk Erişimi'nden Terminal'e (veya MySecure'a) izin verin."))
            continue
        for ext_root in ext_roots:
            profile = ext_root.parent.name
            for ext in ext_root.iterdir():
                if not ext.is_dir():
                    continue
                vers = sorted(ext.iterdir(), key=lambda p: p.stat().st_mtime) if ext.exists() else []
                if not vers:
                    continue
                mf = vers[-1] / "manifest.json"
                try:
                    man = json.loads(mf.read_text(errors="replace"))
                except Exception:
                    continue
                name = _ext_name(man, vers[-1])
                if name.lower() in ("chrome web store payments", "google docs offline", "web store") or ext.name == "nmmhkkegccagdldgiimedpiccmgmieda":
                    continue
                perms = set(man.get("permissions", [])) | set(man.get("host_permissions", []))
                for cs in man.get("content_scripts", []):
                    perms |= set(cs.get("matches", []))
                broad = {p for p in perms if p in RISKY_PERMS or p in ("http://*/*", "https://*/*", "*://*/*")}
                out_of_store = "update_url" in man and "google.com" not in man.get("update_url", "") and "microsoft" not in man.get("update_url", "")
                sev = "info"
                reasons = []
                if KNOWN_BAD_RE.search(name):
                    sev = "high"; reasons.append("bilinen adware ismi")
                if out_of_store:
                    sev = "medium"; reasons.append("resmi mağaza dışından güncelleniyor")
                if {"proxy", "debugger", "nativeMessaging"} & broad and sev == "info":
                    sev = "low"
                if broad:
                    reasons.append("geniş yetkiler: " + ", ".join(sorted(broad)[:8]))
                f.append(Finding(m, sev, f"{bname} uzantısı: {name}",
                                 f"Profil: {profile} · Sürüm {man.get('version', '?')} · ID {ext.name}\n" + "; ".join(reasons),
                                 str(ext), actions=["reveal"],
                                 advice="Kullanmadığınız uzantıları tarayıcının uzantı sayfasından kaldırın." if broad else ""))

    # Safari uzantıları (uygulama olarak gelir) - pluginkit listesi
    rc, out, _ = run(["pluginkit", "-mAvvv", "-p", "com.apple.Safari.web-extension"], timeout=15)
    for blk in out.split("\n\n"):
        mm = re.search(r"^\s*([\w.\-]+)\(", blk, re.M)
        path = re.search(r"Path = (.+)", blk)
        if mm and path:
            p = path.group(1).strip()
            sev = "high" if KNOWN_BAD_RE.search(p) else "info"
            f.append(Finding(m, sev, f"Safari uzantısı: {mm.group(1)}", short(p), p, actions=["reveal"]))

    # hosts dosyası
    try:
        lines = [l.strip() for l in open("/etc/hosts", errors="replace") if l.strip() and not l.strip().startswith("#")]
        default = {"127.0.0.1 localhost", "255.255.255.255 broadcasthost", "::1 localhost", "fe80::1%lo0 localhost"}
        extra = [l for l in lines if " ".join(l.split()) not in default]
        if extra:
            critical_domains = re.compile(r"(apple|google|microsoft|icloud|bank|paypal|github|clamav|malwarebytes|virustotal)", re.I)
            redirects = [l for l in extra if critical_domains.search(l) and not l.startswith(("0.0.0.0", "127.0.0.1"))]
            sev = "high" if redirects else "low"
            f.append(Finding(m, sev, f"/etc/hosts dosyasında {len(extra)} özel kayıt",
                             ("⚠ Önemli alan adları başka IP'ye yönlendiriliyor!\n" if redirects else "") + "\n".join(extra[:30]),
                             "/etc/hosts", actions=["reveal"],
                             advice="Siz eklemediyseniz `sudo nano /etc/hosts` ile kaldırın."))
    except OSError:
        pass

    # Sistem proxy ayarı
    rc, out, _ = run(["scutil", "--proxy"])
    if re.search(r"(HTTPEnable|HTTPSEnable|SOCKSEnable|ProxyAutoConfigEnable) : 1", out):
        f.append(Finding(m, "medium", "Sistem proxy ayarı etkin",
                         "Trafiğiniz bir proxy üzerinden geçiyor. Kurumsal/VPN değilse adware işareti olabilir.\n" + out.strip()[:600],
                         advice="Sistem Ayarları › Ağ › (bağlantı) › Ayrıntılar › Proxy'ler"))
    return f


def _safe_iter(p: Path) -> list[Path]:
    try:
        return list(p.iterdir())
    except (OSError, PermissionError):
        return []


# --------------------------------------------------------------------------- #
# 6. Gereksiz dosyalar
# --------------------------------------------------------------------------- #
def scan_junk(ctx) -> list[Finding]:
    f: list[Finding] = []
    m = "junk"
    MIN = 20 * 1024 * 1024
    progress: Callable[[str], None] = ctx.get("sub_progress", lambda s: None)

    def add(path: Path, title: str, detail: str, sev="low", actions=("reveal", "trash"), advice="", min_size=MIN):
        if not path.exists():
            return
        size = du_bytes(path)
        if size < min_size:
            return
        f.append(Finding(m, sev, title, detail, str(path), size=size, actions=list(actions), advice=advice))

    progress("Uygulama önbellekleri hesaplanıyor…")
    caches = HOME / "Library/Caches"
    if caches.exists():
        entries = [p for p in caches.iterdir() if p.is_dir() and not p.name.startswith("com.apple.")]
        with ThreadPoolExecutor(8) as ex:
            sizes = list(ex.map(du_bytes, entries))
        for p, s in sorted(zip(entries, sizes), key=lambda x: -x[1]):
            if s >= 50 * 1024 * 1024:
                f.append(Finding(m, "low", f"Önbellek: {p.name}", "Uygulama önbelleği. Silinirse uygulama gerektiğinde yeniden oluşturur.",
                                 str(p), size=s, actions=["reveal", "trash"]))

    progress("Günlük ve geliştirici dosyaları…")
    logs = HOME / "Library/Logs"
    if logs.exists():
        for p in logs.iterdir():
            if p.is_dir() or p.suffix in (".log", ".txt"):
                add(p, f"Günlük dosyaları: {p.name}", "Eski günlük (log) kayıtları.")

    dev = HOME / "Library/Developer"
    add(dev / "Xcode/DerivedData", "Xcode DerivedData", "Derleme ara dosyaları; Xcode yeniden oluşturur.")
    add(dev / "Xcode/iOS DeviceSupport", "Xcode iOS DeviceSupport", "Eski cihaz sembol dosyaları.")
    add(dev / "Xcode/watchOS DeviceSupport", "Xcode watchOS DeviceSupport", "Eski cihaz sembol dosyaları.")
    add(dev / "Xcode/Archives", "Xcode Archives", "Eski uygulama arşivleri. Yayınlanmış sürümlerin dSYM'lerine ihtiyacınız olabilir.", sev="info")
    add(dev / "CoreSimulator/Caches", "Simülatör önbellekleri", "iOS Simülatör önbelleği.")
    add(HOME / ".npm/_cacache", "npm önbelleği", "Node paket önbelleği.")
    add(HOME / ".cache/pip", "pip önbelleği", "Python paket önbelleği.")
    add(HOME / ".gradle/caches", "Gradle önbelleği", "Gradle bağımlılık önbelleği.")
    add(HOME / ".cargo/registry/cache", "Cargo önbelleği", "Rust crate indirme önbelleği.")
    # Paket yöneticilerinin kendi temizlik komutu olanlar: dosyayı silmek yerine komut önerilir
    add(HOME / "Library/pnpm/store", "pnpm paket deposu", "pnpm'in paylaşılan paket deposu. Projeler buradaki dosyalara bağlıdır.",
        actions=("reveal",), advice="Elle silmeyin; Terminal'de `pnpm store prune` kullanılmayan paketleri güvenle temizler.", min_size=500 * 1024 * 1024)
    add(dev / "CoreSimulator/Devices", "iOS Simülatör cihazları", "Xcode simülatörlerinin disk görüntüleri.",
        sev="info", actions=("reveal",), advice="Terminal'de `xcrun simctl delete unavailable` artık desteklenmeyen simülatörleri Apple'ın yöntemiyle siler.",
        min_size=1024 * 1024 * 1024)

    # Electron/Chromium tabanlı uygulamaların (VS Code, Slack, Discord, Teams…) ağ ve GPU önbellekleri.
    # Bunlar ~/Library/Caches yerine Application Support içinde durur; uygulama yeniden oluşturur.
    progress("Uygulama içi önbellekler…")
    CACHE_NAMES = {"Cache", "Code Cache", "GPUCache", "CachedData", "DawnCache", "DawnGraphiteCache", "DawnWebGPUCache",
                   "ShaderCache", "GrShaderCache", "Crashpad"}
    asup = HOME / "Library/Application Support"
    groups: dict[str, list[Path]] = {}
    try:
        apps_dirs = [p for p in asup.iterdir() if p.is_dir() and not p.name.startswith(("com.apple.", "."))
                     and p.name not in ("Google", "BraveSoftware", "Microsoft Edge", "Vivaldi", "Arc", "Firefox", "MobileSync")]
    except OSError:
        apps_dirs = []
    for a in apps_dirs:
        for lvl in (a, *[c for c in _safe_iter(a) if c.is_dir()][:40]):
            for c in _safe_iter(lvl):
                if c.name in CACHE_NAMES and c.is_dir() and not c.is_symlink():
                    groups.setdefault(a.name, []).append(c)
    if groups:
        flat = [(k, p) for k, ps in groups.items() for p in ps]
        with ThreadPoolExecutor(8) as ex:
            sizes = list(ex.map(lambda kp: du_bytes(kp[1]), flat))
        tot: dict[str, int] = {}
        for (k, _), s in zip(flat, sizes):
            tot[k] = tot.get(k, 0) + s
        rc, procs, _ = run(["ps", "-axo", "comm="], timeout=10)
        for k, s in sorted(tot.items(), key=lambda x: -x[1]):
            if s < 50 * 1024 * 1024:
                continue
            ps = [str(p) for p in groups[k]]
            busy = f"/{k}.app/" in procs or f"/{k.lower()}" in procs.lower().replace(" ", "")
            f.append(Finding(m, "low", f"Uygulama içi önbellek: {k}",
                             "Ağ, kod ve grafik önbellekleri. Silinirse uygulama gerektiğinde yeniden oluşturur; ayarlarınız ve verileriniz etkilenmez.\n\n"
                             + "\n".join(short(p) for p in ps), ps[0], size=s,
                             actions=["reveal"] if busy else ["reveal", "trash"], paths=ps,
                             advice=f"{k} şu an açık; temizlemek için önce uygulamadan çıkıp yeniden tarayın." if busy
                             else f"{k} kapalıyken temizleyin."))

    add(HOME / "Library/Application Support/MobileSync/Backup", "iPhone/iPad yedekleri",
        "Finder ile alınmış yerel cihaz yedekleri. Silmeden önce iCloud yedeğiniz olduğundan emin olun.", sev="info", actions=("reveal",))

    trash = HOME / ".Trash"
    try:
        tsize = du_bytes(trash)
        if tsize > MIN:
            f.append(Finding(m, "low", "Çöp Sepeti", "Çöp Sepeti'ndeki dosyalar hâlâ yer kaplıyor.", str(trash),
                             size=tsize, actions=["clean_trash"], advice="Boşaltma kalıcıdır, geri alınamaz."))
    except Exception:
        pass

    progress("İndirilenler klasöründeki eski yükleyiciler…")
    dl = HOME / "Downloads"
    if dl.exists():
        now = time.time()
        for p in dl.iterdir():
            if p.suffix.lower() in (".dmg", ".pkg", ".iso", ".xip", ".zip") and now - p.stat().st_mtime > 30 * 86400:
                try:
                    s = p.stat().st_size
                except OSError:
                    continue
                if s > 5 * 1024 * 1024:
                    days = int((now - p.stat().st_mtime) / 86400)
                    is_zip = p.suffix.lower() == ".zip"
                    f.append(Finding(m, "info" if is_zip else "low",
                                     f"{'Eski arşiv' if is_zip else 'Eski yükleyici'}: {p.name}",
                                     f"{days} gün önce indirildi." + (" Arşiv içeriği önemli olabilir, kontrol edin." if is_zip else " Kurulum tamamlandıysa gerekmez."),
                                     str(p), size=s,
                                     actions=["reveal", "trash"]))

    progress("Büyük dosyalar aranıyor…")
    rc, out, _ = run(["mdfind", "-onlyin", str(HOME), "kMDItemFSSize > 1073741824"], timeout=60)
    for p in out.splitlines()[:40]:
        if "/Library/" in p or not os.path.isfile(p):
            continue
        try:
            s = os.path.getsize(p)
        except OSError:
            continue
        f.append(Finding(m, "info", f"Büyük dosya: {os.path.basename(p)}", short(p), p, size=s, actions=["reveal", "trash"],
                         advice="Gerekli değilse silin veya harici diske taşıyın."))

    # Disk durumu
    st = os.statvfs(str(HOME))
    free = st.f_bavail * st.f_frsize
    total = st.f_blocks * st.f_frsize
    ctx["disk"] = {"free": free, "total": total}
    if free / total < 0.10:
        f.append(Finding(m, "medium", "Disk alanı azaldı", f"Boş alan: {human(free)} / {human(total)}",
                         advice="%10'un altındaki boş alan sistemi yavaşlatabilir."))
    return f


# --------------------------------------------------------------------------- #
# 7. Güncellemeler (Homebrew + Mac App Store + macOS)
# --------------------------------------------------------------------------- #
SECURITY_SENSITIVE = {
    "openssl@3", "openssl@1.1", "openssl", "curl", "git", "openssh", "gnupg", "gpgme", "libssh2", "sqlite", "python@3.12",
    "python@3.13", "python@3.11", "node", "nghttp2", "libxml2", "expat", "zlib", "xz", "ca-certificates", "wget", "sudo",
    "libgcrypt", "gnutls", "nss", "krb5", "libarchive", "imagemagick", "ffmpeg", "php", "ruby", "go", "rust",
}


def scan_updates(ctx) -> list[Finding]:
    f: list[Finding] = []
    m = "updates"
    brew = which("brew")
    if brew:
        rc, out, _ = run([brew, "outdated", "--json=v2"], timeout=120)
        try:
            data = json.loads(out or "{}")
        except ValueError:
            data = {}
        for c in data.get("casks", []):
            name, cur, new = c["name"], ", ".join(c.get("installed_versions") or []), c.get("current_version")
            f.append(Finding(m, "medium", f"Uygulama güncellemesi: {name}", f"Kurulu: {cur} → Güncel: {new}\nHomebrew ile kurulmuş.",
                             f"brew:cask:{name}", actions=["brew_upgrade"],
                             advice="Eski sürümler bilinen güvenlik açıkları içerebilir. Güncellemek için düğmeyi kullanın veya `brew upgrade --cask " + name + "`."))
        sens, rest = [], []
        for fo in data.get("formulae", []):
            (sens if fo["name"] in SECURITY_SENSITIVE else rest).append(fo)
        for fo in sens:
            f.append(Finding(m, "medium", f"Güvenlik açısından önemli paket eski: {fo['name']}",
                             f"Kurulu: {', '.join(fo.get('installed_versions') or [])} → Güncel: {fo.get('current_version')}",
                             f"brew:formula:{fo['name']}", actions=["brew_upgrade"],
                             advice="Şifreleme, ağ veya yorumlayıcı paketleri güncel tutulmalı."))
        if rest:
            f.append(Finding(m, "low", f"{len(rest)} Homebrew paketi güncellenebilir",
                             "\n".join(f"{x['name']}: {', '.join(x.get('installed_versions') or [])} → {x.get('current_version')}" for x in rest[:80]),
                             "brew:all:", actions=["brew_upgrade"],
                             advice="Tümünü güncellemek için düğmeyi kullanın veya Terminal'de `brew upgrade`."))
        if not data.get("casks") and not data.get("formulae"):
            f.append(Finding(m, "info", "Homebrew paketleri güncel", ""))
    else:
        f.append(Finding(m, "info", "Homebrew kurulu değil", "Homebrew ile kurulan uygulamalar kontrol edilemedi.",
                         advice="https://brew.sh"))
    mas = which("mas")
    if mas:
        rc, out, _ = run([mas, "outdated"], timeout=60)
        for line in out.splitlines():
            mm = re.match(r"^(\d+)\s+(.+?)\s+\((.+)\)$", line.strip())
            if mm:
                f.append(Finding(m, "medium", f"App Store güncellemesi: {mm.group(2)}", "Sürüm: " + " ".join(mm.group(3).split()),
                                 f"mas:{mm.group(1)}", actions=["mas_upgrade"],
                                 advice="Güncelle düğmesi mas ile günceller; macOS yönetici şifrenizi kendi penceresinde sorar. "
                                        "İsterseniz App Store › Güncellemeler'den de yapabilirsiniz."))
    else:
        f.append(Finding(m, "info", "App Store kontrolü için mas kurulu değil",
                         "mas (açık kaynak, MIT) App Store uygulamalarının güncellemelerini komut satırından kontrol eder.",
                         advice="`brew install mas`"))
    # macOS güncellemeleri (ağ gerektirdiği için yalnızca derin taramada)
    if ctx.get("deep"):
        rc, out, _ = run(["softwareupdate", "-l"], timeout=120, merge_err=True)
        for lab in re.findall(r"^\s*\* Label: (.+)$", out, re.M):
            f.append(Finding(m, "high" if "Security" in lab or "macOS" in lab else "medium", f"macOS güncellemesi: {lab}",
                             advice="Sistem Ayarları › Genel › Yazılım Güncelleme"))
    return f


# --------------------------------------------------------------------------- #
# 8. Kaldırılmış uygulamalardan kalan dosyalar
# --------------------------------------------------------------------------- #
BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9-]+(\.[A-Za-z0-9_-]+){2,}$")


def _installed_bundle_ids() -> set[str]:
    ids: set[str] = set()
    roots = ["/Applications", str(HOME / "Applications"), "/System/Applications", "/System/Applications/Utilities",
             "/Library/Application Support", "/Library/PrivilegedHelperTools"]
    for r in roots:
        if not os.path.isdir(r):
            continue
        for root, dirs, files in os.walk(r):
            depth = root[len(r):].count("/")
            if depth > 6:
                dirs[:] = []
                continue
            if root.endswith("/Contents") and "Info.plist" in files:
                try:
                    with open(os.path.join(root, "Info.plist"), "rb") as fh:
                        bid = plistlib.load(fh).get("CFBundleIdentifier")
                    if bid:
                        ids.add(bid.lower())
                except Exception:
                    pass
            dirs[:] = [d for d in dirs if not d.startswith(".") and d not in ("Resources", "_CodeSignature", "Headers", "Modules")]
    # çalışan işlemlerin paketleri de "kurulu" sayılır
    rc, out, _ = run(["ps", "-axo", "comm="], timeout=10)
    for p in out.splitlines():
        mm = re.search(r"(/.+?\.app)/Contents/", p)
        if mm:
            try:
                with open(mm.group(1) + "/Contents/Info.plist", "rb") as fh:
                    bid = plistlib.load(fh).get("CFBundleIdentifier")
                if bid:
                    ids.add(bid.lower())
            except Exception:
                pass
    return ids


def _vendor(bid: str) -> str:
    return ".".join(bid.lower().split(".")[:2])


def scan_leftovers(ctx) -> list[Finding]:
    f: list[Finding] = []
    progress: Callable[[str], None] = ctx.get("sub_progress", lambda s: None)
    progress("Kurulu uygulamalar listeleniyor…")
    ids = _installed_bundle_ids()
    vendors = {_vendor(b) for b in ids}
    lib = HOME / "Library"
    places = ["Application Support", "Caches", "Containers", "Saved Application State", "Logs", "HTTPStorages", "WebKit",
              "Preferences", "Application Scripts"]
    cut = time.time() - 30 * 86400
    groups: dict[str, list[str]] = {}
    for place in places:
        d = lib / place
        try:
            entries = list(d.iterdir())
        except (OSError, PermissionError):
            continue
        for e in entries:
            name = e.name
            for suf in (".plist", ".savedState", ".binarycookies"):
                if name.endswith(suf):
                    name = name[: -len(suf)]
            if not BUNDLE_ID_RE.match(name) or name.lower().startswith(("com.apple.", "group.com.apple.", "apple.")):
                continue
            low = name.lower()
            if low in ids or any(low.startswith(i + ".") or i.startswith(low + ".") for i in ids):
                continue
            if _vendor(low) in vendors:
                continue  # aynı geliştiricinin başka bir uygulaması kurulu (ör. com.google.*)
            try:
                if e.stat().st_mtime > cut:
                    continue  # yakın zamanda kullanılmış; muhtemelen hâlâ bir şeye ait
            except OSError:
                continue
            groups.setdefault(name, []).append(str(e))
    progress("Artık dosyaların boyutu hesaplanıyor…")
    for bid, paths in sorted(groups.items()):
        size = sum(du_bytes(p) for p in paths)
        if size < 256 * 1024 and len(paths) < 2:
            continue
        where = ", ".join(sorted({Path(p).parent.name for p in paths}))
        f.append(Finding("junk", "low", f"Kaldırılmış uygulama kalıntısı: {bid}",
                         f"Bu uygulama artık kurulu görünmüyor ve dosyaları 30 günden uzun süredir kullanılmamış.\n"
                         f"Konumlar: {where}\n\n" + "\n".join(short(p) for p in paths),
                         paths[0], size=size, actions=["reveal", "trash"], paths=paths,
                         advice="Uygulamayı yeniden kurmayı düşünmüyorsanız güvenle silinebilir (Çöp Sepeti'ne taşınır). "
                                "Bir uygulamayı eksiksiz kaldırmak için Pearcleaner önerilir."))
    return f


MODULES = [
    ("security", "Sistem güvenliği", scan_security),
    ("persistence", "Başlangıç öğeleri", scan_persistence),
    ("processes", "İşlemler ve ağ", scan_processes),
    ("browser", "Tarayıcı ve ağ ayarları", scan_browser),
    ("malware", "Zararlı yazılım", scan_malware),
    ("junk", "Gereksiz dosyalar", scan_junk),
    ("leftovers", "Uygulama kalıntıları", scan_leftovers),
    ("updates", "Güncellemeler", scan_updates),
]


def health_score(findings: list[Finding]) -> int:
    per_mod: dict[str, int] = {}
    low = 0
    for x in findings:
        if x.module == "junk":
            continue
        # İmza bütünlüğü bulguları ayrı sayılır: değişmiş paket çoğunlukla güncelleyiciden olur,
        # doğrudan zararlı yazılım bulgusu değildir (iptal edilmiş sertifika hariç).
        key = "integrity" if x.source == "gatekeeper" and x.severity != "critical" else x.module
        if x.severity == "low":
            low += 1
        else:
            per_mod[key] = per_mod.get(key, 0) + SEVERITY_WEIGHT[x.severity]
    # Aynı modüldeki çok sayıda benzer bulgu puanı tek başına sıfırlamasın
    caps = {"updates": 15, "integrity": 10}  # eski paketler ve değişmiş uygulama paketleri risk ama doğrudan tehdit değil
    pen = sum(min(v, caps.get(k, 45)) for k, v in per_mod.items()) + min(low, 10)
    return max(0, 100 - pen)


def run_scan(deep: bool, on_progress: Callable[[float, str], None], ignored: set[str]) -> dict:
    ctx: dict = {"deep": deep}
    all_f: list[Finding] = []
    timings = {}
    n = len(MODULES)
    for i, (key, label, fn) in enumerate(MODULES):
        ctx["sub_progress"] = lambda s, i=i, label=label: on_progress(i / n, f"{label}: {s}")
        on_progress(i / n, label)
        t0 = time.time()
        try:
            res = fn(ctx)
        except Exception as e:  # bir modül çökerse diğerleri devam etsin
            res = [Finding(key, "low", f"{label} modülü hata verdi", repr(e))]
        timings[key] = round(time.time() - t0, 1)
        all_f.extend(res)
    on_progress(1.0, "Tamamlandı")

    visible = [x for x in all_f if x.id not in ignored]
    junk_total = sum(x.size or 0 for x in visible if x.module == "junk" and ("trash" in x.actions or "clean_trash" in x.actions) and x.severity != "info")
    return {
        "time": datetime.now().isoformat(timespec="seconds"),
        "deep": deep,
        "score": health_score(visible),
        "findings": [asdict(x) for x in visible],
        "ignored_count": len(all_f) - len(visible),
        "junk_bytes": junk_total,
        "disk": ctx.get("disk"),
        "timings": timings,
        "modules": [{"key": k, "label": l} for k, l, _ in MODULES],
    }
