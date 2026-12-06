"""Uygulama kaldırıcı.

Kurulu uygulamaları listeler, bir uygulamaya ait ayar/önbellek/destek dosyalarını
bulur ve onayla hepsini Çöp Sepeti'ne taşır (geri alınabilir).

Kurallar:
- macOS'un kendi uygulamalarına (Apple "Software Signing") dokunulmaz.
- Sistem uzantısı içeren uygulamalar (LuLu, BlockBlock gibi) kendi kaldırıcısıyla
  kaldırılmalıdır; aksi halde uzantı sistemde asılı kalır. Bunlar yalnızca listelenir.
- /Library altındaki (tüm kullanıcılara ait) dosyalar yönetici izni gerektirir;
  MySecure bunları gösterir ama silmez.
"""
from __future__ import annotations

import json
import os
import plistlib
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import base64
import hashlib

from glob import escape as glob_escape

from .util import DATA_DIR, HOME, du_bytes, move_to_trash, run, short, which

APP_ROOTS = [Path("/Applications"), HOME / "Applications"]
USER_PLACES = ["Application Support", "Caches", "Containers", "Group Containers", "Preferences", "Preferences/ByHost",
               "Saved Application State", "Logs", "HTTPStorages", "WebKit", "Application Scripts", "Cookies",
               "LaunchAgents"]
SYSTEM_PLACES = ["/Library/Application Support", "/Library/Caches", "/Library/Preferences", "/Library/LaunchAgents",
                 "/Library/LaunchDaemons", "/Library/PrivilegedHelperTools", "/Library/Logs"]
NAME_PLACES = {"Application Support", "Caches", "Logs"}  # klasör adı uygulama adıyla eşleşebilir
GENERIC_NAMES = {"app", "apps", "helper", "update", "updater", "agent", "data", "cache", "caches", "logs", "notes",
                 "music", "photos", "mail", "books", "maps", "news", "home", "files", "google", "microsoft", "adobe"}

_size_cache: dict[str, tuple[float, int]] = {}
_sig_cache: dict[str, tuple[float, dict]] = {}


def _sig(path: str) -> dict:
    """Hızlı imza bilgisi (yalnızca codesign -dv; tam doğrulama yapmaz)."""
    try:
        m = os.stat(path).st_mtime
    except OSError:
        return {}
    c = _sig_cache.get(path)
    if c and c[0] == m:
        return c[1]
    rc, out, _ = run(["codesign", "-dv", "--verbose=2", path], timeout=15, merge_err=True)
    auths = re.findall(r"^Authority=(.+)$", out, re.M)
    team = re.search(r"^TeamIdentifier=(.+)$", out, re.M)
    d = {"signed": "not signed" not in out and rc != -1, "authority": auths[0] if auths else None,
         "team": team.group(1) if team and team.group(1) != "not set" else None,
         "adhoc": "Signature=adhoc" in out,
         "apple": any(a in ("Software Signing", "Apple Mac OS Application Signing") for a in auths)}
    _sig_cache[path] = (m, d)
    return d
_size_lock = threading.Lock()
_size_job: threading.Thread | None = None


# --------------------------------------------------------------------------- liste
def _bundles() -> list[Path]:
    out = []
    for root in APP_ROOTS:
        try:
            entries = sorted(root.iterdir())
        except OSError:
            continue
        for e in entries:
            if e.suffix == ".app":
                out.append(e)
            elif e.is_dir() and not e.is_symlink() and not e.name.startswith(".") and e.name != "Utilities":
                try:  # /Applications/Adobe X/Adobe X.app gibi alt klasörler
                    out += [x for x in e.iterdir() if x.suffix == ".app"]
                except OSError:
                    pass
    return out


def _info(app: Path) -> dict:
    return _info_at(app / "Contents/Info.plist")


def _info_at(plist: Path) -> dict:
    try:
        with open(plist, "rb") as fh:
            return plistlib.load(fh)
    except Exception:
        return {}


def _casks() -> dict[str, str]:
    """Homebrew ile kurulmuş uygulamalar: uygulama yolu -> cask adı."""
    brew = which("brew")
    if not brew:
        return {}
    rc, out, _ = run([brew, "info", "--cask", "--json=v2", "--installed"], timeout=60)
    res = {}
    try:
        for c in json.loads(out)["casks"]:
            for a in c.get("artifacts", []):
                if isinstance(a, dict) and "app" in a:
                    for name in a["app"]:
                        if isinstance(name, dict):
                            name = name.get("target", "")
                        res[a.get("target") or f"/Applications/{Path(str(name)).name}"] = c["token"]
    except Exception:
        pass
    return res


def _running_paths() -> list[str]:
    rc, out, _ = run(["ps", "-axo", "comm="], timeout=10)
    return [l.strip() for l in out.splitlines() if l.strip()]


def _last_used(paths: list[str]) -> dict[str, float | None]:
    if not paths:
        return {}
    rc, out, _ = run(["mdls", "-raw", "-name", "kMDItemLastUsedDate", *paths], timeout=60)
    vals = out.split("\0")
    res = {}
    for p, v in zip(paths, vals):
        v = v.strip()
        try:
            res[p] = time.mktime(time.strptime(v[:19], "%Y-%m-%d %H:%M:%S")) - time.timezone if v and v != "(null)" else None
        except ValueError:
            res[p] = None
    return res


def _sizes_bg(paths: list[str]):
    global _size_job

    def job():
        def one(p):
            try:
                m = os.stat(p).st_mtime
            except OSError:
                return
            with _size_lock:
                c = _size_cache.get(p)
                if c and c[0] == m:
                    return
            b = du_bytes(p, timeout=120)
            with _size_lock:
                _size_cache[p] = (m, b)
        with ThreadPoolExecutor(6) as ex:
            list(ex.map(one, paths))
    if _size_job and _size_job.is_alive():
        return
    _size_job = threading.Thread(target=job, daemon=True)
    _size_job.start()


def _blocker(app: Path, info: dict, sig: dict) -> str:
    """Bu uygulama MySecure ile kaldırılamıyorsa nedeni."""
    if app.is_symlink():
        tgt = os.path.realpath(app)
        return "macOS'un parçası (sistem bölümünde)" if tgt.startswith("/System/") else f"Kısayol; asıl uygulama: {short(tgt)}"
    if sig.get("authority") == "Software Signing":
        return "macOS ile gelen Apple uygulaması"
    if info.get("CFBundleIdentifier", "").startswith("io.github.mysecure"):
        return "MySecure'un kendisi"
    if (app / "Contents/Library/SystemExtensions").is_dir():
        return "Sistem uzantısı içeriyor: kendi menüsündeki 'Uninstall' seçeneğiyle veya geliştiricinin kaldırıcısıyla kaldırın"
    return ""


def list_apps() -> dict:
    bundles = _bundles()
    casks = _casks()
    running = _running_paths()
    last = _last_used([str(b) for b in bundles])
    with ThreadPoolExecutor(8) as ex:
        list(ex.map(lambda b: _sig(str(b)), bundles))
    apps = []
    for b in bundles:
        info = _info(b)
        sig = _sig(str(b))
        p = str(b)
        with _size_lock:
            sz = _size_cache.get(p, (0, None))[1]
        apps.append({
            "path": p,
            "name": info.get("CFBundleDisplayName") or info.get("CFBundleName") or b.stem,
            "bundle_id": info.get("CFBundleIdentifier", ""),
            "version": str(info.get("CFBundleShortVersionString") or info.get("CFBundleVersion") or ""),
            "size": sz,
            "last_used": last.get(p),
            "source": "Homebrew" if p in casks else "App Store" if (b / "Contents/_MASReceipt").exists() else "Diğer",
            "cask": casks.get(p),
            "signer": "Apple" if sig.get("apple") else (sig.get("authority") or "").replace("Developer ID Application: ", "") or ("ad-hoc" if sig.get("adhoc") else "imzasız"),
            "running": any(r.startswith(p + "/") for r in running),
            "blocked": _blocker(b, info, sig),
        })
    _sizes_bg([a["path"] for a in apps if not a["blocked"]])
    pending = sum(1 for a in apps if a["size"] is None and not a["blocked"])
    return {"apps": apps, "sizes_pending": pending}


# --------------------------------------------------------------------------- simgeler
ICON_DIR = DATA_DIR / "icons"
ICON_PX = 64


def _icon_source(app: Path) -> Path | None:
    """Simge dosyasını bulur: Info.plist'teki .icns, Resources'taki bir .icns ya da
    Apple Silicon'da çalışan iPhone/iPad uygulamalarının (Wrapper/) AppIcon PNG'si."""
    res = app / "Contents/Resources"
    f = _info(app).get("CFBundleIconFile")
    if f:
        src = res / f
        if not src.suffix:
            src = src.with_suffix(".icns")
        if src.exists():
            return src
    try:
        cands = sorted(res.glob("*.icns"))
    except OSError:
        cands = []
    if cands:
        pref = [c for c in cands if c.stem.lower() in ("appicon", "icon", "app", app.stem.lower())]
        return (pref or cands)[0]
    pngs = []
    for w in (app / "Wrapper").glob("*.app"):  # iPhone/iPad: CFBundleIcons ya da AppIcon*.png
        names = []
        wi = _info_at(w / "Info.plist")
        for k in ("CFBundleIcons", "CFBundleIcons~ipad"):
            names += (wi.get(k, {}).get("CFBundlePrimaryIcon", {}) or {}).get("CFBundleIconFiles", []) or []
        for n in names + ["AppIcon"]:
            pngs += list(w.glob(f"{glob_escape(n)}*.png"))
    pngs = sorted(set(pngs), key=lambda x: x.stat().st_size)
    return pngs[-1] if pngs else None


def _icon_png(app: Path) -> bytes | None:
    """Uygulama simgesini 64 px PNG olarak döndürür (~/.mysecure/icons altında önbelleklenir).
    Uygulama paketine dokunmaz: yalnızca okur ve macOS'un sips aracıyla dönüştürür."""
    try:
        m = os.stat(app).st_mtime
    except OSError:
        return None
    key = hashlib.sha1(f"{app}|{m}".encode()).hexdigest()[:20]
    cached = ICON_DIR / f"{key}.png"
    if cached.exists():
        return cached.read_bytes() or None
    ICON_DIR.mkdir(parents=True, exist_ok=True)
    src = _icon_source(app)
    ok = False
    if src:
        rc, _, _ = run(["sips", "-s", "format", "png", "-Z", str(ICON_PX), str(src), "--out", str(cached)], timeout=15)
        ok = rc == 0 and cached.exists() and cached.stat().st_size > 0
    if not ok:
        cached.write_bytes(b"")  # simge yok: harf rozeti gösterilir, tekrar denenmez
        return None
    return cached.read_bytes()


SYSTEM_APP_DIRS = [Path("/System/Applications"), Path("/System/Applications/Utilities"), Path("/System/Library/CoreServices")]
_index = {"t": 0.0, "bids": {}, "names": {}}
_cask_map = {"t": 0.0, "map": {}}
LIB_DIR_RE = re.compile(r"/Library/(?:Caches|Application Support|Containers|Group Containers|Logs|Preferences|HTTPStorages|"
                        r"WebKit|Saved Application State|Application Scripts|Cookies)/([^/]+)")


def _app_index() -> tuple[dict, dict]:
    """bundle kimliği -> uygulama, ad -> uygulama (kullanıcı ve Apple uygulamaları)."""
    if time.time() - _index["t"] < 120:
        return _index["bids"], _index["names"]
    bids, names = {}, {}
    apps = _bundles()
    for d in SYSTEM_APP_DIRS:
        try:
            apps += [x for x in d.iterdir() if x.suffix == ".app"]
        except OSError:
            pass
    for b in apps:
        info = _info(b)
        bid = str(info.get("CFBundleIdentifier") or "").lower()
        if bid:
            bids.setdefault(bid, b)
        for n in (b.stem, info.get("CFBundleName"), info.get("CFBundleDisplayName"), info.get("CFBundleExecutable")):
            if n and len(str(n)) >= 3:
                names.setdefault(str(n).lower(), b)
    _index.update(t=time.time(), bids=bids, names=names)
    return bids, names


def _cask_apps() -> dict[str, Path]:
    if time.time() - _cask_map["t"] > 600:
        _cask_map.update(t=time.time(), map={tok: Path(p) for p, tok in _casks().items()})
    return _cask_map["map"]


def _by_name(s: str) -> Path | None:
    bids, names = _app_index()
    s = _norm(s.strip()).lower()
    if not s:
        return None
    if s in bids or s in names:
        return bids.get(s) or names.get(s)
    for bid, b in bids.items():  # com.adobe.Photoshop.Helper -> com.adobe.Photoshop
        if s.startswith(bid + "."):
            return b
    return None


def _bundle_of(path: str) -> Path | None:
    """Yolun içinde bulunduğu en dıştaki .app paketi (yardımcı uygulamalar ana uygulamanın simgesini alır)."""
    i = path.find(".app/")
    p = Path(path[: i + 4]) if i >= 0 else Path(path) if path.endswith(".app") else None
    return p if p and p.is_dir() else None


def _plist_program(path: str) -> str | None:
    d = _info_at(Path(path))
    prog = d.get("Program") or (d.get("ProgramArguments") or [None])[0]
    return str(prog) if prog else None


ARCHIVE_EXT = {".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".zst"}
DISK_EXT = {".dmg", ".pkg", ".mpkg", ".iso", ".img", ".hdd", ".vmdk", ".sparseimage", ".sparsebundle"}
MEDIA_EXT = {".mp4", ".mov", ".m4v", ".mkv", ".avi", ".webm", ".mp3", ".wav", ".m4a", ".flac"}
SYSTEM_BIN = ("/System/", "/usr/libexec/", "/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/", "/usr/lib/", "/Library/Apple/")


def _kind(path: str) -> str:
    """Simgesi olmayan bir yolun türü: arayüz buna göre kendi simgesini gösterir."""
    p = Path(path)
    if not os.path.lexists(path):  # ör. kaldırılmış bir programı çalıştırmaya çalışan LaunchAgent
        return "missing"
    ext = p.suffix.lower()
    if ext in ARCHIVE_EXT:
        return "archive"
    if ext in DISK_EXT:
        return "disk"
    if ext in MEDIA_EXT:
        return "media"
    if path.startswith(SYSTEM_BIN):
        return "sys"
    try:
        if p.is_dir():
            return "folder"
        if p.is_file() and (os.access(path, os.X_OK) or "/PrivilegedHelperTools/" in path):
            return "cli"
    except OSError:
        pass
    return "file"


def _resolve(item: dict) -> tuple[list[Path], str]:
    """Bir kaydın ait olabileceği uygulamalar (öncelik sırasıyla) ve asıl yol
    (LaunchAgent/Daemon için çalıştırdığı program)."""
    path = str(item.get("path") or "")
    name = str(item.get("name") or "")
    title = str(item.get("title") or "")
    cands: list = []
    if path.startswith("brew:cask:"):
        return [_cask_apps().get(path[10:])], ""
    if path.startswith(("brew:", "mas:")):
        path = ""
    if path:
        path = os.path.expanduser(path)
        if path.endswith(".plist") and "/Launch" in path:
            prog = _plist_program(path)
            if prog:
                path = prog
            else:
                cands.append(_by_name(Path(path).stem))
        cands.append(_bundle_of(path))
        m = LIB_DIR_RE.search(path)  # ~/Library/Application Support/Steam/... -> Steam
        if m:
            cands.append(_by_name(m.group(1)))
    if name:
        cands.append(_by_name(name))
    m = re.match(r"^App Store güncellemesi: (.+)$", title)
    if m:
        cands.append(_by_name(m.group(1)))
    return [c for i, c in enumerate(cands) if c and c not in cands[:i]], path


def icons(items: list[dict]) -> dict:
    """items: [{key, path?, name?, title?, app?, fallback?}] -> {key: değer}
    değer: "data:image/png..." (uygulama simgesi), "k:<tür>" (cli, sys, file, folder, archive, disk, media
    ya da fallback), None (uygulamaya ait ama simgesi yok), "" (gösterilecek bir şey yok)."""

    def one(it):
        cands, path = _resolve(it)
        for app in cands:  # simgesi olmayan yardımcı paket -> sıradaki aday (ör. ana uygulama)
            png = _icon_png(app)
            if png:
                return it["key"], "data:image/png;base64," + base64.b64encode(png).decode()
        if cands:  # uygulama paketi var ama simgesi yok (Apple'ınkiler simgeyi Assets.car içinde tutar)
            return it["key"], "k:sys" if path.startswith(SYSTEM_BIN) else None
        if path:
            return it["key"], "k:" + _kind(path)
        if it.get("fallback"):
            return it["key"], "k:" + str(it["fallback"])
        return it["key"], None if it.get("app") else ""
    good = [it for it in items[:200] if isinstance(it, dict) and it.get("key")]
    with ThreadPoolExecutor(6) as ex:
        return {"icons": dict(ex.map(one, good))}


# --------------------------------------------------------------------------- ilgili dosyalar
def _app_by_path(path: str) -> Path:
    p = Path(path)
    if p not in _bundles():
        raise ValueError("Bu uygulama listede yok")
    return p


def _norm(name: str) -> str:
    for suf in (".plist", ".savedState", ".binarycookies"):
        if name.endswith(suf):
            name = name[: -len(suf)]
    return name


def related_files(path: str) -> dict:
    app = _app_by_path(path)
    info = _info(app)
    bid = info.get("CFBundleIdentifier", "").lower()
    names = {n.lower() for n in (info.get("CFBundleName"), info.get("CFBundleExecutable"), app.stem) if n}
    names = {n for n in names if len(n) >= 4 and n not in GENERIC_NAMES}
    team = (_sig(str(app)).get("team") or "").lower()

    def match(place: str, entry: str) -> bool:
        n = _norm(entry).lower()
        if bid and (n == bid or n.startswith(bid + ".") or n.endswith("." + bid) or n == "group." + bid):
            return True
        if bid and place in ("Group Containers", "LaunchAgents", "/Library/LaunchAgents", "/Library/LaunchDaemons",
                             "/Library/PrivilegedHelperTools") and bid in n:
            return True
        if team and place == "Group Containers" and n.startswith(team + ".") and any(x in n for x in names):
            return True
        if place.split("/")[-1] in NAME_PLACES and n in names:
            return True
        return False

    user, system = [], []
    if bid:
        for place in USER_PLACES:
            d = HOME / "Library" / place
            try:
                entries = list(d.iterdir())
            except (OSError, PermissionError):
                continue
            for e in entries:
                if match(place, e.name):
                    user.append(str(e))
        for place in SYSTEM_PLACES:
            try:
                entries = list(Path(place).iterdir())
            except (OSError, PermissionError):
                continue
            for e in entries:
                if match(place, e.name):
                    system.append(str(e))
    with ThreadPoolExecutor(6) as ex:
        us = list(ex.map(du_bytes, user))
        ss = list(ex.map(du_bytes, system))
    app_size = du_bytes(app)
    return {
        "path": str(app), "name": info.get("CFBundleName") or app.stem, "bundle_id": bid, "app_size": app_size,
        "files": [{"path": p, "short": short(p), "size": s, "where": Path(p).parent.name} for p, s in zip(user, us)],
        "system": [{"path": p, "size": s} for p, s in zip(system, ss)],
        "total": app_size + sum(us),
    }


def reveal(path: str) -> None:
    app = _app_by_path(path)
    run(["open", "-R", str(app)], timeout=15)


# --------------------------------------------------------------------------- kaldırma
def _finder_trash(path: str) -> None:
    """Yetki gerektiren paketleri Finder üzerinden Çöp Sepeti'ne taşır (Finder gerekirse şifre sorar,
    'Geri Koy' çalışır)."""
    script = f'tell application "Finder" to delete (POSIX file {json.dumps(path)} as alias)'
    rc, out, err = run(["osascript", "-e", script], timeout=120, merge_err=True)
    if rc != 0:
        raise PermissionError(out.strip()[-200:] or "Finder Çöp Sepeti'ne taşıyamadı")


def uninstall(path: str, files: list[str]) -> dict:
    app = _app_by_path(path)
    info = _info(app)
    blocked = _blocker(app, info, _sig(str(app)))
    if blocked:
        raise PermissionError(blocked)
    if any(r.startswith(str(app) + "/") for r in _running_paths()):
        raise RuntimeError(f"{app.stem} açık. Önce uygulamadan çıkın (⌘Q), sonra tekrar deneyin.")
    allowed = {f["path"]: f["size"] for f in related_files(str(app))["files"]}
    bad = [f for f in files if f not in allowed]
    if bad:
        raise PermissionError("Listede olmayan dosya: " + short(bad[0]))

    moved, failed, freed = [], [], 0
    for f in files:
        try:
            move_to_trash(f)
            moved.append(f)
            freed += allowed[f]
        except Exception as e:
            failed.append(f"{short(f)}: {e}")
    app_size = du_bytes(app)
    try:
        move_to_trash(str(app))
    except PermissionError:
        _finder_trash(str(app))
    freed += app_size

    note = ""
    casks = _casks()
    tok = casks.get(str(app))
    if tok and which("brew"):  # Homebrew kaydını da temizle (dosyalar zaten Çöp Sepeti'nde)
        rc, out, _ = run([which("brew"), "uninstall", "--cask", tok], timeout=180, merge_err=True)
        note = f"Homebrew kaydı silindi ({tok})" if rc == 0 else f"Homebrew kaydı silinemedi; Terminal: brew uninstall --cask {tok}"
    with _size_lock:
        _size_cache.pop(str(app), None)
    return {"moved": len(moved) + 1, "freed": freed, "failed": failed, "note": note}


# --------------------------------------------------------------------------- disk haritası
_disk = {"running": False, "result": None, "started": 0.0}


def measure_home(measure) -> list[dict]:
    # ~/Library ayrıca ölçülür; iki kez ölçmemek için burada atlanır
    try:
        kids = [k for k in HOME.iterdir() if k.name != "Library"]
    except OSError:
        return []
    with ThreadPoolExecutor(6) as ex:
        sizes = list(ex.map(lambda k: 0 if k.is_symlink() or k.name == ".Trash" else du_bytes(k, timeout=600), kids))
    return [{"path": str(k), "short": short(str(k)), "size": b} for k, b in zip(kids, sizes) if b]


def disk_summary(start: bool = False) -> dict:
    """Ev klasörü ve ~/Library'nin en büyük alt klasörleri. Arka planda ölçülür."""
    if start and not _disk["running"]:
        _disk["running"] = True
        _disk["started"] = time.time()

        def job():
            try:
                def measure(root: Path) -> list[dict]:
                    try:
                        kids = [k for k in root.iterdir() if not k.is_symlink() and k.name not in (".Trash",)]
                    except OSError:
                        kids = []
                    with ThreadPoolExecutor(6) as ex:  # her klasör ayrı ölçülür: biri takılsa da diğerleri gelir
                        sizes = list(ex.map(lambda k: du_bytes(k, timeout=600), kids))
                    return sorted(({"path": str(k), "short": short(str(k)), "size": b} for k, b in zip(kids, sizes) if b),
                                  key=lambda r: -r["size"])
                lib = measure(HOME / "Library")
                home = [r for r in measure_home(measure) if r["path"] != str(HOME / "Library")]
                home.append({"path": str(HOME / "Library"), "short": "~/Library", "size": sum(r["size"] for r in lib)})
                home.sort(key=lambda r: -r["size"])
                st = os.statvfs("/")
                _disk["result"] = {"home": home[:14], "library": lib[:14], "time": time.time(),
                                   "disk": {"total": st.f_blocks * st.f_frsize, "free": st.f_bavail * st.f_frsize}}
            finally:
                _disk["running"] = False
        threading.Thread(target=job, daemon=True).start()
    return {"running": _disk["running"], "result": _disk["result"], "started": _disk["started"],
            "grandperspective": os.path.exists("/Applications/GrandPerspective.app")}


def open_in_grandperspective(path: str) -> None:
    p = Path(path).expanduser()
    if not p.is_dir() or not (str(p).startswith(str(HOME)) or str(p) == "/"):
        raise ValueError("Geçersiz klasör")
    rc, out, err = run(["open", "-a", "GrandPerspective", str(p)], timeout=15, merge_err=True)
    if rc != 0:
        raise RuntimeError(out.strip() or "GrandPerspective açılamadı")
