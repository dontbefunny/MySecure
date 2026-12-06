"""Gizlilik: tarayıcı geçmişi ve çerezler, son kullanılan öğeler, indirme kaydı.

Yalnızca tarayıcıların kullanıcı klasöründeki kendi dosyalarına dokunur ve tarayıcı
kapalıyken çalışır. macOS'un kendi kayıtları (Safari, Son Öğeler, indirme kaydı)
için yalnızca rapor verir ve Apple'ın kendi menüsünü gösterir.
"""
from __future__ import annotations

import glob
import os
import sqlite3
from pathlib import Path

from .util import HOME, move_to_trash, run

AS = HOME / "Library/Application Support"
CHROMIUM = [
    ("chrome", "Google Chrome", AS / "Google/Chrome", "Google Chrome"),
    ("brave", "Brave", AS / "BraveSoftware/Brave-Browser", "Brave Browser"),
    ("edge", "Microsoft Edge", AS / "Microsoft Edge", "Microsoft Edge"),
    ("vivaldi", "Vivaldi", AS / "Vivaldi", "Vivaldi"),
    ("arc", "Arc", AS / "Arc/User Data", "Arc"),
]
HISTORY_FILES = ["History", "History-journal", "Visited Links", "Top Sites", "Top Sites-journal", "Shortcuts",
                 "Shortcuts-journal"]
COOKIE_FILES = ["Cookies", "Cookies-journal", "Network/Cookies", "Network/Cookies-journal"]


def _q(db: Path, sql: str) -> int | None:
    if not db.exists():
        return None
    try:
        con = sqlite3.connect(f"file:{db}?mode=ro&immutable=1", uri=True, timeout=2)
        try:
            return con.execute(sql).fetchone()[0]
        finally:
            con.close()
    except Exception:
        return None


def _sum(vals: list) -> int | None:
    vals = [v for v in vals if v is not None]
    return sum(vals) if vals else None


def _lbl(n: int | None, unit: str) -> str:
    return f"{n:,} {unit}".replace(",", ".") if n is not None else "sayılamadı (macOS izin vermedi)"


def _running() -> str:
    rc, out, _ = run(["ps", "-axo", "comm="], timeout=10)
    return out


def _profiles(root: Path) -> list[Path]:
    return [p for p in (root / "Default", *sorted(root.glob("Profile *"))) if p.is_dir()]


def _size(files: list[Path]) -> int:
    return sum(f.stat().st_size for f in files if f.exists())


def _chromium_files(root: Path, kind: str) -> list[Path]:
    names = HISTORY_FILES if kind == "history" else COOKIE_FILES
    return [p / n for p in _profiles(root) for n in names if (p / n).exists()]


def _proc_running(procs: str, name: str) -> bool:
    return f"/{name}.app/Contents/MacOS/{name}" in procs


def status() -> dict:
    procs = _running()
    items = []
    for key, name, root, proc in CHROMIUM:
        if not root.is_dir():
            continue
        profs = _profiles(root)
        run_ = _proc_running(procs, proc)
        hist = _sum([_q(p / "History", "SELECT count(*) FROM urls") for p in profs])
        ck_dbs = [p / c for p in profs for c in ("Network/Cookies", "Cookies") if (p / c).exists()]
        sites = _sum([_q(db, "SELECT count(DISTINCT host_key) FROM cookies") for db in ck_dbs])
        items.append({"id": f"{key}:history", "browser": name, "kind": "history", "title": f"{name} geçmişi",
                      "count": hist, "count_label": _lbl(hist, "adres"), "size": _size(_chromium_files(root, "history")),
                      "running": run_, "clearable": True, "profiles": len(profs),
                      "note": "Ziyaret ettiğiniz siteler, sık ziyaret edilenler ve adres çubuğu önerileri. Yer imleri ve kayıtlı şifreler silinmez."})
        items.append({"id": f"{key}:cookies", "browser": name, "kind": "cookies", "title": f"{name} çerezleri",
                      "count": sites, "count_label": _lbl(sites, "site"), "size": _size(_chromium_files(root, "cookies")),
                      "running": run_, "clearable": True, "profiles": len(profs),
                      "note": "Sitelerin sizi tanıması için bıraktığı kayıtlar. Silinirse tüm sitelerden çıkış yapılır; Google hesabınızla senkronizasyon da yeniden giriş ister."})
    ff = sorted(Path(p) for p in glob.glob(str(AS / "Firefox/Profiles/*")) if os.path.isdir(p))
    if ff:
        run_ = "/Firefox.app/Contents/MacOS/firefox" in procs
        hist = _sum([_q(p / "places.sqlite", "SELECT count(*) FROM moz_places WHERE last_visit_date IS NOT NULL") for p in ff])
        sites = _sum([_q(p / "cookies.sqlite", "SELECT count(DISTINCT host) FROM moz_cookies") for p in ff])
        items.append({"id": "firefox:history", "browser": "Firefox", "kind": "history", "title": "Firefox geçmişi",
                      "count": hist, "count_label": _lbl(hist, "adres"), "size": 0, "running": run_,
                      "clearable": False, "how": "Firefox › History › Clear Recent History…",
                      "note": "Firefox geçmişi yer imleriyle aynı dosyada durduğu için MySecure buna dokunmaz; Firefox'un kendi menüsünü kullanın."})
        ck = [p / n for p in ff for n in ("cookies.sqlite", "cookies.sqlite-wal") if (p / n).exists()]
        items.append({"id": "firefox:cookies", "browser": "Firefox", "kind": "cookies", "title": "Firefox çerezleri",
                      "count": sites, "count_label": _lbl(sites, "site"), "size": _size(ck), "running": run_,
                      "clearable": True, "note": "Silinirse tüm sitelerden çıkış yapılır."})
    # Safari: Apple'ın kendi uygulaması, iCloud ile eşitlenir -> yalnızca rapor
    sh = _q(HOME / "Library/Safari/History.db", "SELECT count(*) FROM history_items")
    items.append({"id": "safari:history", "browser": "Safari", "kind": "history", "title": "Safari geçmişi ve çerezleri",
                  "count": sh, "count_label": f"{sh:,} adres".replace(",", ".") if sh is not None else "okunamadı (Tam Disk Erişimi gerekir)",
                  "size": 0, "running": False, "clearable": False, "how": "Safari › History › Clear History… (çerezler: Safari › Settings › Privacy › Manage Website Data…)",
                  "note": "Safari geçmişi iCloud ile diğer Apple cihazlarınıza eşitlenir. Dosyayı silmek yerine Safari'nin kendi menüsü tüm cihazlardan temizler."})
    # Son kullanılan öğeler
    sfl = HOME / "Library/Application Support/com.apple.sharedfilelist"
    try:
        recents = len(list(sfl.glob("com.apple.LSSharedFileList.ApplicationRecentDocuments/*.sfl*")))
        if not recents and not os.access(sfl, os.R_OK):
            recents = None
    except OSError:
        recents = None
    items.append({"id": "macos:recents", "browser": "macOS", "kind": "recents", "title": "Son kullanılan öğeler",
                  "count": recents, "count_label": f"{recents} uygulamanın son belgeler listesi" if recents is not None else "sayılamadı (macOS izin vermedi)", "size": 0, "running": False,
                  "clearable": False, "how": "Apple menüsü  › Recent Items › Clear Menu",
                  "note": "Apple menüsündeki ve uygulamaların 'Open Recent' listelerindeki dosyalar. macOS'un kendi menüsüyle temizlemek en güvenlisi."})
    # İndirme kaydı (macOS her indirilen dosyanın nereden geldiğini saklar)
    qdb = HOME / "Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"
    qn = _q(qdb, "SELECT count(*) FROM LSQuarantineEvent")
    items.append({"id": "macos:downloads", "browser": "macOS", "kind": "downloads", "title": "İndirme geçmişi kaydı",
                  "count": qn, "count_label": f"{qn:,} kayıt".replace(",", ".") if qn is not None else "okunamadı",
                  "size": 0, "running": False, "clearable": False,
                  "how": "Bu kayıt macOS'un güvenlik sistemine (Gatekeeper) aittir; MySecure bilerek dokunmaz.",
                  "note": "İndirdiğiniz her dosyanın hangi siteden geldiği burada tutulur; tarayıcı geçmişini silseniz de kalır. Bilmeniz için gösteriliyor."})
    return {"items": items}


def clear(item_id: str) -> str:
    it = next((x for x in status()["items"] if x["id"] == item_id), None)
    if not it:
        raise ValueError("Bilinmeyen öğe")
    if not it["clearable"]:
        raise PermissionError("Bu öğe MySecure tarafından temizlenmez: " + it.get("how", ""))
    if it["running"]:
        raise RuntimeError(f"{it['browser']} açık. Önce tarayıcıdan tamamen çıkın (⌘Q), sonra tekrar deneyin.")
    key, kind = item_id.split(":")
    if key == "firefox":
        files = [p / n for p in sorted(Path(x) for x in glob.glob(str(AS / "Firefox/Profiles/*")))
                 for n in ("cookies.sqlite", "cookies.sqlite-wal", "cookies.sqlite-shm") if (p / n).exists()]
    else:
        root = next(r for k, _, r, _ in CHROMIUM if k == key)
        files = _chromium_files(root, kind)
    n = 0
    for f in files:
        try:
            move_to_trash(str(f))
        except PermissionError:
            raise PermissionError("macOS bu tarayıcının dosyalarına erişim izni vermedi. System Settings › Privacy & Security › "
                                  "Full Disk Access › MySecure'u açın (veya macOS sorduğunda 'Allow' deyin) ve tekrar deneyin.")
        n += 1
    return f"{it['title']} temizlendi ({n} dosya Çöp Sepeti'ne taşındı)"
