"""Bakım görevleri: yalnızca Apple'ın kendi komutları.

MySecure işletim sistemine kendi yöntemleriyle müdahale etmez; macOS'un sunduğu
bakım komutlarını tek tuşla çalıştırır. Yönetici izni gerekenlerde şifreyi macOS'un
kendi penceresi sorar (MySecure şifreyi hiç görmez).
"""
from __future__ import annotations

import json
import re
import threading
import time

from .util import DATA_DIR, L, T, run

STATE_FILE = DATA_DIR / "maint.json"
LSREGISTER = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"

TASKS = [
    {"key": "verify_disk", "title": "Diski doğrula", "admin": False, "minutes": "1",
     "desc": "Başlangıç diskinin dosya sistemini Apple'ın Disk İzlencesi aracıyla denetler. Hiçbir şeyi değiştirmez.",
     "cmd": ["diskutil", "verifyVolume", "/"]},
    {"key": "flush_dns", "title": "DNS önbelleğini temizle", "admin": True, "minutes": "<1",
     "desc": "Bir site açılmıyor ya da eski adrese gidiyorsa işe yarar. Zararsızdır; macOS önbelleği hemen yeniden doldurur.",
     "shell": "dscacheutil -flushcache; killall -HUP mDNSResponder"},
    {"key": "launchservices", "title": "'Birlikte Aç' menüsünü onar", "admin": False, "minutes": "1",
     "desc": "Sağ tık › Open With menüsündeki yinelenen veya silinmiş uygulamaları temizler. Varsayılan uygulama seçimleriniz korunur.",
     "cmd": [LSREGISTER, "-kill", "-r", "-domain", "local", "-domain", "system", "-domain", "user"]},
    {"key": "quicklook", "title": "Quick Look önbelleğini sıfırla", "admin": False, "minutes": "<1",
     "desc": "Boşluk tuşuyla önizleme bozuk ya da eski görüntü gösteriyorsa düzeltir. Önizleme küçük resimlerinde dosya içeriği saklandığı için gizliliğe de katkı sağlar.",
     "cmd": ["qlmanage", "-r", "cache"]},
    {"key": "spotlight", "title": "Spotlight'ı yeniden dizinle", "admin": True, "minutes": "30-120",
     "desc": "Spotlight arama sonuçları eksik veya hatalıysa kullanın. Dikkat: dizinleme bitene kadar işlemci yoğun çalışır ve Mac ısınabilir; gerekmedikçe çalıştırmayın.",
     "shell": "mdutil -E /"},
    {"key": "tm_snapshots", "title": "Time Machine yerel anlık görüntülerini sil", "admin": True, "minutes": "<1",
     "desc": "Time Machine'in diskte tuttuğu geçici yedekleri siler ve yerini hemen boşaltır. Harici diskteki asıl yedeklere dokunmaz.",
     "shell": "tmutil deletelocalsnapshots /"},
]
_by_key = {t["key"]: t for t in TASKS}
_lock = threading.Lock()
_running: set[str] = set()


def _load() -> dict:
    try:
        return json.loads(STATE_FILE.read_text())
    except Exception:
        return {}


def _save(d: dict):
    DATA_DIR.mkdir(exist_ok=True)
    STATE_FILE.write_text(json.dumps(d, ensure_ascii=False, indent=1))


def _snapshot_count() -> int:
    rc, out, _ = run(["tmutil", "listlocalsnapshots", "/"], timeout=20)
    return len(re.findall(r"com\.apple\.TimeMachine\.", out))


def status() -> dict:
    st = _load()
    snaps = _snapshot_count()
    tasks = []
    for t in TASKS:
        d = {k: t[k] for k in ("key", "title", "desc", "admin", "minutes")}
        d["last"] = st.get(t["key"])
        d["running"] = t["key"] in _running
        if t["key"] == "tm_snapshots":
            d["disabled"] = "" if snaps else "Diskte yerel anlık görüntü yok"
            d["extra"] = f"{snaps} anlık görüntü" if snaps else ""
        tasks.append(d)
    return {"tasks": tasks}


def start(key: str) -> str:
    t = _by_key.get(key)
    if not t:
        raise ValueError("Bilinmeyen bakım görevi")
    with _lock:
        if key in _running:
            raise RuntimeError("Bu görev zaten çalışıyor")
        _running.add(key)

    def job():
        t0 = time.time()
        if t["admin"]:
            prompt = L(f"MySecure: '{t['title']}' için yönetici izni gerekiyor.",
                       f"MySecure needs administrator permission for '{T(t['title'])}'.")
            script = f"do shell script {json.dumps(t['shell'])} with prompt {json.dumps(prompt)} with administrator privileges"
            rc, out, _ = run(["osascript", "-e", script], timeout=600, merge_err=True)
            if rc != 0 and "-128" in out:
                out, rc = "Şifre penceresi iptal edildi", 1
        else:
            rc, out, _ = run(t["cmd"], timeout=900, merge_err=True)
        lines = [l for l in out.strip().splitlines() if l.strip()]
        with _lock:
            st = _load()
            st[key] = {"time": time.time(), "ok": rc == 0, "secs": round(time.time() - t0),
                       "output": "\n".join(lines[-6:])[:600]}
            _save(st)
            _running.discard(key)
    threading.Thread(target=job, daemon=True).start()
    return f"Başladı: {t['title']}" + (" (macOS şifre isteyecek)" if t["admin"] else "")
