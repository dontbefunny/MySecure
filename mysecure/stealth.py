"""Sessiz gözlem karşılaştırması.

Crop Helper, MySecure ve Claude'dan bağımsız olarak rastgele zamanlarda sistemin
anlık görüntüsünü alır. Burada bu görüntüler ikiye ayrılır:

  * sessiz   : MySecure kapalı, Claude ve izleme araçları (Etkinlik Monitörü vb.) çalışmıyor
  * izlenen  : MySecure açık veya bir izleme aracı çalışıyor

Kendini izlendiğinde gizleyen bir yazılım bu iki grup arasında fark bırakır:
yalnızca sessizken görünen işlemler, izlenince düşen işlemci kullanımı,
yalnızca sessizken kurulan ağ bağlantıları, gelip giden başlangıç öğeleri.
"""
from __future__ import annotations

import json
import os
import subprocess
import time
from collections import defaultdict
from pathlib import Path

from .util import DATA_DIR, HOME, sign_info

SNAP_DIR = None  # kurulum kaydından okunur (gözlemcinin adı kullanıcıya göre değişir)
INFO_FILE = DATA_DIR / "observer.json"
LEGACY_INFO = DATA_DIR / "crophelper.json"
SESSIONS_FILE = DATA_DIR / "sessions.json"
BUILD_BIN = Path(__file__).resolve().parent.parent / "stealth" / "CropHelper"

SYSTEM_PREFIXES = ("/System/", "/usr/libexec/", "/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/", "/Library/Apple/", "/usr/lib/")
MONITOR_NAMES = {
    "activity monitor", "top", "htop", "btop", "lsof", "nettop", "fs_usage", "dtrace", "instruments", "console",
    "wireshark", "little snitch", "littlesnitch", "knockknock", "oversight", "reikey",
    "malwarebytes", "clamscan", "clamd", "freshclam", "yara", "procmon", "objective-see", "taskexplorer",
    "codesign", "spctl", "sudo",
}
CLAUDE_NAMES = {"claude", "claude helper", "claude helper (renderer)", "claude helper (gpu)"}


# ------------------------------------------------------------------ oturum kaydı
def mark_session(start: float, last: float):
    """MySecure açık olduğu zaman aralıklarını kaydeder (server.py çağırır)."""
    try:
        s = json.loads(SESSIONS_FILE.read_text())
    except Exception:
        s = []
    if s and abs(s[-1]["start"] - start) < 1:
        s[-1]["last"] = last
    else:
        s.append({"start": start, "last": last})
    SESSIONS_FILE.write_text(json.dumps(s[-500:]))


def _sessions() -> list[tuple[float, float]]:
    try:
        return [(x["start"] - 60, x["last"] + 60) for x in json.loads(SESSIONS_FILE.read_text())]
    except Exception:
        return []


# ------------------------------------------------------------------ yükleme
def snap_dir() -> Path:
    if SNAP_DIR:
        return Path(SNAP_DIR)
    info = _info()
    if info.get("data_dir"):
        return Path(info["data_dir"]) / "cache"
    return HOME / "Library/Application Support/CropHelper/cache"


def load_snapshots(limit: int = 600) -> list[dict]:
    d = snap_dir()
    if not d.exists():
        return []
    out = []
    for f in sorted(d.glob("*.json"))[-limit:]:
        try:
            out.append(json.loads(f.read_text()))
        except Exception:
            continue
    return out


def classify(snap: dict, sessions) -> dict:
    names = {(p.get("name") or "").lower() for p in snap["procs"]}
    names |= {os.path.basename(p.get("path") or "").lower() for p in snap["procs"]}
    monitors = sorted(n for n in names if n in MONITOR_NAMES or any(m in n for m in ("little snitch", "malwarebytes")))
    mysecure = any(a <= snap["time"] <= b for a, b in sessions)
    claude = bool(names & CLAUDE_NAMES)
    watchers = (["MySecure"] if mysecure else []) + monitors + (["Claude"] if claude else [])
    if mysecure or monitors:
        kind = "watched"
    elif claude:
        kind = "claude"
    else:
        kind = "quiet"
    return {"kind": kind, "watchers": watchers}


def take_watched_snapshot() -> bool:
    """MySecure açıkken (izlenen) bir karşılaştırma görüntüsü alır."""
    info = _info()
    binp = info.get("path") if info and os.path.exists(info.get("path", "")) else str(BUILD_BIN)
    if not os.path.exists(binp):
        raise FileNotFoundError("Gözlemci bulunamadı; önce stealth/install.sh çalıştırın")
    subprocess.run([binp, "--now", "--no-shots"], timeout=60, capture_output=True)
    return True


def _info() -> dict:
    for f in (INFO_FILE, LEGACY_INFO):
        try:
            c = json.loads(Path(f).read_text())
            c.setdefault("name", "Crop Helper")
            return c
        except Exception:
            continue
    return {}


def _signer_level(path: str) -> tuple[int, str]:
    if not path or not os.path.exists(path):
        return 5, "dosyası diskte yok"
    si = sign_info(path)
    if si["apple"]:
        return 1, "Apple"
    if not si["signed"]:
        return 5, "imzasız"
    if si["adhoc"]:
        return 4, "yalnızca ad-hoc imzalı"
    if not si["valid"]:
        return (3, "imzalı (uygulama güncellenmiş olabilir)") if si.get("team") else (4, "imzası doğrulanamadı")
    return 3, si.get("authority") or "imzalı"


# ------------------------------------------------------------------ analiz
def analyze() -> dict:
    snaps = load_snapshots()
    sessions = _sessions()
    info = _info()
    for s in snaps:
        s["_c"] = classify(s, sessions)

    quiet = [s for s in snaps if s["_c"]["kind"] == "quiet"]
    watched = [s for s in snaps if s["_c"]["kind"] == "watched"]
    claude_only = [s for s in snaps if s["_c"]["kind"] == "claude"]
    baseline_note = ""
    if len(quiet) < 3 and claude_only:
        quiet = quiet + claude_only
        baseline_note = "Tamamen sessiz görüntü az olduğu için yalnızca Claude'un açık olduğu anlar da 'sessiz' sayıldı."

    findings: list[dict] = []

    def add(level, title, detail, path=None):
        findings.append({"level": level, "title": title, "detail": detail, "path": path})

    # 1) Kendini doğrulama
    if info:
        bad = [s for s in snaps if s.get("self", {}).get("sha256") and s["self"]["sha256"] != info["sha256"]
               and s["self"].get("path") == info["path"]]
        if bad:
            add(5, f"{info['name']} (gözlemci) dosyası DEĞİŞTİRİLMİŞ",
                f"{len(bad)} görüntüde yardımcının parmak izi kurulumdakinden farklı. Biri gözlemciye müdahale etmiş olabilir.\n"
                f"Beklenen: {info['sha256']}\nGörülen: {bad[-1]['self']['sha256']}", info["path"])
        cur = None
        if os.path.exists(info["path"]):
            import hashlib
            cur = hashlib.sha256(Path(info["path"]).read_bytes()).hexdigest()
        if cur and cur != info["sha256"]:
            add(5, f"{info['name']} (gözlemci) kurulu dosyası değişmiş", f"Beklenen {info['sha256']}\nŞu an {cur}", info["path"])
        elif not os.path.exists(info["path"]):
            add(4, f"{info['name']} (gözlemci) dosyası silinmiş", "Kurulu gözlemci bulunamadı. Siz kaldırmadıysanız biri silmiş olabilir.", info["path"])
        plist = info.get("plist")
        if plist and not os.path.exists(plist):
            add(4, f"{info['name']} (gözlemci) zamanlaması kaldırılmış", "Başlangıç öğesi (LaunchAgent) yok; gözlemci artık otomatik çalışmıyor.", plist)

    # Zamanlama boşlukları (gözlemci durdurulmuş olabilir; uyku da sebep olabilir)
    sched = [s["time"] for s in snaps if s.get("trigger") == "scheduled"]
    gaps = sorted(((b - a) for a, b in zip(sched, sched[1:])), reverse=True)

    # Gözlemcinin kendisi (her ad/sürüm) karşılaştırmaya girmesin
    own_paths = {s.get("self", {}).get("path") for s in snaps} | {info.get("path"), str(BUILD_BIN)}
    if len(quiet) >= 1 and len(watched) >= 1:
        def stats(group):
            seen = defaultdict(int)
            cpu = defaultdict(list)
            conns = defaultdict(set)
            for s in group:
                pid2path = {}
                here = set()
                for p in s["procs"]:
                    path = p.get("path") or ""
                    if not path or path.startswith(SYSTEM_PREFIXES) or path in own_paths:
                        continue
                    pid2path[p["pid"]] = path
                    here.add(path)
                    cpu[path].append(p.get("cpu", 0))
                for path in here:
                    seen[path] += 1
                for c in s.get("conns", []):
                    path = pid2path.get(c["pid"])
                    if path and c["state"] == "ESTABLISHED":
                        host = c["remote"].rsplit(":", 1)[0]
                        conns[path].add(host)
            return seen, cpu, conns

        q_seen, q_cpu, q_conn = stats(quiet)
        w_seen, w_cpu, w_conn = stats(watched)

        # 2) Yalnızca sessizken çalışan programlar
        for path, n in sorted(q_seen.items(), key=lambda x: -x[1]):
            if path in w_seen:
                continue
            lvl, signer = _signer_level(path)
            if lvl == 1:
                continue
            if n >= 3 and lvl < 5:
                lvl += 1
            add(lvl, f"Yalnızca sessizken çalışıyor: {os.path.basename(path)}",
                f"{n}/{len(quiet)} sessiz görüntüde var, {len(watched)} izlenen görüntünün hiçbirinde yok.\n"
                f"İmza: {signer}\nYol: {path}\n"
                "Not: Gece yedeklemeleri, güncelleyiciler gibi zamanlanmış işler de böyle görünebilir.", path)

        # 3) İzlenince işlemci kullanımı düşenler (ör. kripto madenciliği)
        for path, vals in q_cpu.items():
            if path not in w_cpu or len(vals) < 2:
                continue
            qa = sum(vals) / len(vals)
            wa = sum(w_cpu[path]) / len(w_cpu[path])
            if qa >= 15 and wa < qa / 3:
                lvl, signer = _signer_level(path)
                if lvl == 1:
                    continue
                add(max(lvl, 3), f"İzlenince yavaşlıyor: {os.path.basename(path)}",
                    f"Sessizken ortalama %{qa:.0f} işlemci, izlenirken %{wa:.0f}.\nİmza: {signer}\nYol: {path}\n"
                    "Kendini gizleyen kripto madencileri böyle davranır; ama kullanıcı etkinliğine bağlı normal programlar da olabilir.", path)

        # 4) Yalnızca sessizken kurulan ağ bağlantıları
        for path, hosts in q_conn.items():
            extra = hosts - w_conn.get(path, set())
            if not extra or path not in w_seen:
                continue  # hiç izlenmeyenler zaten 2. maddede
            lvl, signer = _signer_level(path)
            if lvl == 1 or len(extra) < 3:
                continue
            add(min(lvl, 3), f"Sessizken farklı sunuculara bağlanıyor: {os.path.basename(path)}",
                f"Yalnızca sessiz anlarda görülen {len(extra)} adres: {', '.join(sorted(extra)[:8])}\nİmza: {signer}\nYol: {path}", path)

    # 5) Gelip giden / değişen başlangıç öğeleri
    history = defaultdict(list)
    all_items = {l["path"] for t in snaps for l in t.get("launch", [])}
    for s in snaps:
        present = {l["path"]: l for l in s.get("launch", [])}
        for p in all_items:
            history[p].append((s["time"], present.get(p)))
    for p, seq in history.items():
        states = [x is not None for _, x in seq]
        flips = sum(1 for a, b in zip(states, states[1:]) if a != b)
        mtimes = {x["mtime"] for _, x in seq if x}
        if flips >= 2:
            add(4, f"Gelip giden başlangıç öğesi: {os.path.basename(p)}",
                f"Bu öğe görüntüler arasında {flips} kez kaybolup yeniden ortaya çıktı. Zararlılar tespit edilmemek için böyle davranabilir.", p)
        elif flips == 1 and states[-1]:
            add(3, f"Yeni başlangıç öğesi: {os.path.basename(p)}", "Gözlem süresinde eklendi. Yeni bir program kurduysanız normaldir.", p)
        elif len(mtimes) >= 3:
            add(3, f"Sürekli değişen başlangıç öğesi: {os.path.basename(p)}", f"{len(mtimes)} farklı değişiklik zamanı görüldü.", p)

    # 6) Sürekli açık koruma araçları kapatıldı mı? (LuLu / BlockBlock)
    guards = {"LuLu": ("lulu",), "BlockBlock": ("blockblock",)}
    for title, keys in guards.items():
        seq = [(s["time"], any(any(k in (p.get("name") or "").lower() or k in (p.get("path") or "").lower() for k in keys)
                               for p in s["procs"])) for s in snaps]
        if not any(v for _, v in seq):
            continue
        downs = [t for (t0, a), (t, b) in zip(seq, seq[1:]) if a and not b]
        if downs:
            still = not seq[-1][1]
            add(5 if still else 4, f"{title} {'kapalı' if still else 'bir süre kapanmış'}",
                f"{title} daha önce çalışıyordu ama {len(downs)} kez kapalı görüldü (ilk: {time.strftime('%d.%m %H:%M', time.localtime(downs[0]))})."
                + (" Şu an da kapalı." if still else " Sonra yeniden açılmış.")
                + "\nSiz kapatmadıysanız zararlı yazılımlar önce bu tür koruma araçlarını durdurmaya çalışır.")

    findings.sort(key=lambda f: -f["level"])
    shots = [s.get("shots") for s in snaps if s.get("shots") is not None and s.get("trigger") == "scheduled"]
    return {
        "installed": bool(info),
        "install_script": str(BUILD_BIN.parent / "install.sh").replace(str(Path.home()), "~", 1),
        "info": info,
        "counts": {"total": len(snaps), "quiet": len(quiet), "watched": len(watched), "claude": len(claude_only)},
        "first": snaps[0]["time"] if snaps else None,
        "last": snaps[-1]["time"] if snaps else None,
        "max_gap_h": round(gaps[0] / 3600, 1) if gaps else None,
        "shots_ok": sum(1 for x in shots if x and all(x)),
        "shots_total": len(shots),
        "baseline_note": baseline_note,
        "ready": len(quiet) >= 3 and len(watched) >= 2,
        "findings": findings,
        "timeline": [{"t": s["time"], "k": s["_c"]["kind"], "w": s["_c"]["watchers"]} for s in snaps[-200:]],
    }
