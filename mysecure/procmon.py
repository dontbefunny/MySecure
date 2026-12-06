"""Canlı işlem analizi: çalışan her işlemi 1-5 arası şüphe seviyesiyle puanlar.

Seviyeler
  1  Apple sistem işlemi (mühürlü sistem bölümünden) - şüphe yok
  2  İmzalı, tanınan geliştirici, normal konum ve kaynak kullanımı
  3  Küçük işaretler: yüksek CPU/RAM, ad-hoc imza, ağa açık port, alışılmadık ama yaygın konum
  4  Ciddi işaretler: imzasız, imzası bozuk, şüpheli klasörden çalışıyor, dosyası silinmiş
  5  Tehlike: bilinen zararlı ismi, Apple işlemi taklidi, tarayıcı tehdit eşleşmesi, /tmp'den imzasız
"""
from __future__ import annotations

import json
import os
import pwd
import re
import time
from concurrent.futures import ThreadPoolExecutor

from .scanner import DEV_PATH_RE, HIDDEN_COMPONENT_RE, KNOWN_BAD_RE, _listening_ports
from .util import DATA_DIR, HOME, run, sign_info

SYSTEM_PREFIXES = ("/System/", "/usr/libexec/", "/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/", "/Library/Apple/", "/usr/lib/")
KERNEL_NAMES = {"kernel_task", "launchd"}
APPLE_NAMES = {
    "kernel_task", "launchd", "windowserver", "mds", "mds_stores", "mdworker", "mdworker_shared", "syslogd", "coreaudiod",
    "cfprefsd", "trustd", "securityd", "sshd", "loginwindow", "finder", "dock", "systemuiserver", "softwareupdated",
    "xprotect", "xprotectservice", "spotlight", "controlcenter", "nsurlsessiond", "configd", "powerd", "logd", "opendirectoryd",
    "airportd", "bluetoothd", "locationd", "notifyd", "distnoted", "usernoted", "tccd", "syspolicyd", "amfid", "runningboardd",
    "coreservicesd", "lsd", "rapportd", "sharingd", "cloudd", "bird", "photoanalysisd", "safari", "mail", "keychain access",
}
UNUSUAL_DIR_RE = re.compile(r"^(/tmp/|/private/tmp/|/var/tmp/|/private/var/tmp/|/Users/Shared/)|/Downloads/|/\.Trash/|^/Library/Caches/|/Library/Caches/")
LEVEL_NAMES = {1: "Güvenli", 2: "Düşük", 3: "Dikkat", 4: "Şüpheli", 5: "Tehlikeli"}


import ctypes
import ctypes.util

_libproc = ctypes.CDLL(ctypes.util.find_library("proc") or "/usr/lib/libproc.dylib")
_libproc.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]


def pid_path(pid: int) -> str | None:
    """Gerçek çalıştırılabilir dosya yolu (işlem kendi adını değiştirse bile)."""
    buf = ctypes.create_string_buffer(4096)
    n = _libproc.proc_pidpath(pid, buf, 4096)
    return buf.value.decode(errors="replace") if n > 0 else None


def _users() -> dict[int, str]:
    out = {}
    for p in pwd.getpwall():
        out[p.pw_uid] = p.pw_name
    return out


def _established_by_pid() -> dict[int, set[str]]:
    rc, out, _ = run(["lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED"], timeout=20)
    res: dict[int, set[str]] = {}
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 9 or "->" not in parts[8]:
            continue
        remote = parts[8].split("->", 1)[1]
        host = remote.rsplit(":", 1)[0].strip("[]")
        if host.startswith(("127.", "::1", "localhost", "fe80")):
            continue
        try:
            res.setdefault(int(parts[1]), set()).add(host)
        except ValueError:
            pass
    return res


TRUST_FILE = DATA_DIR / "trusted_procs.json"


def file_sha256(path: str) -> str | None:
    import hashlib
    try:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def load_trusted() -> dict[str, str]:
    try:
        return json.loads(TRUST_FILE.read_text())
    except Exception:
        return {}


def trust(path: str) -> str:
    """Dosyayı mevcut parmak iziyle güvenilir listesine ekler."""
    h = file_sha256(path)
    if not h:
        raise FileNotFoundError("Dosya okunamadı")
    t = load_trusted()
    t[path] = h
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    TRUST_FILE.write_text(json.dumps(t, indent=1))
    return h


def untrust(path: str):
    t = load_trusted()
    t.pop(path, None)
    TRUST_FILE.write_text(json.dumps(t, indent=1))


def _malware_paths() -> set[str]:
    try:
        rep = json.loads((DATA_DIR / "last_report.json").read_text())
        return {f["path"] for f in rep.get("findings", []) if f["module"] == "malware" and f.get("path")}
    except Exception:
        return set()


def _bundle_or_path(path: str) -> str:
    """İmza kontrolü için uygulama paketinin kökünü değil, çalıştırılabilir dosyayı kullan."""
    return path


def analyze() -> dict:
    t0 = time.time()
    rc, out, _ = run(["ps", "-axww", "-o", "pid=,ppid=,uid=,pcpu=,rss=,etime=,comm="], timeout=15)
    users = _users()
    me = os.getuid()
    rows = []
    for line in out.splitlines():
        parts = line.strip().split(None, 6)
        if len(parts) < 7:
            continue
        pid, ppid, uid = int(parts[0]), int(parts[1]), int(parts[2])
        cpu, rss = float(parts[3]), int(parts[4]) * 1024
        path = parts[6]
        if path in ("<defunct>", "(defunct)"):
            continue  # zombi: zaten sonlanmış, kaynak kullanmıyor
        if not path.startswith("/"):
            real = pid_path(pid)
            if real is None:
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    continue  # bu arada kapanmış (ör. ps'in kendisi)
                except PermissionError:
                    pass
            path = real or path
        rows.append({"pid": pid, "ppid": ppid, "uid": uid, "cpu": cpu, "rss": rss, "etime": parts[5], "path": path, "title": parts[6]})

    # Aynı çalıştırılabilir dosyayı paylaşan işlemleri grupla (ör. 20 Chrome yardımcısı)
    groups: dict[str, list[dict]] = {}
    for r in rows:
        groups.setdefault(r["path"], []).append(r)

    third_party = [p for p in groups if p.startswith("/") and not p.startswith(SYSTEM_PREFIXES)]
    with ThreadPoolExecutor(8) as ex:
        sigs = dict(zip(third_party, ex.map(sign_info, third_party)))
    net = _established_by_pid()
    listening = _listening_ports()
    listen_by_pid: dict[int, set[int]] = {}
    for l in listening:
        if l["addr"] not in ("127.0.0.1", "[::1]", "localhost") and l["proto"] == "TCP":
            listen_by_pid.setdefault(l["pid"], set()).add(l["port"])
    mal = _malware_paths()
    trusted = load_trusted()

    results = []
    for path, procs in groups.items():
        name = os.path.basename(path) if path.startswith("/") else path
        pids = [p["pid"] for p in procs]
        cpu = round(sum(p["cpu"] for p in procs), 1)
        rss = sum(p["rss"] for p in procs)
        uids = {p["uid"] for p in procs}
        user = ", ".join(sorted(users.get(u, str(u)) for u in uids))
        conns = set().union(*(net.get(p, set()) for p in pids))
        ports = set().union(*(listen_by_pid.get(p, set()) for p in pids))
        reasons: list[tuple[int, str]] = []
        signer = "Apple (sistem)"
        apple = False

        if not path.startswith("/"):
            apple = name in KERNEL_NAMES or name.startswith("(")
            if not apple:
                reasons.append((3, "çalıştırılabilir dosya yolu görünmüyor"))
            signer = "çekirdek" if apple else "bilinmiyor"
        elif path.startswith(SYSTEM_PREFIXES):
            apple = True
        else:
            si = sigs.get(path, {})
            exists = os.path.exists(path)
            if si.get("apple"):
                apple = True
                signer = "Apple"
            elif si.get("signed"):
                signer = si.get("authority") or "imzalı"
                if si.get("team") and si["team"] not in signer:
                    signer += f" ({si['team']})"
            else:
                signer = "İMZASIZ" if exists else "dosya yok"

            if name.lower() in APPLE_NAMES and not apple:
                reasons.append((5, "Apple sistem işleminin adını taşıyor ama Apple tarafından imzalanmamış (taklit)"))
            if name.lower().startswith("com.apple.") and not apple:
                reasons.append((4, "com.apple. ile başlıyor ama Apple imzası yok"))
            if KNOWN_BAD_RE.search(path):
                reasons.append((5, "bilinen adware/zararlı yazılım ailesine benzeyen isim"))
            if path in mal or any(m and path.startswith(m.rstrip("/") + "/") for m in mal):
                reasons.append((5, "MySecure tehdit taramasında işaretlenen dosya"))

            if not exists:
                if path.startswith("/Applications/"):
                    reasons.append((2, "uygulama arka planda güncellenmiş, yeniden başlatma bekliyor"))
                else:
                    reasons.append((4, "diskteki dosyası silinmiş halde çalışıyor"))
            elif "/Wrapper/" in path and path.startswith("/private/var/folders/"):
                signer = "App Store (iPhone/iPad uygulaması)"
            elif not si.get("signed"):
                if DEV_PATH_RE.search(path):
                    reasons.append((3, "imzasız (geliştirici aracı: Homebrew/nvm vb.)"))
                elif UNUSUAL_DIR_RE.search(path) or HIDDEN_COMPONENT_RE.search(path):
                    reasons.append((5, "imzasız ve şüpheli/gizli bir klasörden çalışıyor"))
                else:
                    reasons.append((4, "imzasız uygulama"))
            else:
                if si.get("adhoc"):
                    reasons.append((3 if not DEV_PATH_RE.search(path) else 2, "yalnızca ad-hoc imzalı (geliştirici kimliği yok)"))
                elif not si.get("valid"):
                    rc2, o2, _ = run(["codesign", "--verify", "-v", str(pids[0])], timeout=10, merge_err=True)
                    if "dynamically valid" not in o2:
                        reasons.append((4, "çalışan kodun imzası doğrulanamadı"))
                if UNUSUAL_DIR_RE.search(path):
                    reasons.append((4 if not si.get("team") else 3, "alışılmadık klasörden çalışıyor"))
                elif HIDDEN_COMPONENT_RE.search(path) and not DEV_PATH_RE.search(path):
                    reasons.append((3, "gizli (nokta ile başlayan) klasörden çalışıyor"))

            if 0 in uids and not apple:
                lvl = 2 if si.get("team") else 4
                reasons.append((lvl, "root (yönetici) yetkisiyle çalışıyor"))

        # Kaynak kullanımı ve ağ (Apple dışı için şüpheyi artırır)
        if not apple:
            if cpu >= 50:
                reasons.append((3, f"çok yüksek işlemci kullanımı (%{cpu:.0f})"))
            elif cpu >= 20:
                reasons.append((2, f"yüksek işlemci kullanımı (%{cpu:.0f})"))
            if rss >= 2 * 1024**3:
                reasons.append((3, f"çok yüksek bellek kullanımı ({rss / 1024**3:.1f} GB)"))
            elif rss >= 800 * 1024**2:
                reasons.append((2, f"yüksek bellek kullanımı ({rss / 1024**2:.0f} MB)"))
            if ports:
                reasons.append((3, f"dışarıdan bağlantı kabul ediyor (port {', '.join(map(str, sorted(ports)[:6]))})"))
            if len(conns) >= 15:
                reasons.append((2, f"{len(conns)} farklı sunucuyla bağlantılı"))

        is_trusted = False
        if path in trusted and not apple:
            if file_sha256(path) == trusted[path]:
                is_trusted = True
            else:
                reasons.append((4, "GÜVENİLİR işaretlenmişti ama dosya o zamandan beri DEĞİŞMİŞ"))

        if is_trusted and not any(l >= 4 for l, _ in reasons):
            level = 1
            reasons = [(1, "sizin tarafınızdan güvenilir olarak işaretlendi (parmak izi doğrulandı)")]
        elif apple:
            level = 1
            if any(l >= 4 for l, _ in reasons):
                level = max(l for l, _ in reasons)
        else:
            level = max([2] + [l for l, _ in reasons])
            if level == 3 and sum(1 for l, _ in reasons if l == 3) >= 3:
                level = 4
                reasons.append((4, "birden fazla dikkat işareti bir arada"))

        results.append({
            "id": path,
            "name": name,
            "path": path,
            "level": level,
            "level_name": LEVEL_NAMES[level],
            "reasons": [r for _, r in sorted(reasons, key=lambda x: -x[0])],
            "cpu": cpu,
            "rss": rss,
            "count": len(procs),
            "pids": pids[:50],
            "user": user,
            "signer": signer,
            "conns": len(conns),
            "ports": sorted(ports),
            "etime": max((p["etime"] for p in procs), key=len),
            "trusted": is_trusted,
            "trustable": not apple and not is_trusted and path.startswith("/") and os.path.isfile(path) and level <= 3,
            "killable": level >= 2 and uids == {me} and path.startswith("/"),
            "revealable": path.startswith("/") and os.path.exists(path),
        })

    results.sort(key=lambda r: (-r["level"], -r["cpu"], -r["rss"]))
    st = os.popen("sysctl -n vm.loadavg").read().strip("{} \n").split()
    swap = os.popen("sysctl -n vm.swapusage").read()
    mm = re.search(r"used = ([\d.]+)M", swap)
    ncpu = os.cpu_count() or 1
    total_mem = int(os.popen("sysctl -n hw.memsize").read().strip() or 0)
    return {
        "time": time.strftime("%H:%M:%S"),
        "took": round(time.time() - t0, 1),
        "processes": results,
        "summary": {
            "total": len(rows),
            "groups": len(results),
            "by_level": {lvl: sum(1 for r in results if r["level"] == lvl) for lvl in range(1, 6)},
            "trusted": sum(1 for r in results if r["trusted"]),
            "load": float(st[0]) if st else 0,
            "ncpu": ncpu,
            "swap_mb": float(mm.group(1)) if mm else 0,
            "mem_total": total_mem,
            "rss_total": sum(r["rss"] for r in rows),
        },
    }


def kill(path: str, last: dict) -> int:
    """Kullanıcıya ait, Apple olmayan bir işlem grubunu SIGTERM ile kapatır."""
    import signal
    g = next((p for p in (last or {}).get("processes", []) if p["id"] == path), None)
    if not g:
        raise ValueError("İşlem listede yok; listeyi yenileyin")
    if not g["killable"]:
        raise PermissionError("Bu işlem sistem işlemi ya da başka kullanıcıya ait; kapatılamaz")
    n = 0
    for pid in g["pids"]:
        try:
            os.kill(pid, signal.SIGTERM)
            n += 1
        except ProcessLookupError:
            pass
    return n
