"""Ek güvenlik katmanları (yalnızca okur, hiçbir şeyi değiştirmez).

- Gizlilik izinleri (TCC): ekranı kaydeden, klavyeyi izleyen, bilgisayarı kontrol eden uygulamalar
- Apple XProtect Remediator: Apple'ın arka planda yaptığı taramaların sonuçları (sistem günlüğü)
- Uygulama bütünlüğü: imza ve Apple noter onayı (codesign + spctl, Gatekeeper'ın kendi kontrolü)
- İndirme geçmişi: macOS'un karantina kaydında şifresiz (http) bağlantıdan inmiş programlar
- Sistem uzantıları ve çekirdek eklentileri

Hepsi macOS'un kendi araçları ve kayıtlarıyla çalışır; internete çıkmaz.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .util import DATA_DIR, HOME, run, short, sign_info

# --------------------------------------------------------------------------- gizlilik izinleri
TCC_SERVICES = {
    "kTCCServiceAccessibility": ("Erişilebilirlik (bilgisayarı kontrol edebilir)", 3),
    "kTCCServiceListenEvent": ("Giriş izleme (klavyeyi dinleyebilir)", 3),
    "kTCCServiceScreenCapture": ("Ekran kaydı", 3),
    "kTCCServicePostEvent": ("Klavye/fare olayı gönderme", 2),
    "kTCCServiceSystemPolicyAllFiles": ("Tam Disk Erişimi", 2),
    "kTCCServiceEndpointSecurityClient": ("Sistem olaylarını izleme (Endpoint Security)", 2),
    "kTCCServiceCamera": ("Kamera", 1),
    "kTCCServiceMicrophone": ("Mikrofon", 1),
}
TCC_DBS = [HOME / "Library/Application Support/com.apple.TCC/TCC.db",
           Path("/Library/Application Support/com.apple.TCC/TCC.db")]


def _tcc_rows() -> tuple[list[tuple], bool]:
    rows, readable = [], False
    for db in TCC_DBS:
        try:
            con = sqlite3.connect(f"file:{db}?mode=ro&immutable=1", uri=True)
            rows += con.execute("SELECT service, client, client_type, auth_value FROM access WHERE auth_value = 2").fetchall()
            con.close()
            readable = True
        except sqlite3.Error:
            pass
    return rows, readable


def scan_permissions(F) -> list:
    from . import apps
    m = "security"
    rows, readable = _tcc_rows()
    if not readable:
        return [F(m, "info", "İzin denetimi yapılamadı: Tam Disk Erişimi gerekli",
                  "Hangi uygulamaların ekranı kaydedebildiğini, klavyeyi dinleyebildiğini veya bilgisayarı kontrol edebildiğini "
                  "görmek için MySecure'un macOS izin kayıtlarını okuması gerekir.",
                  advice="System Settings › Privacy & Security › Full Disk Access altından MySecure'u açın, sonra yeniden tarayın.")]
    bids, _ = apps._app_index()
    per: dict[str, dict] = {}
    for service, client, ctype, _ in rows:
        if service not in TCC_SERVICES:
            continue
        if ctype == 0:
            app = bids.get(str(client).lower())
            path = str(app) if app else None
        else:
            path = str(client)
        key = path or str(client)
        e = per.setdefault(key, {"client": client, "path": path, "services": set()})
        e["services"].add(service)
    out = []
    for key, e in sorted(per.items()):
        path, client = e["path"], e["client"]
        names = sorted(e["services"], key=lambda s: -TCC_SERVICES[s][1])
        perms = ", ".join(TCC_SERVICES[s][0] for s in names)
        weight = max(TCC_SERVICES[s][1] for s in names)
        label = Path(path).stem if path and path.endswith(".app") else (Path(path).name if path else client)
        if not path or not os.path.exists(path):
            out.append(F(m, "low", f"İzin kalıntısı: {label}",
                         f"Artık bulunmayan bir program hâlâ şu izinlere sahip görünüyor: {perms}\nKayıt: {client}",
                         advice="System Settings › Privacy & Security altında ilgili izin listesinden kaldırın."))
            continue
        si = sign_info(path)
        if si.get("apple"):
            continue
        detail = f"İzinler: {perms}\nKonum: {short(path)}\nİmza: " + (
            "geçersiz/değiştirilmiş" if si["signed"] and not si["valid"] else
            "ad-hoc (geliştirici kimliği yok)" if si.get("adhoc") else
            (si.get("authority") or "imzasız") if si["signed"] else "imzasız")
        if not si["signed"] or not si["valid"] or si.get("adhoc"):
            sev = "high" if weight >= 3 else "medium"
            title = f"İmzasız/doğrulanamayan program hassas izinlere sahip: {label}"
            adv = "Bu programı siz kurmadıysanız izni hemen kaldırın: System Settings › Privacy & Security."
        else:
            sev, title = "info", f"İzinli uygulama: {label}"
            adv = "Tanıdığınız bir uygulamaysa sorun yok. Tanımıyorsanız System Settings › Privacy & Security'den izni kaldırın."
        out.append(F(m, sev, title, detail, path, actions=["reveal"], advice=adv))
    if not out:
        out.append(F(m, "info", "Hassas izinli üçüncü taraf uygulama yok", "Apple dışı hiçbir uygulama ekran, klavye veya erişilebilirlik izni almamış."))
    return out


# --------------------------------------------------------------------------- XProtect Remediator
def scan_xprotect_remediator(F, days: int) -> list:
    m = "malware"
    rc, out, _ = run(["/usr/bin/log", "show", "--last", f"{days}d", "--style", "ndjson", "--predicate",
                      'subsystem == "com.apple.XProtectFramework.PluginAPI" && category == "XPEvent.structured"'], timeout=180)
    runs, plugins, last, threats = 0, set(), "", []
    for line in out.splitlines():
        try:
            d = json.loads(line)
            msg = json.loads(d.get("eventMessage") or "{}")
        except ValueError:
            continue
        runs += 1
        plugin = Path(d.get("processImagePath", "")).name.replace("XProtectRemediator", "")
        plugins.add(plugin)
        last = max(last, d.get("timestamp", "")[:16])
        status = msg.get("status_message", "")
        if msg.get("caused_by") or ("Threat" in status and status != "NoThreatDetected"):
            threats.append((d.get("timestamp", "")[:16], plugin, status, msg))
    f = []
    for ts, plugin, status, msg in threats:
        removed = "Remediat" in status or "Removed" in status
        f.append(F(m, "high" if removed else "critical", f"Apple XProtect Remediator: {plugin} ({status})",
                   f"Apple'ın kendi koruması {ts} tarihinde bir {plugin} tehdidi bildirdi.\n"
                   + ("Apple bunu temizlediğini bildiriyor." if removed else "Temizlendiği bildirilmedi.")
                   + f"\n\nAyrıntı: {json.dumps(msg, ensure_ascii=False)[:600]}",
                   advice="Yeniden derin tarama yapın; tehdit sürüyorsa Apple Destek ile iletişime geçin."))
    if runs:
        f.append(F(m, "info", f"Apple XProtect Remediator: son {days} günde {runs} kontrol",
                   f"{len(plugins)} farklı Apple tarayıcısı çalıştı, son çalışma {last}. "
                   + ("Tehdit bildirilmedi." if not threats else f"{len(threats)} tehdit bildirildi.")))
    else:
        f.append(F(m, "info", "Apple XProtect Remediator kaydı bulunamadı",
                   f"Son {days} günün sistem günlüğünde XProtect Remediator çalışması görünmüyor. Mac uzun süre kapalı kaldıysa normaldir."))
    return f


# --------------------------------------------------------------------------- uygulama bütünlüğü
SIG_CACHE = DATA_DIR / "sigcheck.json"
SIG_CACHE_VER = 3
MACHO_MAGIC = {b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"}
SCRIPT_EXT = (".sh", ".py", ".js", ".mjs", ".cjs", ".rb", ".pl", ".scpt", ".applescript", ".command", ".jar", ".asar", ".node")
CHANGE_RE = re.compile(r"^file (added|modified|missing): (.+)$")


def _is_code(path: str) -> bool:
    """Değişen dosya çalıştırılabilir kod mu (Mach-O program/kütüphane veya betik)?"""
    if path.lower().endswith(SCRIPT_EXT):
        return True
    try:
        with open(path, "rb") as fh:
            head = fh.read(4)
    except OSError:
        return False
    return head in MACHO_MAGIC or head[:2] == b"#!"


def _changes(app: str) -> dict:
    """codesign'ın raporladığı eklenen/değişen/eksik dosyaları kod olup olmamasına göre ayırır."""
    rc, out, _ = run(["codesign", "--verify", "--deep", "--strict", "-vv", app], timeout=300, merge_err=True)
    ch = {"added": 0, "modified": 0, "missing": 0, "code": [], "data": [], "plist": False, "sig": 0, "dyld": False}
    try:
        import plistlib
        with open(os.path.join(app, "Contents", "Info.plist"), "rb") as fh:
            env = plistlib.load(fh).get("LSEnvironment") or {}
        ch["dyld"] = any(str(k).startswith("DYLD_") for k in env)  # kütüphane enjeksiyonu için kullanılan ayar
    except Exception:
        pass
    for line in out.splitlines():
        if "invalid Info.plist" in line:
            ch["plist"] = True
        mm = CHANGE_RE.match(line.strip())
        if not mm:
            continue
        kind, path = mm.groups()
        ch[kind] += 1
        if kind == "missing":
            continue
        rel = path[len(app) + 1:] if path.startswith(app + "/") else path
        if rel.endswith("CodeResources") or "/_CodeSignature/" in rel:
            ch["sig"] += 1
        if _is_code(path):
            if len(ch["code"]) < 8:
                ch["code"].append(f"{'eklendi' if kind == 'added' else 'değişti'}: {rel}")
        elif len(ch["data"]) < 4:
            ch["data"].append(f"{'eklendi' if kind == 'added' else 'değişti'}: {rel}")
    return ch


def _assess(app: str) -> dict:
    rc, out, _ = run(["spctl", "--assess", "--type", "execute", "-vv", app], timeout=60, merge_err=True)
    src = re.search(r"source=(.+)", out)
    lines = out.strip().splitlines()
    msg = lines[0][len(app) + 2:] if lines else ""
    s = src.group(1).strip() if src else ""
    r = {"v": SIG_CACHE_VER, "ok": rc == 0, "source": s, "msg": msg + (f" ({s})" if s and s not in msg else ""),
         "outer_signed": bool(rc != 0 and "no usable signature" in out and sign_info(app).get("team"))}
    if rc != 0 and re.search(r"sealed resource|modified|invalid signature|Info\.plist", msg):
        r["changes"] = _changes(app)
    return r


def _classify_sig(r: dict) -> tuple[str, str, str, str]:
    """(tür, önem, başlık öneki, açıklama) döner."""
    msg = r.get("msg", "")
    if "revoked" in msg.lower() or "CERT_REVOKED" in msg:
        return ("revoked", "critical", "Geliştirici sertifikası iptal edilmiş",
                "Apple bu uygulamanın geliştirici kimliğini iptal etmiş. Bu genellikle zararlı yazılım nedeniyle yapılır.")
    ch = r.get("changes")
    if ch:
        counts = ", ".join(f"{n} dosya {w}" for n, w in ((ch["added"], "eklenmiş"), (ch["modified"], "değişmiş"), (ch["missing"], "eksik")) if n)
        if ch.get("dyld"):
            return ("code", "high", "Uygulamaya kütüphane enjeksiyonu ayarı eklenmiş",
                    "Uygulamanın Info.plist dosyasında DYLD_ ile başlayan bir ortam değişkeni var. Bu ayar, uygulama açılırken "
                    "içine başka bir kütüphane yüklemek için kullanılır ve zararlı yazılımların bilinen bir yöntemidir.")
        if ch["code"]:
            return ("code", "medium", "Uygulama paketinde kod değişmiş",
                    f"İmzadan sonra pakete program kodu eklenmiş veya kod değiştirilmiş ({counts}).\nDeğişen kod dosyaları:\n"
                    + "\n".join("• " + c for c in ch["code"])
                    + "\n\nUygulamanın kendi güncelleyicisi de bunu yapabilir; ama paketine sonradan kod eklenmiş bir uygulama, "
                    "zararlı yazılımların kullandığı bir yöntemdir.")
        if not counts:
            detail = ("Uygulamanın imza dizini değiştirildiği için hangi dosyaların değiştiği okunamadı. "
                      "Kütüphane enjeksiyonu ayarı (DYLD_) bulunmadı.\n")
        elif ch.get("sig"):
            detail = (f"İmzadan sonra paketteki bazı dosyalar değişmiş ({counts}). Değişenler arasında bir iç bileşenin imza kaydı var; "
                      "o bileşen yeniden imzalanmış veya güncellenmiş olabilir.\n")
        else:
            detail = f"İmzadan sonra paketteki bazı dosyalar değişmiş, ama hiçbiri program kodu değil ({counts}).\n"
        if ch["plist"]:
            detail += "Uygulamanın bilgi dosyası (Info.plist) değişmiş; bu genellikle uygulamanın kendi güncelleyicisinden olur.\n"
        if ch["data"]:
            detail += "Örnekler:\n" + "\n".join("• " + c for c in ch["data"]) + "\n"
        detail += ("\nÖnbellek dosyası eklenmesi, dil dosyalarının silinmesi veya uygulamanın kendi güncelleyicisi böyle görünmesine yol açar"
                   + ("; pakete program kodu eklendiğine dair bir iz yok." if counts else
                      ". Emin olmak isterseniz uygulamayı resmi kaynağından yeniden kurun."))
        return ("data", "low", "Uygulama paketinde veri değişmiş", detail)
    if r.get("outer_signed"):
        return ("unsigned_part", "low", "İmza doğrulaması tam geçmedi",
                "Uygulamanın kendisi imzalı, ama paketin içine sonradan imzasız bir dosya eklenmiş (bazı uygulamalar güncellenirken bunu yapar).")
    if "no usable signature" in msg or "not signed" in msg:
        return ("unsigned", "low", "İmzasız uygulama", "Uygulamanın geliştirici imzası yok.")
    return ("notarize", "low", "Apple onayından geçmemiş", "Gatekeeper bu uygulamayı onaylamıyor (çoğunlukla Apple noterliğinden geçmemiş).")


ADVICE = {
    "revoked": "Uygulamayı kullanmayın ve kaldırın.",
    "code": "Uygulamayı resmi kaynağından yeniden indirip kurun. Yeniden kurduktan sonra uyarı sürüyorsa geliştiricinin güncelleyicisi bunu yapıyordur.",
    "data": "Tanıdığınız bir uygulamaysa büyük olasılıkla zararsızdır; emin olmak için resmi kaynağından yeniden kurabilirsiniz.",
    "unsigned_part": "Tanıdığınız bir uygulamaysa büyük olasılıkla zararsızdır; emin olmak için resmi kaynağından yeniden kurabilirsiniz.",
    "unsigned": "Kaynağını tanımıyorsanız kaldırın.",
    "notarize": "Geliştiricisini tanıyorsanız sorun olmayabilir; tanımıyorsanız kaldırın.",
}


def own_observer_app() -> str:
    """MySecure'un kendi gizli gözlemcisinin uygulama yolu (kurulduysa). Kendi bileşenimizi tehdit saymayız."""
    from .scanner import _observer_info
    o = _observer_info()
    return o.get("app") or ("/".join(o["path"].split("/")[:-3]) if o.get("path") else "")


def scan_integrity(F, progress) -> list:
    from . import apps
    m = "malware"
    own = own_observer_app()
    try:
        cache = json.loads(SIG_CACHE.read_text())
    except (OSError, ValueError):
        cache = {}
    bundles = [b for b in apps._bundles() if not b.is_symlink()]
    todo = []
    for b in bundles:
        try:
            mt = os.stat(b / "Contents").st_mtime
        except OSError:
            continue
        c = cache.get(str(b))
        if not c or c.get("mt") != mt or c.get("v") != SIG_CACHE_VER:
            todo.append((str(b), mt))
    if todo:
        progress(f"{len(todo)} uygulamanın imzası ve noter onayı doğrulanıyor…")
        with ThreadPoolExecutor(6) as ex:
            for (p, mt), r in zip(todo, ex.map(lambda t: _assess(t[0]), todo)):
                cache[p] = {"mt": mt, **r}
    cache = {k: v for k, v in cache.items() if os.path.exists(k)}
    try:
        SIG_CACHE.write_text(json.dumps(cache))
    except OSError:
        pass
    # Aynı uygulamanın birden çok sürümü (ör. "Uygulama 2023" ve "Uygulama 2024" klasörleri) aynı türde sorun verirse tek bulguda topla
    groups: dict[tuple[str, str], list[tuple[str, dict]]] = {}
    ok = 0
    for p, r in sorted(cache.items()):
        if r["ok"] or p == own:
            ok += 1
            continue
        kind = _classify_sig(r)[0]
        groups.setdefault((Path(p).stem, kind), []).append((p, r))
    f = []
    for (name, kind), items in groups.items():
        p0, r0 = items[0]
        _, sev, prefix, detail = _classify_sig(r0)
        if len(items) > 1:
            title = f"{prefix}: {name} ({len(items)} kopya)"
            detail = "Konumlar:\n" + "\n".join("• " + short(p) for p, _ in items) + "\n\n" + detail
        else:
            title = f"{prefix}: {name}"
        detail += f"\n\nGatekeeper: {r0.get('msg', '')}"
        f.append(F(m, sev, title, detail, p0, actions=["reveal"], advice=ADVICE[kind],
                   paths=[p for p, _ in items] if len(items) > 1 else []))
    f.append(F(m, "info", f"{len(cache)} uygulamanın imzası doğrulandı",
               f"{ok} uygulama Gatekeeper kontrolünden geçti (imzalı ve Apple tarafından onaylı). "
               f"Bu taramada {len(todo)} yeni veya değişmiş uygulama kontrol edildi; diğerleri önceki sonuçtan."))
    return f


# --------------------------------------------------------------------------- indirme geçmişi
QUARANTINE_DB = HOME / "Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"
EXEC_EXT = (".dmg", ".pkg", ".mpkg", ".app", ".zip", ".command", ".sh", ".tool", ".jar", ".py", ".scpt", ".terminal")
MAC_EPOCH = 978307200  # 2001-01-01


def scan_downloads(F, days: int) -> list:
    m = "malware"
    try:
        con = sqlite3.connect(f"file:{QUARANTINE_DB}?mode=ro&immutable=1", uri=True)
        rows = con.execute("SELECT LSQuarantineTimeStamp, LSQuarantineAgentName, LSQuarantineDataURLString, LSQuarantineOriginURLString "
                           "FROM LSQuarantineEvent WHERE LSQuarantineTimeStamp > ?", (time.time() - MAC_EPOCH - days * 86400,)).fetchall()
        con.close()
    except sqlite3.Error:
        return []
    f, execs = [], 0
    for ts, agent, url, origin in rows:
        url = url or ""
        name = url.rsplit("/", 1)[-1].split("?")[0]
        if not name.lower().endswith(EXEC_EXT):
            continue
        execs += 1
        host = re.sub(r"^\w+://", "", url).split("/")[0]
        when = time.strftime("%d.%m.%Y %H:%M", time.localtime(ts + MAC_EPOCH))
        reasons = []
        if url.startswith("http://"):
            reasons.append("şifresiz bağlantıdan (http) indirilmiş; yolda değiştirilmiş olabilir")
        if re.match(r"^\d+\.\d+\.\d+\.\d+(:\d+)?$", host):
            reasons.append("bir alan adından değil, doğrudan IP adresinden indirilmiş")
        if reasons:
            f.append(F(m, "low", f"Riskli kaynaktan indirilen program: {name}",
                       f"{when} · {agent or '?'}\nKaynak: {url[:300]}\n" + "\n".join("• " + r for r in reasons),
                       advice="Dosyayı açtıysanız ve kaynağından emin değilseniz derin tarama yapın."))
    f.append(F(m, "info", f"Son {days} günde {execs} program/yükleyici indirildi",
               "macOS'un karantina kaydından okundu (hangi dosya, hangi siteden, hangi uygulamayla). "
               + ("Riskli kaynak bulunmadı." if len(f) == 0 else f"{len(f)} tanesi riskli kaynaktan.")))
    return f


# --------------------------------------------------------------------------- sistem uzantıları
def scan_extensions(F) -> list:
    m = "security"
    f = []
    rc, out, _ = run(["systemextensionsctl", "list"], timeout=30, merge_err=True)
    for line in out.splitlines():
        mm = re.match(r"^\s*(\*?)\s+(\*?)\s+(\S+)\s+(\S+)\s+\(([^)]*)\)\s+(.+?)\s+\[(.+)\]$", line)
        if not mm:
            continue
        enabled, active, team, bid, ver, name, state = mm.groups()
        f.append(F(m, "info", f"Sistem uzantısı: {name}",
                   f"{bid} ({ver})\nGeliştirici kimliği: {team}\nDurum: {state}",
                   advice="Tanımadığınız bir uzantıysa System Settings › General › Login Items & Extensions altından kapatın."))
    rc, out, _ = run(["kmutil", "showloaded", "--list-only"], timeout=60, merge_err=True)
    third = [l.split()[-2] if len(l.split()) > 2 else l for l in out.splitlines() if "com.apple" not in l and re.search(r"\w+\.\w+\.", l)]
    for k in third[:20]:
        f.append(F(m, "low", f"Üçüncü taraf çekirdek eklentisi: {k}",
                   "Çekirdek eklentileri (kext) sistemin en derin katmanında çalışır. Apple bunların yerine sistem uzantılarını önerir.",
                   advice="Hangi uygulamaya ait olduğunu bilmiyorsanız araştırın; gerekmiyorsa kaldırın."))
    return f


# --------------------------------------------------------------------------- YARA-Forge kuralları
# Kullanıcı düğmeye basınca indirilir. Lisansı açık kaynak olmayan kurallar (Elastic License 2.0)
# derlemeye alınmaz.
FORGE_URL = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"
RULES_DIR = DATA_DIR / "rules"
FORGE_COMPILED = RULES_DIR / "yara-forge-core.yarc"
FORGE_META = RULES_DIR / "yara-forge-core.json"
EXCLUDED_LICENSE_RE = re.compile(r"Elastic License", re.I)


def forge_info() -> dict | None:
    try:
        meta = json.loads(FORGE_META.read_text())
    except (OSError, ValueError):
        return None
    return meta if FORGE_COMPILED.exists() else None


def install_forge(progress) -> dict:
    import io
    import urllib.request
    import zipfile
    from .util import which
    yarac = which("yarac")
    if not yarac:
        raise FileNotFoundError("yarac bulunamadı (`brew install yara`)")
    progress("YARA-Forge kuralları indiriliyor (GitHub, ~2 MB)…")
    req = urllib.request.Request(FORGE_URL, headers={"User-Agent": "MySecure"})
    with urllib.request.urlopen(req, timeout=60) as r:
        final_url = r.geturl()
        data = r.read(30 * 1024 * 1024)
    tag = re.search(r"/download/([^/]+)/", final_url)
    zf = zipfile.ZipFile(io.BytesIO(data))
    names = [n for n in zf.namelist() if n.endswith(".yar")]
    if not names:
        raise ValueError("Paket içinde kural dosyası yok")
    text = zf.read(names[0]).decode("utf-8", "replace")
    progress("Kurallar lisansa göre ayıklanıyor…")
    parts = re.split(r"(?m)^(?=(?:(?:private|global)\s+)*rule\s)", text)
    header, rules = parts[0], parts[1:]
    kept, skipped = [], 0
    for r in rules:
        if EXCLUDED_LICENSE_RE.search(r):
            skipped += 1
        else:
            kept.append(r)
    ver = re.search(r"Version:\s*(\S+)", header)
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    src = RULES_DIR / "yara-forge-core.yar"
    src.write_text(header + "".join(kept))
    progress(f"{len(kept)} kural derleniyor…")
    tmp = RULES_DIR / "yara-forge-core.yarc.tmp"
    rc, out, err = run([yarac, "-w", str(src), str(tmp)], timeout=300, merge_err=True)
    if rc != 0:
        tmp.unlink(missing_ok=True)
        raise RuntimeError("Kurallar derlenemedi: " + (out.strip().splitlines() or ["?"])[-1][:200])
    tmp.replace(FORGE_COMPILED)
    meta = {"version": (tag.group(1) if tag else (ver.group(1) if ver else "?")), "rules": len(kept),
            "skipped": skipped, "installed": time.strftime("%d.%m.%Y")}
    FORGE_META.write_text(json.dumps(meta))
    return meta


def remove_forge():
    for p in (FORGE_COMPILED, FORGE_META, RULES_DIR / "yara-forge-core.yar"):
        p.unlink(missing_ok=True)


# --------------------------------------------------------------------------- tarama yöntemi
def _ver(cmd: list[str]) -> str:
    rc, out, _ = run(cmd, timeout=10, merge_err=True)
    return out.strip().splitlines()[0] if rc == 0 and out.strip() else ""


def method_info() -> dict:
    """'Nasıl tarıyoruz' bölümü için katmanlar: kim yaptı, lisansı, neyi bulur, neyi bulamaz, sürümü."""
    import plistlib
    from .util import which
    XP = "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Resources"
    xp_ver, xp_rules = "", 0
    try:
        with open(f"{XP}/XProtect.meta.plist", "rb") as fh:
            xp_ver = str(plistlib.load(fh).get("Version"))
        xp_rules = len(re.findall(r"(?m)^\s*(?:private\s+)?rule\s", Path(f"{XP}/XProtect.yara").read_text(errors="replace")))
    except OSError:
        pass
    clam = which("clamscan")
    cv = _ver([clam, "--version"]) if clam else ""
    yara = which("yara")
    fi = forge_info()
    return {"layers": [
        {"id": "xprotect", "name": "Apple XProtect imzaları", "by": "Apple", "license": "macOS'un parçası",
         "finds": "Apple'ın Mac'e özgü zararlı yazılım imzaları (YARA kuralları); dosyalarınız bu kurallarla taranır.",
         "misses": "Apple'ın henüz imza yazmadığı yeni tehditler.",
         "version": f"{xp_ver} · {xp_rules} kural" if xp_ver else "", "ok": bool(xp_ver and yara)},
        {"id": "xpr", "name": "Apple XProtect Remediator", "by": "Apple", "license": "macOS'un parçası",
         "finds": "Apple'ın arka planda düzenli çalıştırdığı tarayıcıların bulup temizlediği tehditler; sonuçları sistem günlüğünden okunur.",
         "misses": "Yalnızca Apple'ın tanıdığı aileler; MySecure bu taramayı başlatamaz, sadece sonuçlarını gösterir.",
         "version": "", "ok": True},
        {"id": "clamav", "name": "ClamAV", "by": "Cisco Talos", "license": "GPL-2.0",
         "finds": "Milyonlarca bilinen zararlı yazılım imzası (Mac, Windows, Linux, belge ve arşivler).",
         "misses": "Mac'e özgü yeni tehditlerde Apple'dan ve ticari ürünlerden geride kalabilir; paketlenmiş programlarda yanlış alarm verebilir.",
         "version": cv, "ok": bool(clam)},
        {"id": "forge", "name": "YARA-Forge (isteğe bağlı)", "by": "YARA HQ topluluğu (Florian Roth ve diğerleri)",
         "license": "Kural kaynağına göre açık lisanslar; Elastic License kuralları alınmaz",
         "finds": "Güvenlik araştırmacılarının yazdığı, birçok açık kaynaktan derlenmiş tehdit avı kuralları.",
         "misses": "Kurallar davranış değil desen arar; daha çok yanlış alarm üretebilir, bu yüzden bulgular 'şüpheli' olarak gösterilir.",
         "version": (f"{fi['version']} · {fi['rules']} kural" + (f" ({fi['skipped']} Elastic kuralı alınmadı)" if fi.get("skipped") else "")) if fi else "",
         "ok": bool(fi), "installable": True, "installed": bool(fi)},
        {"id": "gatekeeper", "name": "İmza ve Apple noter onayı", "by": "Apple (codesign, spctl)", "license": "macOS'un parçası",
         "finds": "İmzası bozulmuş, değiştirilmiş veya sertifikası iptal edilmiş uygulamalar.",
         "misses": "Geçerli imzalı ama kötü niyetli uygulamalar (nadir; Apple bunları sertifika iptaliyle yakalar).",
         "version": "", "ok": True},
        {"id": "tcc", "name": "Gizlilik izinleri", "by": "macOS izin kayıtları (TCC)", "license": "macOS'un parçası",
         "finds": "Ekranı kaydedebilen, klavyeyi dinleyebilen veya bilgisayarı kontrol edebilen uygulamalar; imzasız olanlar öne çıkarılır.",
         "misses": "Tam Disk Erişimi verilmezse okunamaz.", "version": "", "ok": True},
        {"id": "persist", "name": "Açılışta çalışan öğeler ve süreçler", "by": "MySecure (KnockKnock yöntemine benzer)", "license": "MIT",
         "finds": "Kendini her açılışta başlatan programlar, şüpheli konumdan çalışan süreçler, bilinen reklam yazılımı adları.",
         "misses": "Hafızada kalıp iz bırakmayan saldırılar.", "version": "", "ok": True},
        {"id": "quarantine", "name": "İndirme geçmişi", "by": "macOS karantina kaydı", "license": "macOS'un parçası",
         "finds": "Şifresiz bağlantıdan veya doğrudan IP adresinden indirilmiş programlar.",
         "misses": "Tarayıcı dışı yollarla (ör. Terminal) inen dosyalar kayda düşmeyebilir.", "version": "", "ok": True},
    ]}
