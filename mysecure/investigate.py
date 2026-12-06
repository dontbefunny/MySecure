"""Bir bulguyu ayrıntılı inceler: neden işaretlendi, gerçekten risk var mı?

Tamamen çevrimdışı çalışır; yalnızca bu Mac'teki araçları (codesign, spctl, xattr, mdls,
ClamAV, YARA) kullanır. Hiçbir dosyayı değiştirmez, hiçbir yere göndermez. Sonuç bir karar
önerisidir; yok sayma kararı kullanıcınındır.
"""
from __future__ import annotations

import hashlib
import os
import re
import time
from pathlib import Path

from . import apps, deepcheck
from .util import HOME, run, short, sign_info, which

SUSPICIOUS_DIR_RE = re.compile(r"^(/tmp/|/private/tmp/|/var/tmp/|/private/var/tmp/|/Users/Shared/)|/\.Trash/")
HIDDEN_RE = re.compile(r"/\.[^/]+/")
XPROTECT_RULES = "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Resources/XProtect.yara"

WHY = {
    "gatekeeper": "macOS'un imza denetimi (Gatekeeper) bu uygulamayı tam olarak onaylamadı.",
    "clamav": "Dosya ClamAV'ın bir zararlı yazılım imzasıyla eşleşti.",
    "xprotect": "Dosya Apple'ın XProtect zararlı yazılım kuralıyla eşleşti.",
    "forge": "Dosya bir topluluk YARA kuralıyla (YARA-Forge) eşleşti. Bu kurallar desen arar.",
    "tcc": "Bu program hassas bir izne sahip (ekran, klavye, bilgisayarı kontrol) ve imzası doğrulanamadı.",
    "quarantine": "Program şifresiz bir bağlantıdan veya doğrudan bir IP adresinden indirildi.",
    "xpr": "Apple'ın kendi arka plan tarayıcısı bir tehdit bildirdi.",
    "extensions": "Sistemin derin katmanında çalışan bir uzantı bulundu.",
}
MODULE_WHY = {
    "persistence": "Bu öğe kendini her açılışta otomatik başlatıyor.",
    "processes": "Bu işlem alışılmadık bir özellik gösterdi (imza, konum veya ağ).",
    "browser": "Bu tarayıcı uzantısı geniş izinlere sahip.",
    "security": "Bir güvenlik ayarı veya izin önerilen durumda değil.",
    "malware": "Zararlı yazılım katmanlarından biri bu dosyayı işaretledi.",
}


def _target(f: dict) -> tuple[str | None, str | None]:
    """(incelenecek yol, açıklama) döner. LaunchAgent için çalıştırdığı programa bakılır."""
    p = f.get("path") or ""
    if not p or p.startswith(("brew:", "mas:")):
        return None, None
    if p.endswith(".plist") and f.get("module") == "persistence":
        prog = apps._plist_program(p)
        if prog:
            if not os.path.exists(prog):
                return p, f"MISSING:{prog}"
            b = apps._bundle_of(prog)
            return (str(b) if b else prog), f"Bu başlangıç öğesinin çalıştırdığı program: {short(prog)}"
        return p, None
    b = apps._bundle_of(p) if ".app/" in p else None
    if b and f.get("module") != "malware":
        return str(b), f"İncelenen uygulama: {short(str(b))}"
    return p, None


def _main_exe(app: str) -> str | None:
    info = apps._info_at(Path(app) / "Contents/Info.plist")
    exe = info.get("CFBundleExecutable")
    p = Path(app) / "Contents/MacOS" / str(exe) if exe else None
    return str(p) if p and p.is_file() else None


def _sha256(path: str) -> str | None:
    try:
        if os.path.getsize(path) > 500 * 1024 * 1024:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _origin(path: str) -> list[tuple[str, str, str]]:
    out = []
    if (Path(path) / "Contents/_MASReceipt/receipt").exists():
        out.append(("ok", "Kaynak", "Mac App Store'dan kurulmuş (Apple tarafından incelenmiş)."))
        return out
    casks = {str(v) for v in apps._cask_apps().values()}
    if path in casks:
        out.append(("ok", "Kaynak", "Homebrew ile kurulmuş (paket özeti Homebrew tarafından doğrulanır)."))
    rc, q, _ = run(["xattr", "-p", "com.apple.quarantine", path], timeout=10)
    rc2, wf, _ = run(["mdls", "-raw", "-name", "kMDItemWhereFroms", path], timeout=10)
    urls = re.findall(r'"([^"]+)"', wf) if rc2 == 0 else []
    if rc == 0 and q.strip() and not (out and out[0][0] == "ok" and len((q.strip().split(";") + ["", "", ""])[2]) == 0):
        parts = q.strip().split(";")
        agent = parts[2] if len(parts) > 2 and parts[2] else "?"
        out.append(("info", "İndirme kaydı", f"İnternetten indirilmiş, indiren uygulama: {agent}."
                    + (f"\nAdres: {urls[0][:200]}" if urls else "")))
        if urls and urls[0].startswith("http://"):
            out.append(("warn", "İndirme bağlantısı", "Şifresiz (http) bağlantıdan indirilmiş; yolda değiştirilmiş olabilir."))
    elif urls:
        out.append(("info", "İndirme kaydı", f"Adres: {urls[0][:200]}"))
    elif not out:
        out.append(("info", "Kaynak", "İndirme kaydı yok: bir yükleyici veya başka bir program tarafından oluşturulmuş olabilir."))
    return out


def _rescan(files: list[str]) -> list[tuple[str, str, str]]:
    """Dosyaları şimdi yeniden tarar: XProtect, ClamAV ve (kuruluysa) YARA-Forge."""
    res = []
    files = [f for f in files if os.path.isfile(f)][:20]
    if not files:
        return res
    yara = which("yara")
    if yara and os.path.exists(XPROTECT_RULES):
        hits = []
        for fp in files:
            rc, out, _ = run([yara, "-w", "-N", XPROTECT_RULES, fp], timeout=120)
            hits += [l.split()[0] for l in out.splitlines() if l.strip()]
        res.append(("bad", "Apple XProtect (yeniden tarama)", "Eşleşme: " + ", ".join(sorted(set(hits))) + ". Apple imzaları çok nadir yanılır.")
                   if hits else ("ok", "Apple XProtect (yeniden tarama)", "Apple'ın zararlı yazılım kurallarıyla eşleşme yok."))
    clam = which("clamscan")
    if clam:
        rc, out, _ = run([clam, "-i", "--no-summary", "--max-filesize=300M", "--max-scansize=400M", *files], timeout=900)
        sigs = sorted({m.group(1) for m in re.finditer(r": (.+) FOUND$", out, re.M)})
        if sigs:
            generic = all(re.search(r"Packed|Heuristics|Suspicious|Generic|PUA|Agent-\d", s, re.I) for s in sigs)
            res.append(("warn" if generic else "bad", "ClamAV (yeniden tarama)",
                        "Eşleşme: " + ", ".join(sigs) + (". Bunlar genel/sezgisel imzalar; paketlenmiş meşru programlarda da çıkabilir." if generic else ".")))
        else:
            res.append(("ok", "ClamAV (yeniden tarama)", "Bilinen virüs imzalarıyla eşleşme yok."))
    if yara and deepcheck.forge_info():
        hits = []
        for fp in files:
            rc, out, _ = run([yara, "-C", "-w", str(deepcheck.FORGE_COMPILED), fp], timeout=300)
            hits += [l.split()[0] for l in out.splitlines() if l.strip()]
        res.append(("warn", "YARA-Forge (yeniden tarama)", "Eşleşen kurallar: " + ", ".join(sorted(set(hits))[:6]) + ". Desen kuralıdır, yanlış alarm olabilir.")
                   if hits else ("ok", "YARA-Forge (yeniden tarama)", "Topluluk kurallarıyla eşleşme yok."))
    return res


def _running(path: str) -> list[tuple[str, str, str]]:
    rc, out, _ = run(["ps", "-axo", "pid=,comm="], timeout=10)
    pids = [l.split(None, 1)[0] for l in out.splitlines() if len(l.split(None, 1)) == 2 and l.split(None, 1)[1].startswith(path)]
    if not pids:
        return [("info", "Şu an çalışıyor mu", "Hayır, şu anda çalışmıyor.")]
    rc, net, _ = run(["lsof", "-nP", "-a", "-i", "-p", ",".join(pids[:20])], timeout=15)
    conns = [l for l in net.splitlines()[1:] if l.strip()]
    remote = sorted({m.group(1) for l in conns for m in [re.search(r"->([^ ]+)", l)] if m})
    txt = f"Evet, {len(pids)} işlem çalışıyor."
    if conns:
        txt += f" {len(conns)} ağ bağlantısı açık" + (": " + ", ".join(remote[:5]) if remote else "") + "."
    return [("info", "Şu an çalışıyor mu", txt)]


def investigate(f: dict) -> dict:
    checks: list[tuple[str, str, str]] = []
    src = f.get("source") or ""
    why = WHY.get(src) or MODULE_WHY.get(f.get("module", ""), "Tarama bu öğeyi dikkat edilmesi gereken bir durum olarak işaretledi.")
    first = (f.get("detail") or "").strip().split("\n")[0]
    target, note = _target(f)
    t0 = time.time()

    if not target:
        return {"why": why, "reason": first, "target": None, "checks": [],
                "verdict": "info", "verdict_text": "Bu bulgu bir dosya değil, bir ayar veya durum; incelenecek dosya yok.",
                "summary": f.get("advice") or "", "seconds": 0}
    if not os.path.exists(target):
        return {"why": why, "reason": first, "target": target, "checks": [("ok", "Dosya", "Bu dosya artık yok; risk kalmamış.")],
                "verdict": "safe", "verdict_text": "Dosya artık yok.", "summary": "Bulguyu yok sayabilirsiniz.", "seconds": 0}
    if note and note.startswith("MISSING:"):
        return {"why": why, "reason": first, "target": target,
                "checks": [("warn", "Başlangıç öğesi", f"Bu öğe her açılışta şu programı çalıştırmaya çalışıyor, ama program artık yok:\n{short(note[8:])}"),
                           ("ok", "Risk", "Çalıştırılacak bir şey olmadığı için zarar veremez; muhtemelen kaldırılmış bir uygulamanın kalıntısı.")],
                "verdict": "safe", "verdict_text": "Gerçek risk yok: kaldırılmış bir uygulamanın kalıntısı",
                "summary": "Finder'da gösterip Çöp Sepeti'ne taşıyabilir veya yok sayabilirsiniz.", "seconds": 0}
    if target == deepcheck.own_observer_app():
        return {"why": why, "reason": first, "target": target,
                "checks": [("ok", "Kimlik", "Bu, MySecure'un sizin kurduğunuz gizli gözlemcisi (Crop Helper). Bu Mac'te yerel olarak imzalandı; Apple onayı olmaması bu yüzden normal.")],
                "verdict": "safe", "verdict_text": "MySecure'un kendi bileşeni", "summary": "Yok sayabilirsiniz.", "seconds": 0}
    if note:
        checks.append(("info", "Hedef", note))

    is_app = target.endswith(".app") and os.path.isdir(target)
    exe = _main_exe(target) if is_app else target

    # 1. Konum
    if SUSPICIOUS_DIR_RE.search(target) or HIDDEN_RE.search(target):
        checks.append(("warn", "Konum", f"Alışılmadık bir konumda: {short(target)}. Zararlı yazılımlar gizli veya geçici klasörleri sever."))
    else:
        checks.append(("ok", "Konum", f"Olağan bir konumda: {short(target)}"))

    # 2. İmza ve geliştirici
    si = sign_info(target)
    if si.get("apple"):
        checks.append(("ok", "İmza", "Apple tarafından imzalı."))
    elif si["signed"] and si.get("team") and not si.get("adhoc"):
        who = re.sub(r"\s*\([A-Z0-9]{10}\)$", "", (si.get("authority") or "").replace("Developer ID Application: ", ""))
        checks.append(("ok" if si["valid"] else "info", "İmza",
                       f"Geliştirici: {who or '?'} (kimlik {si['team']})." + ("" if si["valid"] else " Geliştirici kimliği geçerli; paket içeriğinin imzayla eşleşmemesi aşağıda inceleniyor.")))
    elif si.get("adhoc"):
        checks.append(("warn", "İmza", "Yalnızca yerel (ad-hoc) imza var; geliştirici kimliği yok. Kendi derlediğiniz veya açık kaynak araçlarda normaldir."))
    else:
        checks.append(("warn", "İmza", "İmzasız: kimin yaptığı doğrulanamıyor."))

    # 3. Gatekeeper / noter onayı
    if is_app or (exe and os.access(exe, os.X_OK)):
        r = deepcheck._assess(target)
        msg = r.get("msg", "")
        if r["ok"]:
            checks.append(("ok", "Apple onayı (Gatekeeper)", f"Onaylı: {r.get('source') or 'kabul edildi'}."))
        elif "revoked" in msg.lower():
            checks.append(("bad", "Apple onayı (Gatekeeper)", "Apple bu geliştiricinin sertifikasını iptal etmiş. Bu genellikle zararlı yazılım nedeniyle yapılır."))
        else:
            ch = r.get("changes")
            if ch and ch.get("dyld"):
                checks.append(("bad", "Paket bütünlüğü", "Info.plist'e kütüphane enjeksiyonu ayarı (DYLD_) eklenmiş."))
            elif ch and ch.get("code"):
                checks.append(("warn", "Paket bütünlüğü", "İmzadan sonra pakete kod eklenmiş/değiştirilmiş:\n" + "\n".join("• " + c for c in ch["code"][:5])))
            elif ch:
                n = ch["added"] + ch["modified"] + ch["missing"]
                checks.append(("ok", "Paket bütünlüğü",
                               (f"{n} dosya değişmiş/eksik ama hiçbiri program kodu değil" if n else "Değişen dosyaların listesi okunamadı; kod enjeksiyonu ayarı yok")
                               + ". Güncelleme veya önbellek dosyalarından kaynaklanır."))
            elif r.get("outer_signed"):
                checks.append(("ok", "Apple onayı (Gatekeeper)", "Uygulamanın kendisi imzalı; içine sonradan imzasız bir dosya eklenmiş (güncelleyiciler bunu yapar)."))
            else:
                checks.append(("warn", "Apple onayı (Gatekeeper)", f"Onaylanmadı: {msg}. Apple noterliğinden geçmemiş uygulamalar her zaman zararlı değildir, ama kaynağı önemlidir."))

    # 4. Kaynak ve yaş
    checks += _origin(target)
    try:
        st = os.stat(target)
        born = getattr(st, "st_birthtime", st.st_mtime)
        days = (time.time() - born) / 86400
        checks.append(("info", "Ne zamandan beri var", f"{time.strftime('%d.%m.%Y', time.localtime(born))} ({days:.0f} gün önce)."
                       + (" Çok yeni; yakın zamanda kurduğunuz bir şey değilse dikkat edin." if days < 3 else "")))
    except OSError:
        pass

    # 5. Şimdi yeniden tara
    scan_files = [exe] if exe and exe != target else [target]
    if is_app:
        scan_files = [str(p) for p in (Path(target) / "Contents/MacOS").glob("*") if p.is_file()][:10] or scan_files
    checks += _rescan(scan_files)

    # 6. Çalışıyor mu, ağa bağlanıyor mu
    checks += _running(target if is_app else (exe or target))

    # 7. Özet değeri (kullanıcı isterse kendisi aratabilir; MySecure göndermez)
    h = _sha256(exe or target) if (exe or os.path.isfile(target)) else None
    if h:
        checks.append(("info", "SHA-256", f"{h}\nBu özeti isterseniz VirusTotal gibi bir sitede kendiniz aratabilirsiniz; MySecure hiçbir yere göndermez."))

    bad = [c for c in checks if c[0] == "bad"]
    warn = [c for c in checks if c[0] == "warn"]
    good = [c for c in checks if c[0] == "ok"]
    if bad:
        verdict, vt = "risk", "Gerçek risk belirtisi var"
        summary = "Ayrıntılı incelemede ciddi bir işaret bulundu: " + "; ".join(c[1] for c in bad) + ". Karantinaya almanız veya kaldırmanız önerilir."
    elif len(warn) >= 2 or (warn and src in ("clamav", "xprotect", "forge", "tcc")):
        verdict, vt = "caution", "Dikkat: kesin değil, kaynağını kontrol edin"
        summary = ("Kesin bir zararlı yazılım işareti yok, ama birkaç şüpheli nokta var: " + "; ".join(c[1] for c in warn)
                   + ". Bu programı siz kurduysanız ve kaynağını tanıyorsanız yok sayabilirsiniz.")
    else:
        verdict, vt = "safe", "Ayrıntılı incelemede gerçek risk görünmüyor"
        summary = ("Bu bir uyarıydı. " + (f"{len(good)} kontrol temiz çıktı" if good else "Ciddi bir işaret yok")
                   + (f"; tek küçük nokta: {warn[0][1]}" if warn else "") + ". İsterseniz yok sayabilirsiniz.")
    return {"why": why, "reason": first, "target": target, "checks": checks, "verdict": verdict,
            "verdict_text": vt, "summary": summary, "seconds": round(time.time() - t0, 1)}
