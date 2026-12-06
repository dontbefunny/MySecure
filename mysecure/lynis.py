"""Lynis (CISOfy, GPL-3.0) entegrasyonu.

Lynis'i yönetici yetkisi OLMADAN çalıştırır, makine tarafından okunabilir
raporunu (report.dat) ayrıştırır ve sonuçları Türkçe bulgulara çevirir.
Lynis Linux ağırlıklı bir araç olduğundan macOS'ta anlamsız olan öneriler
elenir; ham rapor her zaman ~/.mysecure/lynis/ altında durur.
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

from .util import DATA_DIR, run, which

OUT_DIR = DATA_DIR / "lynis"
RESULT_FILE = DATA_DIR / "lynis.json"
STALE_DAYS = 30

# macOS'ta yanlış alarm veren / uygulanamayan Lynis testleri
MAC_NOISE = {
    "AUTH-9262",  # PAM parola gücü modülü (Linux)
    "HTTP-6640", "HTTP-6643",  # Apache mod_evasive / modsecurity
    "NAME-4404",  # /etc/hosts'a FQDN ekle
    "FILE-6310",  # /tmp, /var, /home macOS'ta zaten sembolik bağ
    "HRDN-7222",  # derleyicileri yalnızca root'a aç (geliştirici Mac'inde anlamsız)
    "TOOL-5002",  # Ansible/Puppet gibi otomasyon aracı yok
    "PKGS-7398",  # paket denetim aracı: MySecure Güncellemeler modülü bu işi yapıyor
    "LOGG-2190",  # silinmiş ama açık dosyalar: macOS'ta her zaman olur
}

# Bilinen testlerin Türkçe açıklaması: (başlık, ne yapmalı)
TR = {
    "NETW-2705": ("Yalnızca bir DNS sunucusu yanıt veriyor",
                  "O sunucu (genelde modem) çökerse alan adı çözümlemesi durur. İsterseniz yedek bir sunucu ekleyin: System Settings › Network › Wi-Fi › Details… › DNS › + › 1.1.1.1 veya 9.9.9.9 (modem satırı ilk sırada kalsın)."),
    "FILE-7524": ("Bazı dosyaların izinleri gereğinden geniş",
                  "Lynis'in günlüğünde hangi dosyalar olduğu yazıyor; çoğu zaman zararsızdır."),
    "HOME-9304": ("Bazı ev klasörlerinin izinleri gevşek olabilir",
                  "Diğer kullanıcılar ev klasörünüzü listeleyebiliyor olabilir. Tek kullanıcılı Mac'te risk düşüktür."),
    "CONT-8104": ("Docker uyarıları kontrol edilmeli",
                  "Terminal'de `docker info` çalıştırıp WARNING satırlarına bakın."),
    "SSH-7408": ("SSH sunucu ayarları sıkılaştırılabilir",
                 "Uzaktan Oturum Açma'yı kullanmıyorsanız Sistem Ayarları › Genel › Paylaşma'dan kapatın."),
    "FIRE-4590": ("Güvenlik duvarı kapalı", "Sistem Ayarları › Ağ › Güvenlik Duvarı'nı açın."),
    "MACF-6208": ("Uygulama korumaları denetlenmeli", ""),
    "BANN-7126": ("Giriş uyarı metni yok", "Kişisel Mac için gerekli değil."),
    "AUTH-9286": ("Parola süre sınırı yok", "Kişisel Mac için gerekli değil."),
    "KRNL-5830": ("Yeniden başlatma bekleniyor", "Kurulan güncellemelerin etkinleşmesi için Mac'i yeniden başlatın."),
}


def available() -> bool:
    return bool(which("lynis"))


def load() -> dict | None:
    try:
        return json.loads(RESULT_FILE.read_text())
    except Exception:
        return None


def parse(report: str) -> dict:
    """report.dat → sözlük. Satır biçimi: anahtar=değer, listeler anahtar[]=değer."""
    res = {"warnings": [], "suggestions": [], "skipped": [], "hardening_index": None, "version": ""}
    for line in report.splitlines():
        if "=" not in line or line.startswith("#"):
            continue
        k, v = line.split("=", 1)
        if k in ("warning[]", "suggestion[]"):
            parts = (v.split("|") + ["", "", ""])[:4]
            item = {"test": parts[0], "text": parts[1], "details": "" if parts[2] in ("-", "") else parts[2],
                    "solution": "" if parts[3] in ("-", "") else re.sub(r"^text:", "", parts[3])}
            res["warnings" if k == "warning[]" else "suggestions"].append(item)
        elif k == "hardening_index":
            res["hardening_index"] = int(v) if v.isdigit() else None
        elif k == "lynis_version":
            res["version"] = v
        elif k == "skipped_test[]" or k == "test_skipped[]":
            res["skipped"].append(v.split("|")[0])
    return res


def run_audit() -> dict:
    """Lynis'i yetkisiz modda çalıştırır (~1 dk), sonucu kaydeder ve döner."""
    lynis = which("lynis")
    if not lynis:
        raise FileNotFoundError("Lynis kurulu değil: brew install lynis")
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    rep, log = OUT_DIR / "report.dat", OUT_DIR / "lynis.log"
    for p in (rep, log):
        p.unlink(missing_ok=True)
    t0 = time.time()
    rc, out, _ = run([lynis, "audit", "system", "--quick", "--no-colors",
                      "--report-file", str(rep), "--log-file", str(log)], timeout=900, merge_err=True)
    if not rep.exists():
        tail = (out.strip().splitlines() or ["çıktı yok"])[-1][:200]
        raise RuntimeError(f"Lynis rapor üretmedi (çıkış {rc}): {tail}")
    res = parse(rep.read_text(errors="replace"))
    res["when"] = time.time()
    res["duration"] = round(time.time() - t0)
    res["report_path"] = str(rep)
    res["log_path"] = str(log)
    if log.exists():  # FILE-7524'ün hangi dosyalar için olduğu yalnızca günlükte yazar
        res["perm_issues"] = re.findall(r"Outcome: permissions of file (\S+) are not matching expected value \((\d+) != (\d+)\)",
                                        log.read_text(errors="replace"))
    RESULT_FILE.write_text(json.dumps(res, ensure_ascii=False, indent=1))
    return res


def _tr(item: dict) -> tuple[str, str]:
    title, todo = TR.get(item["test"], (item["text"], ""))
    extra = [x for x in (item["details"], item["solution"]) if x]
    todo = todo or ("Öneri: " + " · ".join(extra) if extra else "")
    return title, todo


def findings(Finding) -> list:
    """Kaydedilmiş son Lynis sonucundan Finding listesi üretir (Lynis'i çalıştırmaz)."""
    m = "security"
    if not available():
        return []
    res = load()
    if not res:
        return [Finding(m, "info", "Lynis denetimi henüz yapılmadı",
                        "Lynis sistem ayarlarını yüzlerce kurala göre denetler ve bir sağlamlaştırma puanı verir. "
                        "Yönetici şifresi istemez, yaklaşık 1 dakika sürer.",
                        actions=["lynis_audit"], id="lynis:none")]
    f = []
    age = (time.time() - res.get("when", 0)) / 86400
    when = time.strftime("%d.%m.%Y %H:%M", time.localtime(res.get("when", 0)))
    hi = res.get("hardening_index")
    sev = "info" if hi is None or hi >= 70 else "low" if hi >= 55 else "medium"
    hidden = [s for s in res["suggestions"] if s["test"] in MAC_NOISE]
    f.append(Finding(m, sev, f"Lynis sağlamlaştırma puanı: {hi if hi is not None else '?'}/100",
                     f"Son denetim: {when} · Lynis {res.get('version', '')} · {res.get('duration', '?')} sn\n"
                     f"{len(res['warnings'])} uyarı, {len(res['suggestions']) - len(hidden)} öneri "
                     f"({len(hidden)} öneri macOS'ta geçerli olmadığı için gizlendi).\n"
                     "Puan yönetici yetkisi olmadan ölçüldü; birkaç test atlandı. 70 ve üstü kişisel bir Mac için iyidir.",
                     res.get("report_path"), actions=["lynis_audit", "reveal"], id="lynis:score",
                     advice="Ham rapor ve günlük aynı klasörde: lynis.log hangi dosyaların sorun çıkardığını gösterir."))
    if age > STALE_DAYS:
        f.append(Finding(m, "low", f"Lynis denetimi {int(age)} gün önce yapıldı",
                         "Ayarlar zamanla değişir; ayda bir yeniden denetlemek iyi olur.",
                         actions=["lynis_audit"], id="lynis:stale"))
    for w in res["warnings"]:
        title, todo = _tr(w)
        f.append(Finding(m, "low", f"Lynis uyarısı: {title}", f"[{w['test']}] {w['text']}",
                         advice=todo, id=f"lynis:w:{w['test']}:{w['details']}"[:120]))
    seen = set()
    for s in res["suggestions"]:
        if s["test"] in MAC_NOISE or s["test"] in seen or any(w["test"] == s["test"] for w in res["warnings"]):
            continue
        seen.add(s["test"])
        title, todo = _tr(s)
        text = f"[{s['test']}] {s['text']}"
        if s["test"] == "FILE-7524" and res.get("perm_issues"):
            text += "\n" + "\n".join(f"{p}: {cur} (önerilen {exp})" for p, cur, exp in res["perm_issues"])
            if all(p.startswith("/etc/ssh/") for p, _, _ in res["perm_issues"]):
                todo = "Bu macOS'un varsayılan ayarı; Uzaktan Oturum Açma kapalıysa bir etkisi yoktur."
        f.append(Finding(m, "info", f"Lynis önerisi: {title}", text,
                         advice=todo, id=f"lynis:s:{s['test']}"))
    return f
