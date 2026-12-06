"""Yerel HTTP sunucusu: arayüzü sunar ve tarama/eylem API'sini sağlar.

Yalnızca 127.0.0.1'e bağlanır. Tüm /api çağrıları, sayfaya gömülen rastgele bir
token ve doğru Host başlığı ister; böylece başka web siteleri bu API'yi
tetikleyemez.
"""
from __future__ import annotations

import json
import os
import secrets
import shlex
import shutil
import subprocess
import threading
from dataclasses import asdict
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import apps, deepcheck, integrations, investigate, maint, privacy, procmon, scanner, stealth
from .util import DATA_DIR, LANGS, QUARANTINE_DIR, TRASH_DIR, L, lang, load_settings, move_to_trash, run, save_settings, unique_dest, which

UI_DIR = Path(__file__).resolve().parent.parent / "ui"
IGNORE_FILE = DATA_DIR / "ignored.json"
HISTORY_FILE = DATA_DIR / "history.json"
LAST_FILE = DATA_DIR / "last_report.json"
QMANIFEST = QUARANTINE_DIR / "manifest.json"

TOKEN = secrets.token_urlsafe(24)
IDLE_EXIT_SECONDS = 240


def _load(path: Path, default):
    try:
        return json.loads(path.read_text())
    except Exception:
        return default


def _save(path: Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1))
    tmp.replace(path)


class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.running = False
        self.progress = 0.0
        self.step = ""
        self.report = _load(LAST_FILE, None)
        self.task_msg = ""
        self.last_ping = time.time()
        self.procs = None
        self.started = time.time()

    def findings_by_id(self) -> dict:
        return {f["id"]: f for f in (self.report or {}).get("findings", [])}


S = State()


def do_scan(deep: bool):
    def prog(p, step):
        with S.lock:
            S.progress, S.step = p, step

    try:
        ignored = set(_load(IGNORE_FILE, []))
        rep = scanner.run_scan(deep, prog, ignored)
        _save(LAST_FILE, rep)
        hist = _load(HISTORY_FILE, [])
        hist.append({"time": rep["time"], "score": rep["score"], "deep": deep,
                     "counts": {s: sum(1 for f in rep["findings"] if f["severity"] == s) for s in scanner.SEVERITY_WEIGHT}})
        _save(HISTORY_FILE, hist[-30:])
        with S.lock:
            S.report = rep
    finally:
        with S.lock:
            S.running = False


def _drop_finding(fid: str):
    with S.lock:
        if not S.report:
            return
        S.report["findings"] = [f for f in S.report["findings"] if f["id"] != fid]
        S.report["score"] = scanner.health_score([scanner.Finding(**{k: v for k, v in f.items() if k in scanner.Finding.__dataclass_fields__})
                                                  for f in S.report["findings"]])
        S.report["junk_bytes"] = sum(f.get("size") or 0 for f in S.report["findings"]
                                     if f["module"] == "junk" and f["severity"] != "info"
                                     and ("trash" in f["actions"] or "clean_trash" in f["actions"]))
        _save(LAST_FILE, S.report)


def quarantine(path: str) -> str:
    src = Path(path)
    dest = unique_dest(QUARANTINE_DIR / time.strftime("%Y%m%d"), src.name + ".quarantined")
    shutil.move(str(src), str(dest))
    os.chmod(dest, 0o000) if dest.is_file() else None
    man = _load(QMANIFEST, [])
    man.append({"original": path, "stored": str(dest), "time": time.strftime("%Y-%m-%d %H:%M")})
    _save(QMANIFEST, man)
    return str(dest)


def restore(stored: str) -> str:
    man = _load(QMANIFEST, [])
    item = next((m for m in man if m["stored"] == stored), None)
    if not item:
        raise ValueError("Karantina kaydı bulunamadı")
    if os.path.exists(item["original"]):
        raise FileExistsError("Orijinal konumda zaten bir dosya var")
    os.chmod(stored, 0o644) if os.path.isfile(stored) else None
    Path(item["original"]).parent.mkdir(parents=True, exist_ok=True)
    shutil.move(stored, item["original"])
    _save(QMANIFEST, [m for m in man if m["stored"] != stored])
    return item["original"]


def perform(fid: str, action: str) -> str:
    f = S.findings_by_id().get(fid)
    if not f:
        raise ValueError("Bulgu bulunamadı (rapor değişmiş olabilir, yeniden tarayın)")
    if action not in f["actions"] and action != "ignore":
        raise PermissionError("Bu bulgu için izin verilmeyen eylem")
    path = f.get("path")

    if action == "ignore":
        ign = _load(IGNORE_FILE, [])
        if fid not in ign:
            ign.append(fid)
        _save(IGNORE_FILE, ign)
        _drop_finding(fid)
        return "Bulgu yok sayılanlara eklendi"
    if action == "reveal":
        subprocess.run(["open", "-R", path], timeout=15)
        return "Finder'da gösterildi"
    if action == "trash":
        for pth in (f.get("paths") or [path]):
            if os.path.exists(pth) or os.path.islink(pth):
                move_to_trash(pth)
        _drop_finding(fid)
        return f"Çöp Sepeti'ne taşındı"
    if action == "quarantine":
        dest = quarantine(path)
        _drop_finding(fid)
        return "Karantinaya alındı"
    if action == "disable_agent":
        uid = os.getuid()
        run(["launchctl", "bootout", f"gui/{uid}", path], timeout=15)
        move_to_trash(path)
        _drop_finding(fid)
        return "Başlangıç öğesi durduruldu ve Çöp Sepeti'ne taşındı"
    if action == "clean_trash":
        n = 0
        for p in TRASH_DIR.iterdir():
            try:
                if p.is_dir() and not p.is_symlink():
                    shutil.rmtree(p)
                else:
                    p.unlink()
                n += 1
            except OSError:
                pass
        _drop_finding(fid)
        return f"Çöp Sepeti boşaltıldı ({n} öğe)"
    if action in UPDATE_ACTIONS:
        return start_updates([fid])
    if action == "lynis_audit":
        start_lynis()
        return "Lynis denetimi başladı (~1 dk); durum üst çubukta görünecek"
    if action == "freshclam":
        start_freshclam()
        return "İmza güncellemesi başlatıldı"
    raise ValueError("Bilinmeyen eylem")


# --------------------------------------------------------------------------- güncellemeler
UPDATE_ACTIONS = ("brew_upgrade", "mas_upgrade")
UPD = {"running": False, "items": {}, "errors": {}, "total": 0}


def _update_label(f: dict) -> str:
    path = f.get("path") or ""
    if path == "brew:all:":
        return "Homebrew paketleri"
    return path.split(":", 2)[-1] if path.startswith("brew:") else f["title"].split(": ", 1)[-1]


def _update_error(out: str, hint: str) -> str:
    low = out.lower()
    if "-128" in out:
        return "Şifre penceresi iptal edildi."
    if "sudo" in low or "password" in low or "a terminal is required" in low:
        return f"Yönetici şifresi gerekiyor. Terminal'de kendiniz çalıştırın: {hint}"
    if "not signed in" in low or "sign in" in low:
        return "App Store'a giriş yapılmamış. App Store › Güncellemeler'den güncelleyin."
    lines = [l.strip() for l in out.strip().splitlines() if l.strip()]
    return (lines[-1] if lines else "Bilinmeyen hata")[:220]


def start_updates(ids: list[str]) -> str:
    """Seçilen güncellemeleri sırayla uygular: Homebrew paketleri tek tek, App Store uygulamaları
    tek bir yönetici penceresiyle (mas root ister; şifreyi macOS sorar, MySecure görmez)."""
    fs = S.findings_by_id()
    items = [fs[i] for i in dict.fromkeys(ids) if i in fs and any(a in fs[i]["actions"] for a in UPDATE_ACTIONS)]
    if not items:
        raise ValueError("Güncellenecek öğe bulunamadı (rapor değişmiş olabilir, yeniden tarayın)")
    brew, mas = which("brew"), which("mas")
    with S.lock:
        if UPD["running"]:
            raise RuntimeError("Bir güncelleme zaten sürüyor")
        UPD.update(running=True, items={f["id"]: "queued" for f in items}, errors={}, total=len(items))

    def finish(f, rc, out, hint):
        with S.lock:
            UPD["items"][f["id"]] = "ok" if rc == 0 else "fail"
            if rc != 0:
                UPD["errors"][f["id"]] = _update_error(out, hint)
        if rc == 0:
            _drop_finding(f["id"])

    def job():
        env = {**os.environ, "NONINTERACTIVE": "1", "HOMEBREW_NO_ENV_HINTS": "1"}
        brews = [f for f in items if (f.get("path") or "").startswith("brew:")]
        stores = [f for f in items if (f.get("path") or "").startswith("mas:")]
        n = 0
        for f in brews:
            n += 1
            _, kind, name = f["path"].split(":", 2)
            cmd = [brew or "brew", "upgrade"] + (["--cask", name] if kind == "cask" else [name] if kind == "formula" else ["--formula"])
            with S.lock:
                UPD["items"][f["id"]] = "running"
                S.task_msg = f"Güncelleniyor ({n}/{len(items)}): {_update_label(f)}…"
            if not brew:
                finish(f, 1, "Homebrew bulunamadı", "")
                continue
            try:
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=3600, env=env,
                                   stdin=subprocess.DEVNULL, errors="replace")
                rc, out = p.returncode, p.stdout + p.stderr
            except Exception as e:
                rc, out = 1, str(e)
            finish(f, rc, out, "brew " + " ".join(cmd[1:]))
        if stores:
            with S.lock:
                for f in stores:
                    UPD["items"][f["id"]] = "running"
                S.task_msg = f"App Store güncelleniyor: {', '.join(_update_label(f) for f in stores)} (macOS şifre isteyecek)…"
            ids_ = [f["path"][4:] for f in stores]
            if not mas:
                rc, out = 1, "mas bulunamadı (brew install mas)"
            else:
                shell = " ".join([shlex.quote(mas), "update", *[shlex.quote(i) for i in ids_ if i.isdigit()]])
                prompt = L("MySecure: App Store uygulamalarını güncellemek için yönetici izni gerekiyor.",
                           "MySecure needs administrator permission to update App Store apps.")
                script = f"do shell script {json.dumps(shell)} with prompt {json.dumps(prompt)} with administrator privileges"
                rc, out, _ = run(["osascript", "-e", script], timeout=3600, merge_err=True)
            for f in stores:
                finish(f, rc, out, "sudo mas update " + f["path"][4:])
        with S.lock:
            ok = sum(1 for v in UPD["items"].values() if v == "ok")
            bad = sum(1 for v in UPD["items"].values() if v == "fail")
            UPD["running"] = False
            S.task_msg = f"Güncelleme bitti: {ok} başarılı" + (f", {bad} başarısız" if bad else " ✓")
    threading.Thread(target=job, daemon=True).start()
    n = len(items)
    return f"{n} güncelleme başlatıldı" + (" (App Store için macOS şifre isteyecek)" if any((f.get("path") or "").startswith("mas:") for f in items) else "")


def start_lynis():
    from . import lynis
    with S.lock:
        if S.task_msg.startswith("Lynis denetliyor"):
            raise RuntimeError("Lynis denetimi zaten sürüyor")
        S.task_msg = "Lynis denetliyor… (~1 dk)"

    def job():
        try:
            res = lynis.run_audit()
            ign = set(_load(IGNORE_FILE, []))
            new = [asdict(x) for x in lynis.findings(scanner.Finding) if x.id not in ign]
            with S.lock:
                if S.report:
                    S.report["findings"] = [f for f in S.report["findings"] if not str(f["id"]).startswith("lynis:")] + new
                    S.report["score"] = scanner.health_score([scanner.Finding(**{k: v for k, v in f.items() if k in scanner.Finding.__dataclass_fields__})
                                                              for f in S.report["findings"]])
                    _save(LAST_FILE, S.report)
                S.task_msg = f"Lynis tamamlandı ✓ puan {res.get('hardening_index')}/100 · Sistem Güvenliği sayfasında"
        except Exception as e:
            with S.lock:
                S.task_msg = f"Lynis başarısız: {e}"
    threading.Thread(target=job, daemon=True).start()


def start_freshclam():
    fc = which("freshclam")
    if not fc:
        raise FileNotFoundError("freshclam bulunamadı")

    def job():
        with S.lock:
            S.task_msg = "ClamAV imzaları güncelleniyor…"
        rc, out, err = run([fc], timeout=900, merge_err=True)
        with S.lock:
            S.task_msg = "İmzalar güncellendi ✓" if rc == 0 else "Güncelleme başarısız: " + out.strip().splitlines()[-1][:200] if out.strip() else "Güncelleme başarısız"
    threading.Thread(target=job, daemon=True).start()


FORGE = {"running": False}


def start_forge():
    """YARA-Forge kurallarını indirir (yalnızca kullanıcı düğmeye bastığında)."""
    if FORGE["running"]:
        raise RuntimeError("İndirme zaten sürüyor")
    FORGE["running"] = True

    def say(msg):
        with S.lock:
            S.task_msg = msg

    def job():
        try:
            meta = deepcheck.install_forge(say)
            say(f"YARA-Forge kuruldu ✓ {meta['rules']} kural · yeniden tarayın")
        except Exception as e:
            say(f"YARA-Forge kurulamadı: {e}")
        finally:
            FORGE["running"] = False
    threading.Thread(target=job, daemon=True).start()


class Handler(BaseHTTPRequestHandler):
    server_version = "MySecure"

    def log_message(self, *a):
        pass

    def _send(self, code: int, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode(), "application/json; charset=utf-8")

    def _host_ok(self) -> bool:
        port = self.server.server_address[1]
        return self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}")

    def _auth(self) -> bool:
        return self._host_ok() and secrets.compare_digest(self.headers.get("X-Token", ""), TOKEN)

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, b"forbidden", "text/plain")
        path = self.path.split("?")[0]
        if path in ("/", "/index.html"):
            html = (UI_DIR / "index.html").read_text().replace("{{TOKEN}}", TOKEN).replace("{{LANG}}", lang())
            return self._send(200, html.encode(), "text/html; charset=utf-8")
        if path == "/i18n.js":
            lg = lang()
            cat = UI_DIR / "i18n" / f"{lg}.json"
            data = cat.read_text() if lg != "tr" and cat.exists() else "null"
            body = f"window.I18N_CATALOG = {data};\n" + (UI_DIR / "i18n.js").read_text()
            return self._send(200, body.encode(), "text/javascript; charset=utf-8")
        if path in ("/app.js", "/app.css"):
            ctype = "text/javascript" if path.endswith(".js") else "text/css"
            return self._send(200, (UI_DIR / path[1:]).read_bytes(), ctype + "; charset=utf-8")
        if path == "/api/processes":
            if not self._auth():
                return self._send(403, b"forbidden", "text/plain")
            S.last_ping = time.time()
            data = procmon.analyze()
            with S.lock:
                S.procs = data
            return self._json(200, data)
        if path == "/api/method":
            if not self._auth():
                return self._send(403, b"forbidden", "text/plain")
            return self._json(200, {**deepcheck.method_info(), "forge_running": FORGE["running"]})
        if path == "/api/protection":
            if not self._auth():
                return self._send(403, b"forbidden", "text/plain")
            return self._json(200, integrations.overview())
        if path in ("/api/apps", "/api/maint", "/api/privacy", "/api/footprint"):
            if not self._auth():
                return self._send(403, b"forbidden", "text/plain")
            try:
                fn = {"/api/apps": apps.list_apps, "/api/maint": maint.status, "/api/privacy": privacy.status,
                      "/api/footprint": integrations.footprint}[path]
                return self._json(200, fn())
            except Exception as e:
                return self._json(500, {"error": str(e)})
        if path == "/api/stealth":
            if not self._auth():
                return self._send(403, b"forbidden", "text/plain")
            return self._json(200, stealth.analyze())
        if path == "/api/state":
            if not self._auth():
                return self._send(403, b"forbidden", "text/plain")
            S.last_ping = time.time()
            with S.lock:
                return self._json(200, {
                    "running": S.running, "progress": S.progress, "step": S.step,
                    "report": S.report, "history": _load(HISTORY_FILE, []),
                    "task": S.task_msg, "ignored": len(_load(IGNORE_FILE, [])),
                    "updates": {"running": UPD["running"], "items": dict(UPD["items"]), "errors": dict(UPD["errors"])},
                    "quarantine": _load(QMANIFEST, []),
                })
        self._send(404, b"not found", "text/plain")

    def do_POST(self):
        if not self._auth():
            return self._send(403, b"forbidden", "text/plain")
        try:
            n = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return self._json(400, {"error": "geçersiz istek"})
        path = self.path
        try:
            if path == "/api/scan":
                with S.lock:
                    if S.running:
                        return self._json(409, {"error": "Tarama zaten sürüyor"})
                    S.running, S.progress, S.step = True, 0.0, "Başlatılıyor…"
                threading.Thread(target=do_scan, args=(bool(body.get("deep")),), daemon=True).start()
                return self._json(200, {"ok": True})
            if path == "/api/settings":
                st = load_settings()
                if body.get("lang") in LANGS:
                    st["lang"] = body["lang"]
                save_settings(st)
                return self._json(200, {"ok": True, "settings": st})
            if path == "/api/i18n_missing":
                f = DATA_DIR / "i18n_missing.txt"
                seen = set(f.read_text().splitlines()) if f.exists() else set()
                new = [str(x).replace("\n", " ")[:400] for x in body.get("strings", [])[:200]]
                new = [x for x in new if x not in seen]
                if new:
                    with f.open("a") as fh:
                        fh.write("".join(x + "\n" for x in new))
                return self._json(200, {"ok": True})
            if path == "/api/updates":
                ids = body.get("ids") or []
                if not isinstance(ids, list):
                    raise ValueError("geçersiz liste")
                return self._json(200, {"ok": True, "message": start_updates([str(x) for x in ids])})
            if path == "/api/action":
                msg = perform(str(body.get("id")), str(body.get("action")))
                return self._json(200, {"ok": True, "message": msg})
            if path == "/api/app_files":
                return self._json(200, apps.related_files(str(body.get("path"))))
            if path == "/api/uninstall":
                files = body.get("files") or []
                if not isinstance(files, list):
                    raise ValueError("geçersiz dosya listesi")
                r = apps.uninstall(str(body.get("path")), [str(x) for x in files])
                return self._json(200, {"ok": True, **r})
            if path == "/api/icons":
                items = body.get("items") or []
                if not isinstance(items, list):
                    raise ValueError("geçersiz liste")
                return self._json(200, apps.icons(items))
            if path == "/api/app_reveal":
                apps.reveal(str(body.get("path")))
                return self._json(200, {"ok": True})
            if path == "/api/maint_run":
                return self._json(200, {"ok": True, "message": maint.start(str(body.get("key")))})
            if path == "/api/privacy_clear":
                return self._json(200, {"ok": True, "message": privacy.clear(str(body.get("id")))})
            if path == "/api/disk":
                return self._json(200, apps.disk_summary(bool(body.get("start"))))
            if path == "/api/disk_open":
                apps.open_in_grandperspective(str(body.get("path")))
                return self._json(200, {"ok": True, "message": "GrandPerspective açılıyor"})
            if path == "/api/stealth_snap":
                stealth.take_watched_snapshot()
                return self._json(200, {"ok": True, "message": "İzlenen anlık görüntü alındı"})
            if path == "/api/kill":
                n = procmon.kill(str(body.get("id")), S.procs)
                return self._json(200, {"ok": True, "message": f"{n} işlem kapatıldı"})
            if path in ("/api/trust", "/api/untrust"):
                pth = str(body.get("id"))
                g = next((p for p in (S.procs or {}).get("processes", []) if p["id"] == pth), None)
                if not g:
                    raise ValueError("İşlem listede yok")
                if path == "/api/trust":
                    if not g["trustable"]:
                        raise PermissionError("Bu işlem güvenilir olarak işaretlenemez")
                    procmon.trust(pth)
                    return self._json(200, {"ok": True, "message": f"{g['name']} güvenilir olarak işaretlendi"})
                procmon.untrust(pth)
                return self._json(200, {"ok": True, "message": f"{g['name']} güvenilir listesinden çıkarıldı"})
            if path == "/api/proc_reveal":
                pth = str(body.get("id"))
                if not any(p["id"] == pth for p in (S.procs or {}).get("processes", [])):
                    raise ValueError("İşlem listede yok")
                subprocess.run(["open", "-R", pth], timeout=15)
                return self._json(200, {"ok": True, "message": "Finder'da gösterildi"})
            if path == "/api/restore":
                orig = restore(str(body.get("stored")))
                return self._json(200, {"ok": True, "message": f"Geri yüklendi: {orig}"})
            if path == "/api/unignore_all":
                _save(IGNORE_FILE, [])
                return self._json(200, {"ok": True, "message": "Yok sayılanlar temizlendi; yeniden tarayın"})
            if path == "/api/lynis":
                start_lynis()
                return self._json(200, {"ok": True, "message": "Lynis denetimi başladı (~1 dk); durum üst çubukta görünecek"})
            if path == "/api/investigate":
                fid = body.get("id")
                with S.lock:
                    f = next((x for x in (S.report or {}).get("findings", []) if x["id"] == fid), None)
                if not f:
                    return self._json(404, {"error": "Bulgu bulunamadı; yeniden tarayın"})
                return self._json(200, investigate.investigate(f))
            if path == "/api/forge":
                if body.get("remove"):
                    deepcheck.remove_forge()
                    return self._json(200, {"ok": True, "message": "YARA-Forge kuralları kaldırıldı"})
                start_forge()
                return self._json(200, {"ok": True, "message": "YARA-Forge kuralları indiriliyor"})
            if path == "/api/freshclam":
                start_freshclam()
                return self._json(200, {"ok": True, "message": "İmza güncellemesi başlatıldı"})
        except Exception as e:
            return self._json(400, {"error": str(e)})
        self._json(404, {"error": "bilinmeyen uç nokta"})


def session_loop():
    """MySecure'un açık olduğu zamanları kaydeder (sessiz/izlenen ayrımı için)."""
    while True:
        try:
            stealth.mark_session(S.started, time.time())
        except Exception:
            pass
        time.sleep(15)


def watchdog(httpd):
    while True:
        time.sleep(15)
        with S.lock:
            idle = time.time() - S.last_ping > IDLE_EXIT_SECONDS and not S.running
        if idle:
            httpd.shutdown()
            return


def serve(port: int = 0, open_window: bool = True, stay: bool = False):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = f"http://127.0.0.1:{httpd.server_address[1]}/"
    print(f"MySecure çalışıyor: {url}", flush=True)
    if open_window:
        open_ui(url)
    threading.Thread(target=session_loop, daemon=True).start()
    if not stay:
        threading.Thread(target=watchdog, args=(httpd,), daemon=True).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


def open_ui(url: str):
    """Mümkünse Chromium tabanlı bir tarayıcıda adres çubuksuz 'uygulama penceresi' açar."""
    for app in ("Google Chrome", "Brave Browser", "Microsoft Edge", "Chromium"):
        if os.path.exists(f"/Applications/{app}.app"):
            subprocess.run(["open", "-na", app, "--args", f"--app={url}", "--window-size=1280,860"], timeout=15)
            return
    subprocess.run(["open", url], timeout=15)
