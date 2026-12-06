"""Ortak yardımcılar: komut çalıştırma, imza kontrolü, boyut hesaplama."""
from __future__ import annotations

import functools
import hashlib
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

HOME = Path.home()
DATA_DIR = HOME / ".mysecure"
QUARANTINE_DIR = DATA_DIR / "quarantine"
TRASH_DIR = HOME / ".Trash"


def run(cmd: list[str], timeout: float = 30, merge_err: bool = False) -> tuple[int, str, str]:
    """Bir komutu çalıştırır, (rc, stdout, stderr) döner. Hata olursa rc=-1."""
    try:
        p = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            errors="replace",
        )
        if merge_err:
            return p.returncode, p.stdout + p.stderr, ""
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"
    except (FileNotFoundError, PermissionError, OSError) as e:
        return -1, "", str(e)


def which(name: str) -> str | None:
    for p in (f"/opt/homebrew/bin/{name}", f"/usr/local/bin/{name}"):
        if os.path.exists(p):
            return p
    return shutil.which(name)


@functools.lru_cache(maxsize=4096)
def sign_info(path: str) -> dict:
    """codesign ile imza bilgisi. signed/valid/apple/adhoc/team/authority."""
    info = {"signed": False, "valid": False, "apple": False, "adhoc": False, "team": None, "authority": None, "notarized": None}
    if not path or not os.path.exists(path):
        return info
    rc, out, _ = run(["codesign", "-dv", "--verbose=2", path], timeout=15, merge_err=True)
    if "code object is not signed" in out or rc == -1:
        return info
    info["signed"] = True
    auths = re.findall(r"^Authority=(.+)$", out, re.M)
    if auths:
        info["authority"] = auths[0]
    team = re.search(r"^TeamIdentifier=(.+)$", out, re.M)
    if team and team.group(1) != "not set":
        info["team"] = team.group(1)
    if "Signature=adhoc" in out:
        info["adhoc"] = True
    if any(a in ("Software Signing", "Apple Mac OS Application Signing") for a in auths) or (
        auths and auths[-1] == "Apple Root CA" and not info["team"]
    ):
        info["apple"] = True
    rc2, _, _ = run(["codesign", "--verify", "--strict", path], timeout=30)
    info["valid"] = rc2 == 0
    return info


def du_bytes(path: Path | str, timeout: float = 60) -> int:
    rc, out, _ = run(["du", "-sk", str(path)], timeout=timeout)
    try:
        return int(out.split()[0]) * 1024
    except (IndexError, ValueError):
        return 0


def human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit in ("B", "KB") else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def fingerprint(*parts: str) -> str:
    return hashlib.sha1("|".join(parts).encode()).hexdigest()[:16]


def unique_dest(folder: Path, name: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    dest = folder / name
    if not dest.exists():
        return dest
    stem, suf = os.path.splitext(name)
    return folder / f"{stem} {time.strftime('%H.%M.%S')}{suf}"


def move_to_trash(path: str) -> str:
    """Dosyayı/klasörü kullanıcının Çöp Sepeti'ne taşır (geri alınabilir)."""
    src = Path(path)
    if not src.exists() and not src.is_symlink():
        raise FileNotFoundError(path)
    dest = unique_dest(TRASH_DIR, src.name)
    shutil.move(str(src), str(dest))
    return str(dest)


def short(path: str) -> str:
    h = str(HOME)
    return "~" + path[len(h):] if path.startswith(h) else path


# ---- Settings and language -------------------------------------------------
SETTINGS_FILE = DATA_DIR / "settings.json"
LANGS = ("tr", "en")


def load_settings() -> dict:
    try:
        import json
        return json.loads(SETTINGS_FILE.read_text())
    except Exception:
        return {}


def save_settings(d: dict):
    import json
    DATA_DIR.mkdir(exist_ok=True)
    SETTINGS_FILE.write_text(json.dumps(d, ensure_ascii=False, indent=1))


def lang() -> str:
    """UI language: the saved choice, else the macOS preferred language (tr/en)."""
    v = load_settings().get("lang")
    if v in LANGS:
        return v
    rc, out, _ = run(["defaults", "read", "-g", "AppleLanguages"], timeout=5)
    first = re.search(r'"?([a-zA-Z-]+)', out.split("(", 1)[-1]) if rc == 0 else None
    return "tr" if first and first.group(1).lower().startswith("tr") else "en"


def L(tr: str, en: str) -> str:
    """For the few texts that never reach the page (macOS dialogs, notifications)."""
    return en if lang() == "en" else tr


def T(s: str) -> str:
    """Exact catalog lookup (ui/i18n/<lang>.json) for text shown outside the page."""
    lg = lang()
    if lg == "tr":
        return s
    try:
        import json
        cat = json.loads((Path(__file__).resolve().parent.parent / "ui" / "i18n" / f"{lg}.json").read_text())
        return cat.get(s, s)
    except Exception:
        return s
