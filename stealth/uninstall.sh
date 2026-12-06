#!/bin/bash
# Gizli gözlemciyi (hangi adla kurulduysa) ve topladığı verileri tamamen kaldırır.
QUIET="${1:-}"
KEEP="${3:-}"   # install.sh yeni veri klasörünü korumak için verir
# Messages follow MySecure's language (~/.mysecure/settings.json), else the macOS language.
L() { local l; l="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("lang",""))' "$HOME/.mysecure/settings.json" 2>/dev/null)"
  [ -z "$l" ] && { defaults read -g AppleLanguages 2>/dev/null | grep -q '"\?tr' && l=tr || l=en; }
  [ "$l" = "en" ] && echo "$2" || echo "$1"; }
say() { [ "$QUIET" = "--quiet" ] || echo "$@"; }

remove_install() {  # $1 = json yapılandırma dosyası
  [ -f "$1" ] || return 0
  eval "$(python3 - "$1" <<'PY'
import json, shlex, sys
c = json.load(open(sys.argv[1]))
app = c.get("app") or ("/".join(c["path"].split("/")[:-3]) if c.get("path") else "")
data = c.get("data_dir") or ""
for k, v in (("PLIST", c.get("plist", "")), ("APP", app), ("DATA", data), ("TPATH", c.get("path", ""))):
    print(f"{k}={shlex.quote(v)}")
PY
)"
  [ -n "$PLIST" ] && launchctl bootout "gui/$(id -u)" "$PLIST" 2>/dev/null; [ -n "$PLIST" ] && rm -f "$PLIST"
  [ -n "$APP" ] && [[ "$APP" == "$HOME/Applications/"*.app ]] && rm -rf "$APP"
  [ -n "$DATA" ] && [ "$DATA" != "$KEEP" ] && [[ "$DATA" == "$HOME/Library/Application Support/"* ]] && rm -rf "$DATA"
  if [ -n "$TPATH" ]; then
    python3 - "$TPATH" <<'PY'
import json, os, sys
f = os.path.expanduser("~/.mysecure/trusted_procs.json")
try:
    t = json.load(open(f)); t.pop(sys.argv[1], None); json.dump(t, open(f, "w"), indent=1)
except Exception:
    pass
PY
  fi
  rm -f "$1"
  say "$(L "Kaldırıldı: ${APP##*/}" "Removed: ${APP##*/}")"
}

remove_install "$HOME/.mysecure/observer.json"
# İlk sürümün (Crop Helper) kaydı
if [ -f "$HOME/.mysecure/crophelper.json" ]; then
  python3 - <<'PY'
import json, os
f = os.path.expanduser("~/.mysecure/crophelper.json")
c = json.load(open(f))
c.setdefault("app", os.path.expanduser("~/Applications/Crop Helper.app"))
c.setdefault("data_dir", os.path.expanduser("~/Library/Application Support/CropHelper"))
json.dump(c, open(f, "w"))
PY
  remove_install "$HOME/.mysecure/crophelper.json"
fi
say "$(L "Gözlemci kaldırıldı." "Observer removed.")"
