#!/bin/bash
# MySecure gizli gözlemcisini SİZİN SEÇTİĞİNİZ bir adla kurar.
# Her kurulum farklı adla yapıldığı için zararlı yazılımların bu aracı
# isminden tanıması mümkün olmaz. Siz ise ne kurduğunuzu bilirsiniz.
#
# Kullanım:  ./install.sh                 (adı sorar)
#            ./install.sh "Pixel Trim"     (adı doğrudan verir)
# Kaldırma:  ./uninstall.sh
set -euo pipefail
# Messages follow MySecure's language (~/.mysecure/settings.json), else the macOS language.
L() { local l; l="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("lang",""))' "$HOME/.mysecure/settings.json" 2>/dev/null)"
  [ -z "$l" ] && { defaults read -g AppleLanguages 2>/dev/null | grep -q '"\?tr' && l=tr || l=en; }
  [ "$l" = "en" ] && echo "$2" || echo "$1"; }
DIR="$(cd "$(dirname "$0")" && pwd)"
CONF="$HOME/.mysecure/observer.json"
SUGGEST=("Pixel Trim" "Snap Frame" "Quick Crop" "Shot Tidy" "Clip Corner" "Frame Grab" "Trim Studio" "Snip Lite")
DEFAULT="${SUGGEST[$((RANDOM % ${#SUGGEST[@]}))]}"

NAME="${1:-}"
if [ -z "$NAME" ]; then
  L "Gözlemciye bir ad verin. Sıradan bir yardımcı araç adı seçin (ör. ekran görüntüsü / kırpma aracı)." "Give the observer a name. Pick an ordinary utility name (for example a screenshot / cropping tool)."
  L "Bu adı bir yere not edin: Uygulamalar klasöründe ve işlem listesinde bu adla görünecek." "Write this name down: it appears under this name in Applications and in the process list."
  read -r -p "Ad [$DEFAULT]: " NAME
  NAME="${NAME:-$DEFAULT}"
fi

# Ad kontrolü: harf/rakam/boşluk/tire, 3-30 karakter
if ! [[ "$NAME" =~ ^[A-Za-z0-9][A-Za-z0-9\ \-]{2,29}$ ]]; then
  L "Geçersiz ad. Yalnızca İngilizce harf, rakam, boşluk ve tire kullanın (3-30 karakter)." "Invalid name. Use only English letters, digits, spaces and hyphens (3-30 characters)."; exit 1
fi
# Apple'ı veya bilinen sistem işlemlerini taklit eden adlara izin verme:
# hem yanıltıcı olur hem de MySecure bunu 'taklit' olarak işaretler.
LOWER="$(echo "$NAME" | tr '[:upper:]' '[:lower:]')"
if [[ "$LOWER" =~ (apple|macos|icloud|xprotect|finder|safari|siri|spotlight|launchd|kernel|windowserver|mysecure|claude) ]]; then
  L "Bu ad bir Apple/sistem bileşenini veya MySecure/Claude'u andırıyor; başka bir ad seçin." "This name resembles an Apple/system component or MySecure/Claude; choose another name."; exit 1
fi

EXE="$(echo "$NAME" | tr -d ' -')"                     # Pixel Trim -> PixelTrim
SLUG="$(echo "$LOWER" | tr -cd 'a-z0-9')"               # pixeltrim
APP="$HOME/Applications/$NAME.app"
LABEL="com.$SLUG.agent"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
DATA="$HOME/Library/Application Support/$EXE"
BIN="$APP/Contents/MacOS/$EXE"

for p in "/Applications/$NAME.app" "$APP"; do
  if [ -e "$p" ] && [ "$(python3 -c "import json,sys;print(json.load(open(sys.argv[1])).get('app',''))" "$CONF" 2>/dev/null)" != "$p" ]; then
    L "'$p' zaten var. Başka bir ad seçin." "'$p' already exists. Choose another name."; exit 1
  fi
done

# Önceki kurulumun topladığı görüntüleri yeni klasöre taşı, sonra eski kurulumu kaldır
mkdir -p "$DATA/cache"
for c in "$HOME/.mysecure/observer.json" "$HOME/.mysecure/crophelper.json"; do
  [ -f "$c" ] || continue
  OLD="$(python3 -c "import json,sys,os;c=json.load(open(sys.argv[1]));print(c.get('data_dir') or os.path.expanduser('~/Library/Application Support/CropHelper'))" "$c")"
  if [ -d "$OLD/cache" ] && [ "$OLD" != "$DATA" ]; then
    find "$OLD/cache" -name '*.json' -exec mv {} "$DATA/cache/" \; 2>/dev/null || true
  fi
done
cp "$HOME/.mysecure/observer.json" "$HOME/.mysecure/observer.prev.json" 2>/dev/null || true
"$DIR/uninstall.sh" --quiet --keep-data "$DATA" || true

L "Derleniyor: $NAME" "Building: $NAME"
swiftc -O -o "$DIR/build-$EXE" "$DIR/CropHelper.swift" 2>/dev/null
mkdir -p "$APP/Contents/MacOS"
mv "$DIR/build-$EXE" "$BIN"
cat > "$APP/Contents/Info.plist" <<PL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>$NAME</string>
  <key>CFBundleIdentifier</key><string>com.$SLUG.app</string>
  <key>CFBundleExecutable</key><string>$EXE</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>1.$((RANDOM % 9)).$((RANDOM % 20))</string>
  <key>LSUIElement</key><true/>
</dict></plist>
PL
codesign --force -s - "$APP" >/dev/null 2>&1

mkdir -p "$HOME/Library/LaunchAgents"
cat > "$PLIST" <<PL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key><array><string>$BIN</string></array>
  <key>StartInterval</key><integer>1800</integer>
  <key>RunAtLoad</key><true/>
  <key>ProcessType</key><string>Background</string>
  <key>LowPriorityIO</key><true/>
</dict></plist>
PL

# MySecure için kayıt: ad, yollar ve beklenen parmak izi; ayrıca güvenilir işaretle
mkdir -p "$HOME/.mysecure"
HASH="$(shasum -a 256 "$BIN" | cut -d' ' -f1)"
python3 - "$NAME" "$APP" "$BIN" "$HASH" "$LABEL" "$PLIST" "$DATA" <<'PY'
import json, os, sys, time
name, app, path, h, label, plist, data = sys.argv[1:8]
d = os.path.expanduser("~/.mysecure")
json.dump({"name": name, "app": app, "path": path, "sha256": h, "label": label, "plist": plist,
           "data_dir": data, "installed": time.strftime("%Y-%m-%d %H:%M")},
          open(f"{d}/observer.json", "w"), indent=1)
t = {}
try:
    t = json.load(open(f"{d}/trusted_procs.json"))
except Exception:
    pass
t[path] = h
json.dump(t, open(f"{d}/trusted_procs.json", "w"), indent=1)
PY

launchctl bootstrap "gui/$(id -u)" "$PLIST"
echo
L "Kuruldu: $NAME" "Installed: $NAME"
L "  Uygulama : $APP" "  App        : $APP"
L "  İşlem adı: $EXE" "  Process    : $EXE"
L "  Parmak izi: $HASH" "  Fingerprint: $HASH"
L "İlk çalışmada macOS '$NAME ekranınızı kaydetmek istiyor' diye sorabilir; izin verin." "On the first run macOS may ask whether '$NAME' may record your screen; allow it."
