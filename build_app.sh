#!/bin/bash
# Builds MySecure.app: a native Swift window + the embedded Python engine.
# No browser needed. Requires: Xcode Command Line Tools (swiftc) and Python 3.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
APP="$DIR/MySecure.app"
VERSION="0.4.0"

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources/engine"

echo "Compiling Swift shell…"
swiftc -O -o "$APP/Contents/MacOS/MySecure" "$DIR/app/MySecureApp.swift" -framework AppKit -framework WebKit

echo "Copying engine…"
rsync -a --exclude '__pycache__' --exclude '*.pyc' "$DIR/run.py" "$DIR/mysecure" "$DIR/ui" "$APP/Contents/Resources/engine/"
mkdir -p "$APP/Contents/Resources/engine/stealth"
cp "$DIR/stealth/CropHelper.swift" "$DIR/stealth/install.sh" "$DIR/stealth/uninstall.sh" "$APP/Contents/Resources/engine/stealth/"
[ -f "$DIR/stealth/CropHelper" ] && cp "$DIR/stealth/CropHelper" "$APP/Contents/Resources/engine/stealth/"

cat > "$APP/Contents/Info.plist" <<PL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>MySecure</string>
  <key>CFBundleDisplayName</key><string>MySecure</string>
  <key>CFBundleIdentifier</key><string>io.github.mysecure</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleExecutable</key><string>MySecure</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSHumanReadableCopyright</key><string>MIT License · MySecure contributors</string>
</dict></plist>
PL

# Icon: render icns from the SVG with macOS tools
TMP="$(mktemp -d)"
qlmanage -t -s 1024 -o "$TMP" "$DIR/ui/icon.svg" >/dev/null 2>&1 || true
if [ -f "$TMP/icon.svg.png" ]; then
  mkdir "$TMP/AppIcon.iconset"
  for s in 16 32 128 256 512; do
    sips -z $s $s "$TMP/icon.svg.png" --out "$TMP/AppIcon.iconset/icon_${s}x${s}.png" >/dev/null
    sips -z $((s*2)) $((s*2)) "$TMP/icon.svg.png" --out "$TMP/AppIcon.iconset/icon_${s}x${s}@2x.png" >/dev/null
  done
  iconutil -c icns "$TMP/AppIcon.iconset" -o "$APP/Contents/Resources/AppIcon.icns" || true
fi
rm -rf "$TMP"

# Signing: a stable identity keeps macOS permissions (TCC) across rebuilds.
# Create one once with tools/make_signing_cert.sh, or set MYSECURE_SIGN_ID.
SIGN_ID="${MYSECURE_SIGN_ID:-}"
if [ -z "$SIGN_ID" ] && security find-certificate -c "MySecure Local Signing" >/dev/null 2>&1; then
  SIGN_ID="MySecure Local Signing"
fi
if [ -n "$SIGN_ID" ]; then
  echo "Signing with: $SIGN_ID"
  [ -f "$APP/Contents/Resources/engine/stealth/CropHelper" ] && \
    codesign --force -s "$SIGN_ID" "$APP/Contents/Resources/engine/stealth/CropHelper"
  codesign --force -s "$SIGN_ID" "$APP"
else
  echo "No signing identity found; using ad-hoc signature (macOS may ask for permissions again after each build)."
  echo "Run tools/make_signing_cert.sh once to fix this."
  codesign --force --deep -s - "$APP" >/dev/null 2>&1 || true
fi
echo "Built: $APP"
