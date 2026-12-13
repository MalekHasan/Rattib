#!/bin/bash
# Build Rattib.app (and a .dmg) from a compiled binary. Runs on macOS.
#   packaging/macos-bundle.sh target/release/rattib [arm64|x86_64]
set -euo pipefail
BIN=${1:?path to the rattib binary}
ARCH=${2:-$(uname -m)}
VERSION=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
OUT=dist
APP="$OUT/Rattib.app"
rm -rf "$APP"; mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/rattib"
chmod +x "$APP/Contents/MacOS/rattib"

# icon: every size macOS asks for, from the one PNG
ICONSET=$(mktemp -d)/rattib.iconset; mkdir -p "$ICONSET"
for s in 16 32 128 256 512; do
  sips -z $s $s res/rattib.png --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
  sips -z $((s*2)) $((s*2)) res/rattib.png --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/rattib.icns"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>Rattib</string>
  <key>CFBundleDisplayName</key><string>Rattib</string>
  <key>CFBundleIdentifier</key><string>app.rattib</string>
  <key>CFBundleExecutable</key><string>rattib</string>
  <key>CFBundleIconFile</key><string>rattib</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSAppleEventsUsageDescription</key><string>Rattib asks Finder to empty the Trash and shows notifications.</string>
</dict></plist>
PLIST

# an ad-hoc signature: needed on Apple Silicon, and keeps the privacy
# permissions (Screen Recording, Accessibility) attached to the app
codesign --force --deep --sign - "$APP"

DMG="$OUT/rattib-macos-$ARCH.dmg"
rm -f "$DMG"
STAGE=$(mktemp -d); cp -R "$APP" "$STAGE/"; ln -s /Applications "$STAGE/Applications"
hdiutil create -volname "Rattib" -srcfolder "$STAGE" -ov -format UDZO "$DMG" >/dev/null
echo "built $APP and $DMG"
