#!/bin/sh
# Builds a distributable "Excubia Malware Monitor.app" into dist/ and zips it.
#
#   scripts/make-app.sh [version]     e.g. scripts/make-app.sh 0.1.0
#
# The bundle is ad-hoc signed: it runs on the build machine as-is, but other
# Macs block the first launch: double-click, then System Settings >
# Privacy & Security > Open Anyway.
# Proper Developer ID signing + notarization needs an Apple Developer account.
set -eu

VERSION=${1:-0.1.0}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
# Monotonic build number so update tooling can order releases.
BUILD_NUMBER=$(git -C "$ROOT" rev-list --count HEAD 2>/dev/null || echo 1)
DIST="$ROOT/dist"
APP="$DIST/Excubia Malware Monitor.app"

cd "$ROOT"

echo "Building release binary (universal)…"
if swift build -c release --arch arm64 --arch x86_64 >/dev/null 2>&1; then
    BIN=$(swift build -c release --arch arm64 --arch x86_64 --show-bin-path)/Excubia
else
    echo "Universal build unavailable; building for this machine's architecture only."
    swift build -c release >/dev/null
    BIN=$(swift build -c release --show-bin-path)/Excubia
fi

echo "Assembling ${APP#$ROOT/}…"
rm -rf "$DIST"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/Excubia"

# The binary draws its own icon; dump it and build the .icns from it so the
# Dock, Cmd-Tab, and Finder all show the same shield.
echo "Building icon…"
ICON_PNG="$DIST/icon-1024.png"
ICONSET="$DIST/AppIcon.iconset"
if EXCUBIA_DUMP_ICON="$ICON_PNG" "$APP/Contents/MacOS/Excubia" && [ -f "$ICON_PNG" ]; then
    mkdir -p "$ICONSET"
    for spec in "16 icon_16x16.png" "32 icon_16x16@2x.png" "32 icon_32x32.png" \
        "64 icon_32x32@2x.png" "128 icon_128x128.png" "256 icon_128x128@2x.png" \
        "256 icon_256x256.png" "512 icon_256x256@2x.png" "512 icon_512x512.png" \
        "1024 icon_512x512@2x.png"; do
        set -- $spec
        sips -z "$1" "$1" "$ICON_PNG" --out "$ICONSET/$2" >/dev/null
    done
    iconutil -c icns -o "$APP/Contents/Resources/AppIcon.icns" "$ICONSET"
    rm -rf "$ICONSET" "$ICON_PNG"
else
    echo "warning: icon dump failed; bundle ships without an .icns" >&2
fi

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>      <string>en</string>
    <key>CFBundleExecutable</key>             <string>Excubia</string>
    <key>CFBundleIdentifier</key>             <string>io.github.serverwrestler.excubia</string>
    <key>CFBundleInfoDictionaryVersion</key>  <string>6.0</string>
    <key>CFBundleName</key>                   <string>Excubia</string>
    <key>CFBundleDisplayName</key>            <string>Excubia Malware Monitor</string>
    <key>CFBundlePackageType</key>            <string>APPL</string>
    <key>CFBundleIconFile</key>               <string>AppIcon</string>
    <key>CFBundleShortVersionString</key>     <string>$VERSION</string>
    <key>CFBundleVersion</key>                <string>$BUILD_NUMBER</string>
    <key>LSMinimumSystemVersion</key>         <string>15.0</string>
    <key>LSUIElement</key>                    <true/>
    <key>NSHumanReadableCopyright</key>       <string>Copyright © 2026 Eric Chadbourne. GNU GPL v3 or later.</string>
</dict>
</plist>
PLIST

echo "Signing (ad-hoc)…"
# sips/iconutil leave Finder-info xattrs that codesign rejects as "detritus".
xattr -cr "$APP"
codesign --force --sign - "$APP"

ZIP="$DIST/Excubia-Malware-Monitor-$VERSION.zip"
echo "Zipping…"
ditto -c -k --keepParent "$APP" "$ZIP"

echo
echo "Done:"
ls -lh "$ZIP" | awk '{print "  " $9 " (" $5 ")"}'
codesign --verify --verbose=1 "$APP" 2>&1 | sed 's/^/  /'
