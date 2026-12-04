#!/bin/sh
# Builds a distributable "Excubia Malware Monitor.app" into dist/ and zips it.
#
#   scripts/make-app.sh [version]               e.g. scripts/make-app.sh 0.1.0
#   scripts/make-app.sh <version> --notarize    for releases
#
# Signs with the Developer ID Application certificate in your keychain, or
# ad-hoc when there isn't one. Other Macs block the first launch of a build
# that isn't notarized: System Settings > Privacy & Security > Open Anyway.
#
# --notarize uploads the app to Apple and staples the ticket to it. It needs
# credentials saved once, under the profile name below:
#   xcrun notarytool store-credentials excubia-notary
#
# Environment:
#   SIGN_IDENTITY    certificate name or SHA-1 hash; "-" forces ad-hoc
#   NOTARY_PROFILE   notarytool keychain profile (default: excubia-notary)
set -eu

VERSION=${1:-0.1.0}
case "$VERSION" in -*) echo "usage: $0 [version] [--notarize]" >&2; exit 2 ;; esac
case "${2:-}" in
    "") NOTARIZE=no ;;
    --notarize) NOTARIZE=yes ;;
    *) echo "usage: $0 [version] [--notarize]" >&2; exit 2 ;;
esac
NOTARY_PROFILE=${NOTARY_PROFILE:-excubia-notary}
SIGN_IDENTITY=${SIGN_IDENTITY:-$(security find-identity -v -p codesigning |
    awk '/"Developer ID Application:/ { print $2; exit }')}
SIGN_IDENTITY=${SIGN_IDENTITY:--}

# Fail before the build, not after it.
if [ "$NOTARIZE" = yes ]; then
    if [ "$SIGN_IDENTITY" = - ]; then
        echo "error: notarizing needs a Developer ID Application certificate" >&2
        exit 1
    fi
    if ! xcrun notarytool history --keychain-profile "$NOTARY_PROFILE" >/dev/null; then
        echo "error: can't sign in to Apple's notary service. If you haven't saved credentials:" >&2
        echo "  xcrun notarytool store-credentials $NOTARY_PROFILE" >&2
        exit 1
    fi
fi

ROOT=$(cd "$(dirname "$0")/.." && pwd)
# Monotonic build number so update tooling can order releases.
BUILD_NUMBER=$(git -C "$ROOT" rev-list --count HEAD 2>/dev/null || echo 1)
DIST="$ROOT/dist"
# Assemble and sign outside the repo: in a folder synced by iCloud Drive,
# macOS keeps adding Finder info that invalidates the signature.
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
APP="$STAGE/Excubia Malware Monitor.app"

cd "$ROOT"

echo "Building release binary (universal)…"
if swift build -c release --arch arm64 --arch x86_64 >/dev/null 2>&1; then
    BIN=$(swift build -c release --arch arm64 --arch x86_64 --show-bin-path)/Excubia
else
    echo "Universal build unavailable; building for this machine's architecture only."
    swift build -c release >/dev/null
    BIN=$(swift build -c release --show-bin-path)/Excubia
fi

echo "Assembling the app…"
rm -rf "$DIST"
mkdir -p "$DIST" "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/Excubia"

# The binary draws its own icon; dump it and build the .icns from it so the
# Dock, Cmd-Tab, and Finder all show the same shield.
echo "Building icon…"
ICON_PNG="$STAGE/icon-1024.png"
ICONSET="$STAGE/AppIcon.iconset"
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

# sips/iconutil leave Finder-info xattrs that codesign rejects as "detritus".
xattr -cr "$APP"
if [ "$SIGN_IDENTITY" = - ]; then
    echo "Signing (ad-hoc)…"
    codesign --force --sign - "$APP"
else
    echo "Signing (Developer ID)… macOS may ask for your login password."
    # Notarization requires the hardened runtime and a secure timestamp.
    codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" "$APP"
fi
codesign --verify --strict "$APP"

ZIP="$DIST/Excubia-Malware-Monitor-$VERSION.zip"
echo "Zipping…"
ditto -c -k --keepParent "$APP" "$ZIP"

if [ "$NOTARIZE" = yes ]; then
    echo "Notarizing (usually a few minutes)…"
    RESULT="$STAGE/notarization.txt"
    xcrun notarytool submit "$ZIP" --keychain-profile "$NOTARY_PROFILE" --wait \
        >"$RESULT" 2>&1 || true
    # Judge by the reported status: a rejected app isn't a failed command.
    if ! grep -q 'status: Accepted' "$RESULT"; then
        cat "$RESULT" >&2
        ID=$(awk '$1 == "id:" { print $2; exit }' "$RESULT")
        [ -z "$ID" ] || xcrun notarytool log "$ID" --keychain-profile "$NOTARY_PROFILE" >&2 || true
        rm -f "$ZIP"
        echo "error: not notarized" >&2
        exit 1
    fi
    xcrun stapler staple -q "$APP"
    # Zip again so the download carries the stapled ticket.
    rm -f "$ZIP"
    ditto -c -k --keepParent "$APP" "$ZIP"
    spctl --assess --type execute --verbose=2 "$APP"
fi
ditto "$APP" "$DIST/${APP##*/}"

echo
echo "Done:"
ls -lh "$ZIP" | awk '{print "  " $9 " (" $5 ")"}'
