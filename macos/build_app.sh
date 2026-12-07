#!/bin/bash
set -euo pipefail
PROJECT_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)

REPLACE=0
UNIVERSAL=0
NO_SIGN=0
APP_PATH=""
for arg in "$@"; do
    case "$arg" in
        --replace|-f) REPLACE=1 ;;
        --universal) UNIVERSAL=1 ;;
        --no-sign) NO_SIGN=1 ;;
        *) APP_PATH="$arg" ;;
    esac
done
APP_PATH="${APP_PATH:-$HOME/Applications/DingSlim.app}"

if [ -e "$APP_PATH" ] || [ -L "$APP_PATH" ]; then
    if [ "$REPLACE" -ne 1 ]; then
        printf '%s\n' "Target already exists (pass --replace to upgrade): $APP_PATH" >&2
        exit 1
    fi
fi

APP_PARENT=$(dirname -- "$APP_PATH")
mkdir -p "$APP_PARENT"
TMP_DIR=$(mktemp -d "$APP_PARENT/.dingslim-build.XXXXXX")
cleanup() {
    if [ -d "$TMP_DIR" ] && [ ! -L "$TMP_DIR" ]; then
        rm -rf -- "$TMP_DIR"
    fi
}
trap cleanup EXIT

compile_swift() {
    local src="$1"
    local out="$2"
    shift 2
    if [ "$UNIVERSAL" -eq 1 ]; then
        local arm_bin="$TMP_DIR/$(basename "$out").arm64"
        local x64_bin="$TMP_DIR/$(basename "$out").x86_64"
        swiftc -O -warnings-as-errors -target arm64-apple-macos13.0 "$@" "$src" -o "$arm_bin"
        swiftc -O -warnings-as-errors -target x86_64-apple-macos13.0 "$@" "$src" -o "$x64_bin"
        lipo -create -output "$out" "$arm_bin" "$x64_bin"
        rm -f "$arm_bin" "$x64_bin"
    else
        swiftc -O -warnings-as-errors "$@" "$src" -o "$out"
    fi
    chmod 755 "$out"
}

STAGE="$TMP_DIR/DingSlim.app"
mkdir -p "$STAGE/Contents/MacOS" "$STAGE/Contents/Resources/app" "$STAGE/Contents/Resources/web"
cp "$PROJECT_ROOT/macos/DingSlim-Info.plist" "$STAGE/Contents/Info.plist"

if ! command -v swiftc >/dev/null 2>&1; then
    printf '%s\n' "swiftc is required to build DingSlim.app (install Xcode Command Line Tools)." >&2
    exit 1
fi

compile_swift "$PROJECT_ROOT/macos/DingSlimApp.swift" "$STAGE/Contents/MacOS/DingSlim" -framework Cocoa

cp -R "$PROJECT_ROOT/dingslim" "$STAGE/Contents/Resources/app/dingslim"
find "$STAGE/Contents/Resources/app/dingslim" -name '__pycache__' -exec rm -rf {} +
cp "$PROJECT_ROOT/web/index.html" "$PROJECT_ROOT/web/styles.css" "$PROJECT_ROOT/web/app.js" "$PROJECT_ROOT/web/icon.svg" "$STAGE/Contents/Resources/web/"

/usr/bin/python3 "$PROJECT_ROOT/macos/make_icon.py" "$TMP_DIR/DingSlim.png"
ICONSET="$TMP_DIR/DingSlim.iconset"
mkdir -p "$ICONSET"
for size in 16 32 128 256 512; do
    double=$((size * 2))
    sips -z "$size" "$size" "$TMP_DIR/DingSlim.png" --out "$ICONSET/icon_${size}x${size}.png" >/dev/null
    sips -z "$double" "$double" "$TMP_DIR/DingSlim.png" --out "$ICONSET/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$STAGE/Contents/Resources/DingSlim.icns"

# Inside-out ad-hoc sign for local runs (skip when --no-sign is passed by notarization scripts)
if [ "$NO_SIGN" -eq 0 ] && command -v codesign >/dev/null 2>&1; then
    codesign --force --sign - "$STAGE/Contents/MacOS/DingSlim" >/dev/null 2>&1 || true
    codesign --force --sign - "$STAGE" >/dev/null 2>&1 || true
fi

if [ "$REPLACE" -eq 1 ] && [ -e "$APP_PATH" ]; then
    OLD_BACKUP="$TMP_DIR/old.app"
    mv "$APP_PATH" "$OLD_BACKUP"
fi
mv "$STAGE" "$APP_PATH"
printf '%s\n' "$APP_PATH"
