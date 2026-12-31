#!/usr/bin/env bash
# TEST-ONLY unsigned (ad-hoc signed) Aegis node Mac pairing app bundle, from this exact checkout. No Apple signing, no notarization, no secrets.
# Run on a macOS host with Xcode and Rust: bash platform/macos/package-app.sh [OUT_DIR]
# Output: OUT_DIR/AegisNode.app and OUT_DIR/AegisNode-mac-<arch>-TEST-ONLY.zip (+ its sha256 printed). The Rust archive and the app are built for THIS host's arch.
set -euo pipefail
[[ "$(uname -s)" = Darwin ]] || { echo "macOS host required" >&2; exit 2; }
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
out="${1:-$root/target/mac-app}"
case "$out" in "$root"/target/*|"${RUNNER_TEMP:-/nonexistent}"/*|"${TMPDIR:-/nonexistent}"/*|/tmp/*) ;; *) echo "OUT_DIR must be under $root/target, a temp dir or RUNNER_TEMP (it is wiped): $out" >&2; exit 2;; esac
arch="$(uname -m)"
case "$arch" in arm64) target=aarch64-apple-darwin;; x86_64) target=x86_64-apple-darwin;; *) echo "unsupported arch $arch" >&2; exit 2;; esac
rm -rf "$out"; mkdir -p "$out"
cargo rustc --locked --release --target "$target" --manifest-path "$root/connect_adapter/Cargo.toml" --crate-type staticlib
libdir="$root/connect_adapter/target/$target/release"
test -s "$libdir/libaegis_node_connect_adapter.a"
swift build --package-path "$root/platform/macos" -c release -Xswiftc -DAEGIS_NODE_STAGING --product AEGISNodeMac --scratch-path "$out/swift" -Xlinker "-L$libdir"
bin="$out/swift/release/AEGISNodeMac"
test -x "$bin"
app="$out/AegisNode.app"
mkdir -p "$app/Contents/MacOS"
cp "$bin" "$app/Contents/MacOS/AEGISNodeMac"
cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>aegis.node.mac.trial</string>
<key>CFBundleName</key><string>Aegis node</string>
<key>CFBundleDisplayName</key><string>Aegis node</string>
<key>CFBundleExecutable</key><string>AEGISNodeMac</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>0.1-TEST</string>
<key>CFBundleVersion</key><string>1</string>
<key>LSMinimumSystemVersion</key><string>12.0</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
codesign --force --sign - "$app" # ad-hoc only: Gatekeeper shows "unidentified developer"; the guide says Open Anyway once
codesign -dv "$app" 2>&1 | grep -E "Identifier|Signature|flags" || true
(cd "$out" && ditto -c -k --keepParent AegisNode.app "AegisNode-mac-$arch-TEST-ONLY.zip")
shasum -a 256 "$out/AegisNode-mac-$arch-TEST-ONLY.zip"
ls -la "$out"
