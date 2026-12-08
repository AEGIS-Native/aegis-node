#!/usr/bin/env bash
# Package an already built, independently approved, signed application.
# No signing, key export, downloads, installation or automatic activation.
set -euo pipefail
umask 077
fail(){ printf '%s\n' "$*" >&2; exit 2; }
[[ $# = 3 ]] || fail 'usage: package-native.sh macos|android SIGNED_APP_OR_APK NEW_OUTPUT_DIR'
platform=$1
input=$2
out=$3
[[ "$input" = /* && "$out" = /* && ! -e "$out" ]] || fail 'absolute source and new output directory required'
: "${AEGIS_APPROVED_APP_ID:?approved app identifier required}"
: "${AEGIS_APPROVED_SIGNER:?approved signer identity required}"
case "$platform" in
macos)
  [[ $(uname -s) = Darwin ]] || fail 'macOS SDK host required'
  [[ -d "$input" && ! -L "$input" && "$input" = *.app ]] || fail 'signed app bundle required'
  plist="$input/Contents/Info.plist"
  id=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$plist")
  [[ "$id" = "$AEGIS_APPROVED_APP_ID" ]] || fail 'bundle identifier mismatch'
  codesign --verify --deep --strict "$input"
  team=$(codesign -dv --verbose=4 "$input" 2>&1 | sed -n 's/^TeamIdentifier=//p')
  [[ -n "$team" && "$team" != 'not set' && "$team" = "$AEGIS_APPROVED_SIGNER" ]] || fail 'signer mismatch'
  spctl --assess --type execute "$input"
  mkdir "$out"
  mkdir "$out/staging"
  ditto "$input" "$out/staging/AEGIS Node.app"
  codesign --verify --deep --strict "$out/staging/AEGIS Node.app"
  hdiutil create -quiet -format UDZO -volname 'AEGIS Node' -srcfolder "$out/staging" "$out/AEGIS-Node.dmg"
  hdiutil verify "$out/AEGIS-Node.dmg"
  (cd "$out" && shasum -a 256 AEGIS-Node.dmg > SHA256SUMS)
  printf '%s\n' 'PACKAGE_CANDIDATE: DMG contains approved signed app; DMG distribution approval remains separate.'
  ;;
android)
  [[ -f "$input" && ! -L "$input" && "$input" = *.apk ]] || fail 'signed APK required'
  : "${AEGIS_APKSIGNER:?approved SDK apksigner path required}"
  : "${AEGIS_APKANALYZER:?approved SDK apkanalyzer path required}"
  : "${AEGIS_ANDROID_ABI:?approved target ABI required}"
  [[ "$AEGIS_APKSIGNER" = /* && "$AEGIS_APKANALYZER" = /* && -x "$AEGIS_APKSIGNER" && -x "$AEGIS_APKANALYZER" ]] || fail 'approved SDK executables unavailable'
  case "$AEGIS_ANDROID_ABI" in arm64-v8a|x86_64) ;; *) fail 'unsupported ABI';; esac
  id=$("$AEGIS_APKANALYZER" manifest application-id "$input")
  [[ "$id" = "$AEGIS_APPROVED_APP_ID" ]] || fail 'application identifier mismatch'
  report=$("$AEGIS_APKSIGNER" verify --verbose --print-certs "$input")
  signer=$(printf '%s\n' "$report" | sed -n 's/^Signer #1 certificate SHA-256 digest: //p')
  count=$(printf '%s\n' "$report" | grep -c '^Signer #[0-9][0-9]* certificate SHA-256 digest:' || true)
  [[ "$count" = 1 && "$signer" =~ ^[0-9a-fA-F]{64}$ && "$signer" = "$AEGIS_APPROVED_SIGNER" ]] || fail 'APK signer mismatch'
  printf '%s\n' "$report" | grep -Eq '^Verified using v(2|3) scheme .*: true$' || fail 'APK v2/v3 signature required'
  "$AEGIS_APKANALYZER" files list "$input" | grep -Fx "/lib/$AEGIS_ANDROID_ABI/libaegis_node_platform_jni.so" >/dev/null || fail 'native bridge absent for target ABI'
  mkdir "$out"
  cp "$input" "$out/AEGIS-Node.apk"
  cmp "$input" "$out/AEGIS-Node.apk"
  "$AEGIS_APKSIGNER" verify "$out/AEGIS-Node.apk"
  (cd "$out" && shasum -a 256 AEGIS-Node.apk > SHA256SUMS)
  printf '%s\n' 'PACKAGE_CANDIDATE: verified signed APK; device install and acceptance remain separate.'
  ;;
*) fail 'unsupported platform';;
esac
