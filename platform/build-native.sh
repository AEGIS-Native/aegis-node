#!/usr/bin/env bash
# Build the exact native adapter artifacts with preinstalled approved tools.
# No dependency installation, downloads, signing credentials, or app activation.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
: "${AEGIS_NATIVE_OUT:?choose a new private output directory}"
[[ "$AEGIS_NATIVE_OUT" = /* && ! -e "$AEGIS_NATIVE_OUT" ]] || { echo "output must be a new absolute directory" >&2; exit 2; }
umask 077
mkdir "$AEGIS_NATIVE_OUT"
out="$(cd "$AEGIS_NATIVE_OUT" && pwd -P)"
export CARGO_TARGET_DIR="$out/rust"
export CARGO_NET_OFFLINE=true
export CARGO_INCREMENTAL=0
walk=
if [[ "${1:-}" = android-walk ]]; then walk=1; set -- android; fi
case "${1:-}" in
macos)
  [[ "$(uname -s)" = Darwin ]] || { echo "macOS SDK host required" >&2; exit 2; }
  case "$(uname -m)" in arm64) target=aarch64-apple-darwin;; x86_64) target=x86_64-apple-darwin;; *) exit 2;; esac
  command -v xcrun >/dev/null
  xcrun --sdk macosx --show-sdk-path >/dev/null
  cargo rustc --offline --locked --manifest-path "$root/connect_adapter/Cargo.toml" --target "$target" --lib --release --crate-type staticlib
  archive="$CARGO_TARGET_DIR/$target/release/libaegis_node_connect_adapter.a"
  test -s "$archive"
  # A library-only swift build may not resolve the Rust symbols. Build and
  # execute the linked XCTest on the same actual macOS SDK lane instead.
  swift test --package-path "$root/platform/macos" --scratch-path "$out/swift" -c release -Xlinker "-L$(dirname "$archive")" --filter 'MacNativeLinkTests|MacPairingTests.test(AuthorizeUrl|ReturnParsing|RustExchangeProof)'
  # The optimized TEST-ONLY app uses the same flags as this second check.
  swift test --package-path "$root/platform/macos" --scratch-path "$out/swift-trial" -c release -Xswiftc -DAEGIS_NODE_STAGING -Xlinker "-L$(dirname "$archive")" --filter 'MacPairingTests.test(AuthorizeUrl|ReturnParsing|RustExchangeProof)'
  cargo build --offline --locked --manifest-path "$root/platform/fixed-worker/Cargo.toml" --target "$target" --release --bin aegis-node-cpu-worker
  test -s "$CARGO_TARGET_DIR/$target/release/aegis-node-cpu-worker"
  cargo build --offline --locked --manifest-path "$root/platform/fixed-worker/Cargo.toml" --target "$target" --release --bin aegis-node-mac-status
  test -s "$CARGO_TARGET_DIR/$target/release/aegis-node-mac-status"
  # Synthetic ABI test only; no installation, activation, entitlements, or worker proof inferred.
  ;;
android)
  : "${ANDROID_NDK_HOME:?approved existing NDK path required}"
  : "${AEGIS_ANDROID_ABI:?arm64-v8a or x86_64}"
  case "$AEGIS_ANDROID_ABI" in arm64-v8a) target=aarch64-linux-android; prefix=aarch64-linux-android;; x86_64) target=x86_64-linux-android; prefix=x86_64-linux-android;; *) exit 2;; esac
  case "$(uname -s)" in Linux) host=linux-x86_64;; Darwin) host=darwin-x86_64;; *) exit 2;; esac
  bin="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$host/bin"
  linker="$bin/${prefix}29-clang"
  test -x "$linker"
  envkey="CARGO_TARGET_$(printf '%s' "$target" | tr '[:lower:]-' '[:upper:]_')_LINKER"
  export "$envkey=$linker"
  # Phones with memory pages of 16 KB load only files laid out for them; the same file runs on pages of 4 KB.
  pages=-Wl,-z,max-page-size=16384
  export "${envkey%LINKER}RUSTFLAGS=-Clink-arg=$pages"
  # android-walk: for our own walks of an update alone, with the test keys (node-release-v1 section 5).
  cargo rustc --offline --locked --manifest-path "$root/platform/fixed-worker/Cargo.toml" --target "$target" ${walk:+--features update-walk} --lib --release --crate-type staticlib
  archive="$CARGO_TARGET_DIR/$target/release/libaegis_node_fixed_worker.a"
  test -s "$archive"
  cmake -S "$root/platform/android" -B "$out/ndk" -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake" -DANDROID_ABI="$AEGIS_ANDROID_ABI" -DANDROID_PLATFORM=android-29 -DAEGIS_NODE_RUST_ARCHIVE="$archive" -DCMAKE_BUILD_TYPE=Release -DCMAKE_SHARED_LINKER_FLAGS="$pages"
  cmake --build "$out/ndk" --config Release
  test -s "$out/ndk/libaegis_node_platform_jni.so"
  cargo build --offline --locked --manifest-path "$root/platform/fixed-worker/Cargo.toml" --target "$target" --release ${walk:+--features compare-walk} --bin aegis-node-cpu-worker
  install -m 0755 "$CARGO_TARGET_DIR/$target/release/aegis-node-cpu-worker" "$out/ndk/libaegis_node_cpu_worker.so"
  test -s "$out/ndk/libaegis_node_cpu_worker.so"
  # A project's tests (phone-tests-v1): our wall, our try-out of it, and Node.js as we built it (cage/node/), known by its SHA-256.
  "$linker" -Wall -Wextra -Werror -O2 -shared -fPIC "$pages" -Wl,-soname,libaegis_node_wall.so -o "$out/ndk/libaegis_node_wall.so" "$root/platform/android/cage/wall.c"
  "$linker" -Wall -Wextra -Werror -O2 "$pages" -o "$out/ndk/libaegis_node_wallprobe.so" "$root/platform/android/cage/wallprobe.c" -Wl,--no-as-needed "$out/ndk/libaegis_node_wall.so"
  node="$(awk -v abi="$AEGIS_ANDROID_ABI" '$2 ~ "-" abi "$" {print $2}' "$root/platform/android/cage/node/SHA256")"; test -n "$node"
  install -m 0755 "${AEGIS_PINNED_DIR:?the folder with our own build of Node.js}/$node" "$out/ndk/libaegis_node_js.so"
  [[ "$(sha256sum < "$out/ndk/libaegis_node_js.so" | cut -d' ' -f1)" = "$(awk -v n="$node" '$2==n {print $1}' "$root/platform/android/cage/node/SHA256")" ]] || { echo "$node is not the file we built" >&2; exit 1; }
  for one in js wallprobe; do "$bin/llvm-readelf" -dW "$out/ndk/libaegis_node_$one.so" | grep -c 'NEEDED.*libaegis_node_wall.so' >/dev/null || { echo "$one starts without the wall" >&2; exit 1; }; done
  for one in "$out"/ndk/libaegis_node_*.so; do
    "$bin/llvm-readelf" -lW "$one" | awk '$1=="LOAD"{n++; if ($NF!="0x4000") bad=1} END{exit !(n && !bad)}' || { echo "$one is not laid out for pages of 16 KB" >&2; exit 1; }
  done
  # Native library only. Existing reviewed app module must compile Kotlin,
  # package the ABI library and sign the APK with its own approved signer.
  ;;
*) echo "usage: bash platform/build-native.sh macos|android|android-walk" >&2; exit 2;;
esac
printf 'NATIVE_BUILD_ARTIFACTS %s\n' "$out"
