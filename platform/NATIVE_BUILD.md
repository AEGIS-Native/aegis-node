# Native proof integration — inactive build candidate

The single existing Rust NE9 proof builder is called synchronously by the
macOS C ABI and Android JNI. Output is public proof data only, never an
enrollment receipt. The caller owns selection of an existing key, exact
origin/owner binding, the one-use code and time, and secure persistence.
No runtime activation, app identity, background service or credentials
are created by these sources.

Android native ledger regression (no production data): in the approved
Android NDK lane, cross-compile the root test binary with the same ABI,
API-29 linker and offline toolchain used by build-native.sh. For example,
with CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER pointing to the existing
aarch64-linux-android29-clang:

    cargo test --offline --locked --target aarch64-linux-android --lib --no-run

Use the executable path printed by Cargo. On an explicitly authorized
existing Android test device or emulator, run that binary from a fresh
private test-only directory with TMPDIR pointing to that directory,
filter native_flock_roundtrip_preserves_cpu_ledger --nocapture. Capture
the device ABI, API, compiler version and test receipt. Do not touch
the installed app's ledger or credentials; do not install an APK or
start a new paid emulator as part of this test. A Linux host pass,
JVM test, or successful Android cross-build is not device execution.
If there is no authorized Android runtime, report the test as not run.

Build integration: compile connect_adapter as a Rust static library with
the approved target/toolchain (cargo rustc --locked --manifest-path
connect_adapter/Cargo.toml --target TARGET --lib --release --crate-type
staticlib). Mac links it with Swift and imports the CBridge module map;
Android links the JNI C source with the same target's static library using
the matching approved NDK, and packages the resulting .so in the existing
authorized app's matching ABI jniLibs. Do not use host Linux binaries on
devices. Only use approved locked toolchain, SDK, app identifier and signer.
The normal Rust test lane does not test native SDK or actual Keychain/
Keystore access. Release remains blocked pending those tests, enrollment
store, lifecycle, cumulative resource enforcement and owner approval.
