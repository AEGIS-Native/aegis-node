# Native proof integration — inactive build candidate

The single existing Rust NE9 proof builder is called synchronously by the
macOS C ABI and Android JNI. Output is public proof data only, never an
enrollment receipt. The caller owns selection of an existing key, exact
origin/owner binding, the one-use code and time, and secure persistence.
No runtime activation, app identity, background service or credentials
are created by these sources.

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
