# Native proof integration — inactive build candidate

The single existing Rust NE9 proof builder is called synchronously by the
macOS C ABI and Android JNI. Output is public proof data only, never an
enrollment receipt. The caller owns selection of an existing key, exact
origin/owner binding, the one-use code and time, and secure persistence.
No runtime activation, app identity, background service or credentials
are created by these sources.

Build integration: compile the existing fixed-worker static library with
the approved target/toolchain (cargo rustc --locked --manifest-path
platform/fixed-worker/Cargo.toml --target TARGET --lib --release --crate-type
staticlib). It includes the common Connect adapter and native proof.
Mac links the one archive with Swift and imports the CBridge module map;
Android links the JNI C source with the matching target's static library using
the matching approved NDK, and packages the resulting .so in the existing
authorized app's matching ABI jniLibs. Do not use host Linux binaries on
devices. Only use approved locked toolchain, SDK, app identifier and signer.
The normal Rust test lane does not test native SDK or actual Keychain/
Keystore access. Release remains blocked pending those tests, enrollment
store, lifecycle, cumulative resource enforcement and owner approval.

Mac Terminal has an explicit qualifyExecution/runOnce interface, not an
automatic installer or scheduler. It requires a real protected installer
authority provider, the existing enrolled ledger and independently approved
4M CPUus diagnostic reservation. The native one-shot intent persists even
after successful proof; another process cannot reset it or silently requalify.
A later authorized diagnostic reconciliation procedure is still required.
No live mission is authorized by successful compilation or a null-ABI test.
