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
automatic installer or scheduler. The Swift entry requires MacKeychainAuthority,
which reads the existing device-local Data Protection Keychain slot
<key service>.installer-policy.v1 / <node ID>. A trusted owner installer
must provision the exact consent, resource policy, independently authorized
lease grants and separate diagnostic approvals before use; this reader
does not create or edit authority. Missing or changed generation denies.

Each explicit 4M CPUus diagnostic reservation has a sequence (1..16).
The existing locked ledger preserves its original intent and a positive
receipt only after genuine completion and exact stop/reap verification.
A later process requires its own separately approved next sequence and
all earlier positive receipts in the same original window/generation.
Neither missing/uncertain proof nor a legacy intent may be bypassed.
No proof is serialized for reuse; every approved requalification performs
the real provider check. Window/generation transition or unresolved
diagnostic reconciliation remains a separate owner-controlled procedure.
The explicit Terminal product is aegis-node-mac-terminal. It supports
install, run, and recover, with a bounded non-secret JSON selection on stdin.
Install accepts only paths to existing private owner-supplied records and
identity/configuration selection. Both records, independent Agent identity,
existing device key, live node status and exact locked ledger are verified
before showing the policy and requesting explicit device-owner authentication.
Both slots must be absent; two add-only Data Protection Keychain writes,
no rollback, and a distinct partial-publication outcome. No new credential,
lease or policy is generated. The stored scope has version 1, exact key_service,
scope.day_start_ms/day_end_ms/per_turn_cpu_us, existing consent/resource/diagnostic
fields and empty grants. Runtime resolves an ephemeral local authority against
the durable original hold, and the existing common engine independently
checks the authenticated live Hub binding before any worker or result mutation.
Production never falls back to a file keychain. Synthetic backend tests do
not prove physical Keychain operation. Run accepts
exact existing identity, approved configuration, credential file path,
ledger and Worker paths, diagnostic sequence, selected issue and original
claim key; it does not accept bearer or policy/grant payloads. SIGINT and
SIGTERM latch local stop independently of the execution mutex.
The command executes one turn and reports only a closed status, distinguishing
a new submitted result (exit 0) from historical recovery (exit 10) or a
blocked/uncertain result. No implicit retry or autonomous loop.
Existing policy publication, real signed/entitled Keychain operation,
live qualification, receipt recovery across processes and complete device
acceptance remain separate requirements.
No live mission is authorized by successful compilation or a null-ABI test.
