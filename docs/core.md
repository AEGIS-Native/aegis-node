# Execution core

The initial Rust core is a local, single-owner, in-memory lifecycle. It reserves separate compute/AI budgets, fences attempts against the current lease, and produces a candidate result, not accepted contribution credit. Input scope, time and caps must come from a trusted authenticated Connect adapter. Persistence, actual worker supervision, WASM/AI engines, libp2p, device identity and Hub integration remain unimplemented. Never expose the state API directly to untrusted network requests.

Run `cargo test --offline --locked` with an installed Rust toolchain; this slice has no external crate dependencies. No deployment or public publication is implied by tests.

## Resource discovery admission
The optional NI11 bridge in src/admission.rs consumes a typed public mission offer, the current authenticated mission/owner/lease grant, and independent local compute and AI observations. Hub wire needs.resources uses the exact Budget field names and JSON-safe integer range. The adapter must refresh contract.get for current policy_revision, state and requirements before grant construction; a discovery listing is not current authorization. It must bind the existing lease scope and exact requirement, not mint a grant from client input. Unknown, expired, insufficient or owner-disallowed dimensions fail closed; a zero requirement does not need a sample. Admission calls the existing Core::begin for exact scope, monotonic attempt, revocation and cumulative reservation. A failed admission changes no reservation. No new ledger, scheduler, credits or network endpoint. Still requires authenticated Connect transport, trusted local measurements, device-wide reservation serialization, durable supervisor and actual worker lifecycle. Compute unit definition/measurement and cross-device comparability remain owner protocol decisions. No claims of production execution.

Development canonical on the server; public GitHub is an owner-reviewed mirror. No TFS production assets.
