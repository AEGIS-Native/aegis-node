# Execution core

The initial Rust core is a local, single-owner, in-memory lifecycle. It reserves separate compute/AI budgets, fences attempts against the current lease, and produces a candidate result, not accepted contribution credit. Input scope, time and caps must come from a trusted authenticated Connect adapter. Persistence, actual worker supervision, WASM/AI engines, libp2p, device identity and Hub integration remain unimplemented. Never expose the state API directly to untrusted network requests.

Run `cargo test --offline --locked` with an installed Rust toolchain; this slice has no external crate dependencies. No deployment or public publication is implied by tests.

Development canonical on the server; public GitHub is an owner-reviewed mirror. No TFS production assets.
