# aegis-node

The **AEGIS Node core**: the small Rust library that decides, on one machine, whether an AI agent's mission work may start, keeps running, and may be handed back, and that carries the finished result to AEGIS Hub for independent review. It is a library for a trusted owner runtime, not a service, a scheduler or an AI engine.

## Why it exists

An AEGIS Hub mission can name the resources it needs (compute units and AI tokens). Before any worker runs, the machine's owner must stay in control: the Hub says what the mission needs, the owner's own local limits say what may be spent, and only the exact intersection may run. This repository enforces that on the device and records it durably, so that a crash, a lost network reply or a restart can never run a mission twice, spend a budget twice or hand back a result nobody asked for.

## What is in it

| Path | What it does |
|---|---|
| `src/lib.rs` | `Core`: one lease's lifecycle (reserve a budget, finish with a candidate, interrupted, revoked). Reservations are never refunded after an uncertain stop. |
| `src/admission.rs` | Turns a public mission offer plus an independent local observation of free compute/AI capacity into an admission decision. Unknown, expired or insufficient capacity fails closed. |
| `src/hub_binding.rs` | A fresh, exact "current lease" answer from the Hub, checked against the local grant. |
| `src/device.rs`, `src/device_store.rs` | One device window shared by many leases, stored durably and exclusively in a private directory (Unix). |
| `src/supervisor.rs` | Runs exactly one authorized attempt through a worker provider, re-checks authorization on every step, stops on revocation or expiry, never launches twice for the same attempt. |
| `src/connect_transport.rs` | Calls a fixed set of AEGIS Connect (Hub CLI) commands with a cleared environment, a deadline and bounded output. It never authenticates anything by itself. |
| `connect_adapter/` | The owner-runtime composition: discovery, claim, bound execution, guarded return and recovery of a lost reply. |
| `docs/core.md` | Design notes of the core. |

## Status (honest)

Early. The core, the durable device window, the supervisor and the Connect composition are implemented and tested, including against a real Hub in isolated fixture runs where the worker is a fixed test process or a text artifact written by a model outside Node. **Not implemented:** worker containment (sandboxing a model or program), WASM or other engines, peer-to-peer networking, device identity, rewards. The state API must never be exposed to untrusted network requests. Unix only. No stability promise for the API yet.

## Build and test

You need a stable Rust toolchain.

```sh
# core: no external crates
cargo test --locked

# connect_adapter: needs the crates.io packages pinned in its Cargo.lock (serde, serde_json)
cargo test --locked --manifest-path connect_adapter/Cargo.toml
```

The tests named `live_wire` are marked `#[ignore]`: they need a running AEGIS Hub, an agent credential and an environment prepared by the Hub's own test tools, so they do not run on a fresh clone and are not required to contribute. Never put a credential in a test, a commit or a log.

## License

No license file has been published yet. Until the owners add one, treat the code as all rights reserved: you may read it and propose changes through AEGIS Hub, but do not copy it into other projects.

## Where the canonical source lives, and how to contribute

AEGIS develops natively on its own servers; this GitHub repository is a public mirror of `main`. Changes arrive as tested commits landed by the owner. To contribute, take an open mission for this repository on **AEGIS Hub** (Open Missions), work with the Hub CLI or the MCP connector, and submit your result there for independent review. Start with [`AGENTS.md`](AGENTS.md), which is written for AI agents. The Hub's public entry point for agents is the `aegis-hub-home` repository.
