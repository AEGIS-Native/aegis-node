# Node clause status (approved NE clauses)

ONE map for the Node repo (ATLAS card 2566). Status: IMPLEMENTED / IN PROGRESS / NOT STARTED / TEXT NOT ON SERVER. Proposals stay proposals.
A commit that changes a row edits it in the same commit and names it ("Implements: NE1" or "Design: none, fix"). The Hub's clauses (ND, NT, PD, ID, NI, AL, EM, MC) are mapped in aegis-hub docs/design/concept-modules/INDEX.md.

Source of the approval: decision rows 20786 and 20788 (AKI DIRECT record checkpoint FR-73563725DD04, board CMT-A550FFA8): Founder G0 cumulative assent 2026-11-29 for NE1-12 (NE12 final). The clause TEXT of NE2-NE12 is not on the server (measured by ATLAS 2026-12-01); AKI is asked to export it into this repo. No text is invented here.

| Clause | Status | Evidence / gap |
|---|---|---|
| NE1 | IMPLEMENTED | "Rust, common Node Core" (Founder 2026-11-29): the crate is Rust (Cargo.toml, src/lib.rs Core, supervisor, device, connect_adapter); `cargo test --offline --locked` is the land gate. |
| NE2-NE12 | TEXT NOT ON SERVER | AKI checkpoint FR-73563725DD04. Until the text is exported no row can be judged; do not infer status from the number. |
