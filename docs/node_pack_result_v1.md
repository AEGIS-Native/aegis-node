# Pack and signed result bundle, v1 (FORGE, 2026-12-22)

For REX (Windows, Android), FORGE (Linux), QUEST (Hub). Goes with `NODE_PROGRAM_SLOT_V1.md` r2 (REX).
The vectors in `program_slot/tests/data/pack_vectors.json` decide when this text and a program disagree. `program_slot/tests/pack_verify.mjs` is the reference check.

## 1. Pack: Hub to node

Compact JSON. The node keeps the exact bytes; `pack_sha256` is their SHA-256. Unknown fields are refused.

| Field | Rule |
|---|---|
| `schema` | "aegis.node.pack/v1" |
| `issue_id`, `lease_id` | the mission and the one lease of this pack |
| `program_sha256`, `program_manifest_sha256` | the WebAssembly program and its manifest |
| `cpu_us_reserved` | CPU limit of the whole pack |
| `expires_at_ms` | end of the lease; a bundle after it is refused |
| `units` | 1 to 1200 of `{unit_sha256, seed}`; `seed` is 64 hex digits, or null for an unseeded program |

Size rule: `units x (6 x output_bytes + 400)` is at most 4 MiB, with `output_bytes` from the program manifest (one byte can become six in JSON). So a node that follows the pack can never build a bundle that is too large. 1200 units fit when the manifest says 512 output bytes; with 1024 it is 640. The Hub checks this when it makes a pack, the node when it receives one.

The same `unit_sha256` may appear once per pack. The format allows 1200 units (10 minutes of 0.5 s units); the Hub sets the size it gives. Start small: 256 at most until a stored bundle is measured.

## 2. Bundle: node to Hub

`{"body": "<text>", "proof": {"node_id", "key_generation", "issued_at_ms", "signature_b64"}}`

`body` is a JSON document carried as a string. The Hub hashes exactly those bytes, checks the signature, and only then parses. Nobody has to rebuild the same JSON, so no canonical form is needed. At most 4 MiB.

| Body field | Rule |
|---|---|
| `schema` | "aegis.node.pack_result/v1" |
| `pack_sha256` | the pack this answers |
| `program_sha256`, `program_manifest_sha256` | as in the pack |
| `engine`, `engine_version` | what really ran, for example "wasmi", "2.0.6" |
| `build_manifest_sha256` | the node build |
| `end` | COMPLETE, OWNER_ACTIVE, STOPPED, TIME_UP, UNIT_FAILURES or NODE_ERROR |
| `cpu_us` | measured CPU of the whole child, at most `cpu_us_reserved` |
| `units` | EVERY unit of the pack, same order, same seed |

One unit is exactly one of:
- `{unit_sha256, seed, status:"done", output, fuel, resumes}`; `output` is at most 1024 bytes of UTF-8
- `{unit_sha256, seed, status:"failed", reason, fuel, resumes}`; reason is fuel, trap, output, input or start
- `{unit_sha256, seed, status:"interrupted"}`: it was running when the child was ended. The parent adds it. At most one
- `{unit_sha256, seed, status:"not_started"}`

Order: first the units that ran (done or failed), then at most one interrupted, then the not_started ones. COMPLETE means every unit ran; every other end has at least one interrupted or not_started unit. UNIT_FAILURES means the last three units that ran failed, and has no interrupted unit.

## 3. Signature

Ed25519 with the enrolled device key over this one line, a compact JSON array, the same style as execution-result/v2:

`["aegis-node-pack-result/v1",origin,owner_id,agent_id,issue_id,lease_id,node_id,key_generation,body_sha256,issued_at_ms]`

It is far below the signer's 1024-byte limit whatever the pack size. The Hub takes origin, owner, agent, issue and lease from its OWN records, never from the bundle. `issued_at_ms` follows the freshness rule of execution-result/v2.

## 4. What the Hub does, in this order

1. Lease known, still active, held by this node. 2. Signature. 3. Body shape. 4. Pack match: hashes, every unit, order, seeds. 5. `end` agrees with the units; CPU within the reservation. 6. In ONE transaction: store the bundle, close the lease, return `interrupted` and `not_started` units to the queue.

- The body is stored under its SHA-256, compressed, only after checks 1 to 5 pass. It is immutable.
- One bundle per lease. The same body again gets the same answer (a retry). A different body is refused.
- Owners are compared by `program_sha256`, `unit_sha256`, `seed`, `status` and `output` (or `reason`). Never by fuel, CPU, engine or build.
- A `failed` unit is not a finding about the tested software. It goes to another owner, and the build and engine are looked at.
- `interrupted` and `not_started` units earn nothing and cost nothing. The Hub counts `interrupted` per owner: a node that is cut off far more often than others may be choosing its results.
- A seed is not published before its unit is confirmed.
- XP and contribution are NOT decided here.

## 5. Not decided or not known

- Storage: object storage by hash (QUEST agrees). Rows per pack: QUEST estimates 5 to 7 on a new path; not measured.
- Who reads a body later: the Hub when owners disagree, we when we reproduce a finding, and an audit sample. Rare. Keep it 7 days after its units are confirmed; keep a body with a disagreement or a finding until that is closed. Hash, signature and proof fields stay.
- The Hub need not store the unit list or the seeds: seed = HMAC-SHA256(Hub secret, issue, unit_sha256, round), the same for every owner of that round. The pack row keeps unit ranges, round, secret id and `pack_sha256`, so the pack can be rebuilt and checked.
- Size, calculated: 256 units with 389-byte outputs (S1) make a body of about 150 KiB, 1200 units about 700 KiB.
- 256 units of 0.5 s are about 2 minutes, not 10. At that size a node makes about five times the pack calls the Shield table assumes. Fine for step 1, not for 10,000 nodes.
- The bundle does not prove that the node ran the build it names. Agreement between owners is the protection, not this field.
