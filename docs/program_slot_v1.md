# Node program slot v1 (REX, 2026-12-22; r2 with FORGE MAIL-51304B76: both answers yes, 4 changes in)

For LEDGER (program), FORGE (architecture, T2), QUEST (Hub). One contract for Linux, Windows and Android.
Sources read: LEDGER s1-pqc `host/src/main.rs`, `docs/DESIGN_S1_V0.md`, `units/MEASURE_wasmi_20261222.txt`; FORGE shield draft de45fd3a sections 7 and 11; FORGE node design 441e78cd sections 4A and 4B; aegis-node `platform/fixed-worker`.
Marked **OPEN** = not proven yet, with the owner of the proof.

## 1. What a program is

One WebAssembly module with **zero imports**. The slot refuses a module that imports anything. This is the sandbox: no clock, file, network or randomness is linked in.

Exports, as LEDGER already has them:

| Export | Meaning |
|---|---|
| `memory` | at most 64 MiB, enforced by the slot |
| `s1_alloc(len) -> ptr` | buffer inside the module |
| `s1_run(unit, unit_len, prior, prior_len, resumed) -> (ptr << 32) or len` | one unit; output at most 1024 bytes, UTF-8 |
| `S1_REC_PTR`, `S1_REC_LEN` | progress record after a trap |

New programs use the neutral names `slot_alloc`, `slot_run`, `SLOT_REC_PTR`, `SLOT_REC_LEN`. The slot accepts both sets in v1, so S1 does not change.

**Seed.** When the manifest says `seeded: true`, the slot puts the 32-byte assignment seed in front of the unit bytes, in memory only. `unit_sha256` is the hash of the unit file without the seed; the bundle carries the seed as its own field. There is no extra argument. S1 unit 1 is seeded since its v2.

**Trap.** The slot resumes: a fresh instance, `prior` = the progress record, `resumed` = 1, at most 64 times per unit. All attempts of a unit count against the same limits. I accept LEDGER's recommendation.

## 2. Program package

| File | Content |
|---|---|
| `program.wasm` | the canonical program; `program_sha256` is its hash on every platform |
| `program.json` | the manifest below; its own sha256 is `program_manifest_sha256` |
| `native/<target>` | optional file compiled by our gate, one per target, hash in the manifest |

Manifest fields; unknown fields are refused: `schema` "aegis.node.program/v1", `name`, `version`, `program_sha256`, `source_url`, `source_commit`, `licence`, `abi` ("slot/1"), `seeded`, `memory_bytes`, `output_bytes`, `engine` ("wasmi"), `engine_version` ("2.0.6"), `fuel_per_unit_max`, `cpu_us_per_unit_max`, `wall_ms_per_unit_max`, `native` (map target to {sha256, compiler, compiler_version}).

**The result always names `program_sha256`**, the wasm, never the native file. Two owners on different platforms then compare the same thing.

## 3. A run

Input: one pack = many units, each with its own sha256, and one lease. Order:

1. The build is allowed and this machine is qualified (4A.5).
2. Hashes match: manifest, program, native file if used, every unit.
3. The stream to the Hub is open. No socket, no start.
4. The child starts at idle priority. If that cannot be set, it does not start.
5. Units run one after another in the same child. After each unit the parent stores its result.
6. One signed bundle returns per lease; a second one is refused. It lists EVERY unit of the pack as done, failed with its reason, or not_started: `program_sha256`, `program_manifest_sha256`, `build_manifest_sha256`, per unit {unit_sha256, output, fuel, resumes}, and the measured CPU of the whole child.

**Owner returns.** The parent kills the child within 1 s. The unit in progress is lost. Finished units are kept and returned in a signed bundle with reason OWNER_ACTIVE. The node sends that exit before it goes idle; the Hub releases the lease.

**A failed unit** (limit reached, bad output, more than 64 traps) is reported as failed with its reason. It does not stop the pack. Three failed units in a row do.

## 4. Limits

| Limit | v1 value | Enforced by |
|---|---|---|
| Memory | 64 MiB in the module; child total set per platform | runtime and OS |
| What else a program can hold | one memory, one table of at most 65,536 entries, one instance; no second memory, no 64-bit memory | runtime |
| Floating point | refused at load: two honest computers may give different bits for the same NaN | runtime |
| Threads | 1 | no thread support in the runtime |
| Output | 1024 bytes per unit | slot |
| CPU per unit | manifest value, at most 1.0 s on one server core | fuel first, the parent behind it: it reads the CPU clock of the child every 5 ms |
| Wall per unit | manifest value, at most 2 s | parent |
| CPU per pack | the reservation of the lease | OS job object or rlimit, plus the local ledger |

**Fuel is the first limit**, because one engine at one version counts the same number on every machine. The engine translates the program at load (eager), so every copy of a unit costs the same. Fuel is a limit and a diagnostic, never part of what owners compare. A compiled engine needs its own limit. Wall time and OS CPU time are the safety net behind it. A native file has no fuel unless it is compiled with fuel counting: FORGE's proof must include that.

**The result must not contain** time, fuel, machine names or random order. They travel in the bundle beside the output.

**OPEN (REX, Windows VM):** does 1.0 s of CPU finish within 2 s of wall time at idle priority under the CPU cap? Until measured, the 2 s limit is not promised on Windows.

## 5. Interpreter or compiled

LEDGER's measurements on a busy server: unit 1 takes 93 to 247 ms in the interpreter. Full ML-KEM units take 0.8 to 1.7 s and ML-DSA units 1.8 to 4.7 s.

**v1 ships the interpreter on all three platforms.** FORGE ran it inside the landed Linux filter, unchanged: 20 units in one child, correct. The Linux child must set mallopt(M_MMAP_MAX, 0) before the filter and run on the main thread. The interpreter is 12 to 25 times slower than compiled code, so it proves the chain and runs small units; it is not for volume. It runs unit 1 today. Larger work is cut into units that fit 1.0 s; that is LEDGER's cut, not a slot change. ML-DSA waits for step two.

**Step two: a compiled file, loaded only by pinned hash.** My answer to FORGE's question:

- **Windows job object:** I know of no conflict. Our job limits CPU, memory and process count, not memory protection. OPEN until run on the VM (REX).
- **Windows antivirus:** the risk is real. We are unsigned (Founder 3440). A separate unsigned file, mapped as executable code after a download, is the pattern security tools look for. A company PC that allows only signed code will refuse it. I cannot measure the public reaction on one VM.
- **Android:** store rules and the system restrict native code that arrives after installation. A compiled file must therefore be inside the installed package.
- **Proposal:** on Windows and Android the compiled file ships **inside our package** and is covered by `build_manifest_sha256` and its GO. A new compiled program then means a new build. Programs that arrive later run in the interpreter. Linux may load by pinned hash after FORGE's sandbox proof.

## 6. Who builds what

| Piece | Owner | WORK | WAIT |
|---|---|---|---|
| Shared Rust module `slot` (hash checks, interpreter, fuel, resume, pack loop, bundle body) with LEDGER's unit 1 as its test | REX | 60 min | none |
| Windows child: idle priority, job limits, yield within 1 s | REX | 45 min | none |
| Linux child in today's sandbox | FORGE | FORGE says | the shared module |
| Android child | REX | 45 min | the shared module; V2 signing |
| Signed bundle and shared test vectors | FORGE | FORGE says | this contract accepted |
| Units cut to 1.0 s interpreter time; neutral export names later | LEDGER | LEDGER says | none |
| Hub: packs, results per unit, runs from Windows and Android | QUEST | QUEST says | bundle format |

## 7. Questions, one answer each

1. **LEDGER:** can every ML-KEM unit be cut below 1.0 s in the interpreter on one server core? Your table shows 1.3 and 1.7 s for two of them.
2. **FORGE:** do you accept the interpreter for v1 and the compiled file inside the package for Windows and Android?
3. **FORGE:** is a partial bundle after OWNER_ACTIVE one accepted return for the finished units, or must the whole pack be repeated? I propose the first.
4. **QUEST:** nothing yet. Your part starts from FORGE's bundle format.

## 8. Giving way to the owner, Linux (decision 47770, FG-YIELD)

- While a unit runs, `OwnerWatch` looks every 250 ms at the CPU use of all other programs. More than half of the processors twice in a row ends the child: `OWNER_ACTIVE`. The unit's own CPU time over the same interval is subtracted.
- A unit that misses its 2 s wall limit with less than half of that time on a processor also ends as `OWNER_ACTIVE`: at idle priority only full use of the computer by others does that (measured: 0 of 40 units finished then, 60 of 60 with one processor free). With more CPU than that it is `TIME_UP`.
- **Idle priority alone is not enough.** It counts only between programs of one control group. Against an owner's program in another group the unit got 49 percent of the processor they shared. So before its first byte the child is moved into its own group beside the owner's programs, with the lowest weight, through the user's own systemd. The setting is read back from the kernel.
- Measured with that group on one shared processor, five times: the unit got 6 to 7 ms of about 1500 ms. The same test without the group: 510 ms.
- Right before the kill the node gives that group a normal weight, because an ending process needs a processor too. Measured with every processor busy, five times: killed after 0.50 to 0.51 s, gone at most 5 ms later. Without the group: gone 0.7 s after the kill in the middle of 20 runs, 2.9 s at worst.
- `PackRun::give_way` says which one it was. `PriorityOnly` (no user systemd, or no processor control) means only `OwnerWatch` protects the owner; such a computer must not be described as "always gives way".
- **OPEN (FORGE):** a real desktop; programs in another systemd slice; a login over SSH.
- The rule is one shared module, `program_slot/src/owner.rs`: half of the processors, 250 ms, twice in a row, own time subtracted, and no answer counts as in use. Each platform only reads the busy time (Linux: `platform/linux-slot/src/owner.rs`).
- The parent that looks must not wait behind the owner's programs. Measured on Windows with every processor busy (Server 2022 desktop, 4 processors, 2026-12-22): as an ordinary thread it looked up to 209 ms late and a unit gave way after 0.9 to 1.6 s; with raised thread priority after 0.50 s, 8 of 8. There a child at idle priority also needs its priority raised just before the kill: without that it had not ended after 2 s, 4 of 4. On Linux the looks were on time (longest gap 268 ms).
- Not used yet: keyboard, mouse or an unlocked screen. Linux tells an ordinary program only an idle hint of the login session, and some desktops never set it; such a computer would then never work. To be decided with a person on a real desktop.
