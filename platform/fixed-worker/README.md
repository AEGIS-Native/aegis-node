# Android fixed CPU worker candidate

Reuse the Linux sha256-zero-16m-v1 fixed workload and exact digest (OS 401bd3b2,
integrations/node/src/claude_provider.rs); reuse Node CpuTimeDevice, authenticated
HubBinding, owner-local AdmissionGrant and the exact existing held claim.
New shared cpu_supervisor is the typed CPU-time sibling of legacy Supervisor,
not a new store/queue/scheduler; Linux remains unchanged until independently
reviewed migration. Existing Connect return path must submit the persisted
candidate using its original key, not create a second claim or receipt.

Packaged native PIE executable uses only fixed trusted code. No arbitrary
WASM, shell, user-supplied executable or payload; no extra network permission.
On child startup verify parent identity/death signal and read back hard CPU
and address-space limits before computation. Parent waits/reaps exact child
with wait4, checks positive cumulative CPU and peak RSS, deadline and fresh
local safety. Unknown or failed reap leaves charged unresolved state. CPU
backstop is whole seconds with existing >=1s margin; not a microsecond hard
cutoff. Memory address-space limit applies after native startup; peak RSS
also checked. No untrusted computation in the app uid.

Android package-manager executable extraction, SELinux exec, rlimit,
parent death, wait4, memory accounting, revocation, device idle CPU sampling
and actual owner consent must be verified on a signed real device before
claiming enforcement or enabling execution. No JNI work entry or auto-start
in this candidate. SDK builds/host unit tests are not device acceptance.

## Private Linux package inventory v1 (46683–46684)

Linux x86_64 only. The existing aegis-node-cpu-worker accepts the fixed operation
`linux-inventory-v1` and one of the two immutable request IDs after the existing
parent PID, CPU guard, address-space and wall arguments. The trusted parent
must authenticate the exact program and request before scheduling. No shell,
path arguments, network retrieval, archive extraction or payload execution.
The original zero workload and duty operation retain their own behavior.

Use a nonroot child with an empty environment and anonymous input/output pipes.
Close the input after the pinned gzip bytes. The worker requires a one-second
CPU guard, 67108864-byte address-space limit and 1–2000 ms deadline. It checks
parent death protection, disables privilege gain, and installs a syscall filter
before consuming input. Only stdin reads and stdout writes are allowed for data.
The trusted parent must enforce termination, exact reap and measured use.
The one-second backstop is not a measurement or an admission policy.

The two compressed inputs are limited to 6344 and 6687 bytes respectively.
The host needs its existing system zlib. One gzip stream must fill exactly
20480 bytes. Four regular members, strict names, header checksums, padding,
end marker and exact three-entry SHA256SUMS are required. Output is at most
1024 bytes of compact JSON with request_id, input_sha256, path-sorted files
(path, bytes, sha256) and manifest_valid. Require successful exit and
independent verification. Any other outcome is unusable.

This is an isolated development operation. The installed Connect contract
and authorization still need to bind the request before actual participation.
No public distribution, reward, launch or independent acceptance is implied.

### Isolated owner supervision check

The Linux x86_64 test inventory::supervision::supervised_linux_owner needs
AEGIS_INVENTORY_FIXTURE pointing to a private fixture directory with the
approved 46684 aegis-node-cpu-worker and inputs LNX-46683-A and LNX-46683-B.
It checks the fixed binary and data hashes. Run the existing fixed-worker
suite with cargo test --offline --locked --lib supervised_linux_owner --
--ignored --nocapture (one command). A fresh test process reopens the store
after stop, uncertainty and successful completion. The fixture injects
local pressure and synthetic grants, runs real supervised children and
checks the outputs against the independently verified inventories. No
remote claim, installed owner interface or signed exit receipt is exercised.

### Private offline owner verification (46707)

Run as an ordinary Linux user in a private directory. Use an absolute new
state path and a trusted SHA-256 for the exact non-test executable.

```sh
./aegis-node-cpu-worker owner init-local "$state" --cpu-us 4000000
./aegis-node-cpu-worker owner status "$state"
./aegis-node-cpu-worker owner resume "$state"
./aegis-node-cpu-worker owner check-local "$state" LNX-46683-A --program-sha256 "$digest" < "$archive_a"
./aegis-node-cpu-worker owner check-local "$state" LNX-46683-B --program-sha256 "$digest" < "$archive_b"
./aegis-node-cpu-worker owner stop "$state"
./aegis-node-cpu-worker owner status "$state"
```

Initialization leaves checks off. Each pinned inventory consumes one local
attempt in this state directory. Preserve the directory after interruption.
Stop can run from a second terminal. Check status again for unresolved work.
The supervisor measures child CPU and waits for exit before reporting success.
These commands never enroll a device, claim a task or submit evidence.

### Private supervised inventory (46730 and 46732)

LinuxInventory::prepare checks the reviewed executable, input, criteria,
schema and limits. Pass the resulting single-use handle to the opt-in
Linux host. Only its bounded worker wait can construct LinuxInventoryExit.
The private signer consumes the measured outcome and the same ordered
start. Failed measurements remain unresolved. The isolated test used
synthetic agent claims with a real device pipe, child, key and wait4.
It proves neither public participation nor post-expiry reconciliation.
