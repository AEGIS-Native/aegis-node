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
