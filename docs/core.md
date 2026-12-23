# Execution core

The initial Rust core is a local, single-owner, in-memory lifecycle. It reserves separate compute/AI budgets, fences attempts against the current lease, and produces a candidate result, not accepted contribution credit. Input scope, time and caps must come from a trusted authenticated Connect adapter. Persistence, actual worker supervision, WASM/AI engines, libp2p, device identity and Hub integration remain unimplemented. Never expose the state API directly to untrusted network requests.

Run `cargo test --offline --locked` with an installed Rust toolchain; this slice has no external crate dependencies. No deployment or public publication is implied by tests.

## Resource discovery admission
The optional NI11 bridge in src/admission.rs consumes a typed public mission offer, the current authenticated mission/owner/lease grant, and independent local compute and AI observations. Hub wire needs.resources uses the exact Budget field names and JSON-safe integer range. The adapter must refresh contract.get for current policy_revision, state and requirements before grant construction; a discovery listing is not current authorization. It must bind the existing lease scope and exact requirement, not mint a grant from client input. Unknown, expired, insufficient or owner-disallowed dimensions fail closed; a zero requirement does not need a sample. Admission calls the existing Core::begin for exact scope, monotonic attempt, revocation and cumulative reservation. A failed admission changes no reservation. No new ledger, scheduler, credits or network endpoint. Still requires authenticated Connect transport, trusted local measurements, device-wide reservation serialization, durable supervisor and actual worker lifecycle. Compute unit definition/measurement and cross-device comparability remain owner protocol decisions. No claims of production execution.

## Device allocation window
The optional DeviceWindow owns one bounded set of lease Core instances and a cumulative device allocation. Exclusive mutable admission serializes shared budget with existing per-lease admission. No refund on interruption, failure, finish or revoke; no duplicate registration or budget reset within the window. The configured lease count bounds retained replay tombstones. The window rejects regressing clocks and expiry. This is an in-process allocation primitive, not actual host measurement, durable crash recovery or a cross-process lock. Trusted adapter must own one exclusive window, persist allocation and attempt state before launch, reconcile old workers before a new window, and enforce actual worker reaping. Do not recreate a window to bypass denied or uncertain reservation. No new reward or network authority. Each dimension retains its latest trusted observation and conservatively consumes its unspent ceiling across all leases. Identical observations do not refill it; newer observations can narrow but never replenish that ceiling. Conflicting or regressing observations fail closed. Fresh samples are still required for admission. This conservative window may underutilize real resources if a newer observation already excludes reserved work; safe replenishment requires authenticated reconciliation, not a local refresh. No automatic renewal until authenticated budget/reconciliation exists.

## Daily CPU agreement (one UTC day, one window)
The owner's agreement on a personal device is up to a daily CPU amount in each UTC day until an end time. The existing durable device window carries it: one window is one UTC day, from midnight to the earlier of the next midnight and the agreement's end, and its cumulative debit is the enforcement, so no new ledger format exists. A used-up day is a normal state: the run host says it and asks again at the next UTC midnight by itself. A window made by Connect (or by an older installation, one long window) is adopted once: the day window takes only what the old window still leaves, never a refill, after the old snapshot is archived and only when every retained result has its exact positive receipt. Lease tombstones and measured usage are kept; the lease table never shrinks and grows by one slot when a new unit is admitted, with the snapshot byte limit as the guard. A unit stopped exactly stays debited as before.

## Durable device window (Unix)
The optional device::store::DurableDevice wraps DeviceWindow, using a single exclusive OS file lock, private directory/files, bounded versioned snapshot, fsync before atomic rename plus directory fsync. Existing per-lease and device reservation logic remains the only admission path. Register, admit, finish, interruption and revoke persist before returning success; denied transitions also persist conservative sample/clock state. A write error poisons the instance; never launch from an error. Open rejects missing/corrupt snapshots, and does not reset or use an abandoned temporary file as committed state. The permanent lock inode is also a fsynced initialization marker, so a lost state file cannot authorize re-creation. Exact candidate digest, reservation and attempt identity are retained for readback after a crash before publication, and revoked candidates are removed. Re-read current Hub policy, lease, consent and artifact before any submission; stored candidates are not verified contributions. Format AEGISNODE2 supersedes the unlanded pilot format; no deployed migration is implied. Restart retains charged budget, active attempts and replay tombstones; unresolved workers block new work or candidate completion until the trusted supervisor proves exact worker stop/reap. No refund. The format checksum detects accidental corruption only; protected local storage and an authenticated supervisor are mandatory, and rollback/malicious file replacement is not solved. Regression tests include a real separate synthetic supervisor process holding the lock and committing an attempt, followed by an OS kill, lock release and restart with unchanged charge and recovery fencing. This is Unix source support, not Windows support or deployed process supervision. Creating a fresh allocation remains a trusted adapter action, never a recovery shortcut. Snapshot size bounded at 16 MiB; benchmark and choose existing storage provider if high churn warrants it. No automatic spawn, permission, reward, or transport.

## Execution provider cycle\nSupervisor connects durable admission to a trusted OS/Connect WorkerProvider without implementing another runtime. It reserves and persists before calling start; the provider distinguishes definitely-not-started, running and uncertain. Each tick requires a fresh authenticated current grant, matching scope, revision, required budget and original deadline. Lost or changed grants stop the exact worker; uncertain start/stop/poll blocks new work until the existing handle or an independently reconciled old worker is confirmed reaped. The provider must bound operations, reap descendants, verify artifact bytes/digest and obtain current grants; the Node code does not authenticate transport or spawn arbitrary mission commands. One live provider slot is an initial conservative policy. A result is a persisted candidate, not verified contribution. No automatic publication. A separate regression fixture executes an actual child process that writes fixed synthetic bytes, validates its exact known digest, persists the candidate, and separately kills/reaps an intentionally parked child on grant loss. Disk failure must prevent provider start. The fixture is not a production process-group manager; the existing OS provider must supply that boundary.\n\n## Current Hub binding and result return
The typed HubBinding is supplied only by an authenticated Connect adapter after the existing contract.get execution_binding read. It verifies exact current mission, agent, lease, policy revision, requirement and expiry against independent local grant and a bounded freshness tolerance (at most 60 seconds, local trusted UTC clock). It does not mint a Node epoch or authorize execution. Original admitted policy_revision is now persisted with running attempts and candidate digests (unlanded format AEGISNODE3; no automatic migration). prepare_return refuses stale/reclaimed leases, changed policy, missing local authorization and mismatched verified digest, producing the typed fields for review.submit execution_return. Hub rehashes the actual normalized text and checks the current lease at the mutation boundary. The adapter must implement authenticated network reads, normalized text retrieval/hash, durable stable idempotency identity and receipt reconciliation; this module alone is not that transport or a published contribution. Legacy local-only Core candidates have no revision and cannot use this bridge.\n\nDevelopment canonical on the server; public GitHub is an owner-reviewed mirror. No TFS production assets.

## Linux exclusive CPU claim (46659, 46682, 46687)

The Linux adapter uses ConnectSession's bound NODE_VERIFIED_V2 join and original-key receipt with CpuTimeDevice. A host must retain the exact approved selection, requester pins, enrollment, origin, mode and key across restart. It must recheck the same trusted record before recovery. Never infer them from a pending hold. The hold only records the reservation. An authenticated current contract must establish the task, program, input, output schema and completion criteria before claim. LinuxRequestPins is a local comparison, with no wire parser or permission grant. The existing Hub binding alone lacks these fields. Keep this path disconnected until the shared contract carries them.

A hardware-only provider can serve another requester's work. Each session must select an explicitly delegated agent and enrolled device with matching current consent and status. Recheck after the hold. A different requester does not gain access to the device. Zero AI tokens are available. An ambiguous join preserves the hold. Only pre-send refusal or an exact terminal denial to a fresh first join releases it here. Recovery cannot join or start. An accepted historical claim still needs current execution binding, fresh supervision, verified program and input, limits, and independent receipt review. No caller may interpret this component test as installed execution, multi-host acceptance or credit.

### Offline Linux owner control (46682)

The trusted local controller obtains linux_owner_control from its open CPU
device. An explicit local owner action calls linux_owner_resume only with
exclusive ownership and no pending or unresolved attempt. The private
linux.owner file in that same device directory holds the enabled node ID.
Missing, malformed, busy or foreign state inhibits the Linux path.
Stop clears and syncs that permit independently of the active device lock.
This is a local veto. It grants no mission, identity, network or worker access.
Neither reopening nor reconnecting enables the permit.

The claim gate rereads the permit before and after the durable hold. The
running supervisor must keep checking it and the sampled owner, spare,
safety and OS ceilings. Stop intent inhibits work immediately. Only exact
reap can confirm local exit. Keep uncertain starts charged across recovery.
A valid local exit does not authenticate a remote state transition. A delayed
exit for a prior lease, even with the same numeric attempt ID, must not
clear the later attempt. Check current device generation and start ordering
in the shared Connect integration before relying on remote evidence.

The fixed worker exposes the private offline owner check described in
platform/fixed-worker/README.md. Only explicit local requests can enter it.
Remote denial, uncertainty and missing authentication have no local fallback.
Connect compares the request ID, program and version, purpose, input, criteria,
schema and resource ceilings against the original request before admission.

### Private Linux Connect interoperability (46706)

reserve_linux_verified calls read_linux_exact with independent pins for a public Open Mission (visibility public, operation_scope alliance_public, criteria hash equal to the request) before holding resources.
Recheck those pins with linux_binding on the authenticated R4 lease before
admission. Legacy binding readers reject the extended record. A matched
brief alone gives no authority. The requester and resource owner differ.

LinuxStart::readback checks the protected pipe reply against the original
key and observation, including the exit signature. Preserve the ordered
start through recovery. Only use fresh status from the pinned host and the
same verified device. Stop intent inhibits a start. Confirmation requires
the matching exited phase and measured local wait. Exit alone gives no
credit. The transport, secure key and fresh status remain host duties.

Offline interoperability tests use LINUX_VECTORS and LINUX_CONSUMER paths
to the pinned synthetic fixtures from the Hub owner. Run cargo test in
connect_adapter with --lib linux_fixtures -- --ignored. They exercise wire
compatibility only. They do not authenticate a real participant.
