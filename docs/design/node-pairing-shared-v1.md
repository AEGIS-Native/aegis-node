# Node pairing + Hub Stop, one path for every platform v1

Status: design source for registration (decisions 47519 node.pairing-shared, 47755 node.activation-gate, 47770 foreground impact). This file is the ONE text; aegis-hub and aegis-os carry only their own numbered requirements and point here. Owner FORGE (design, Linux), REX (Windows/Android implementation), QUEST (Hub). Due registered 2026-12-23 12:00Z (ATLAS MAIL-40693922). Linux implementation target 2026-12-27.

## 1. Intent and outcome (bar 0b NODE, dec 47517)

Download, double-click, the browser asks "Connect this device?", one click, done; status visible; Hub Stop takes effect in under 5 s; every contribution a signed receipt. Install -> connected median < 2 min, no terminal, no typed codes. Same shape on Windows, macOS, Linux, Android.

## 2. What already exists and is reused

| Need | Reused as is | Where |
|---|---|---|
| Owner consent in the browser, agent choice, Allow/Deny | Hub OAuth device pairing (PKCE S256, state, device_public_key, device_label, Google sign-in hop) | aegis-hub `shared/device-clients.mjs`, `worker/features/mcp/routes.mjs`, `src/g2-identity-auth.mjs` pairDevice (dec 29300) |
| Device proof | Ed25519 signed exchange `aegis-node-enroll/v1|origin|sha256(code)||pubkey|issued_at` | `worker/providers/c05-do/mcp.mjs` |
| Two credentials (node credential + agent STANDARD key read,claim,write) | unchanged | dec 28952, 29300 |
| Loopback return (RFC 8252 7.3) | Mac `LoopbackListener.swift`, Windows `windows_loopback.rs` | aegis-node main |
| Revoke | `identity.node.revoke`, NODE_REVOKED on next call | Hub |
| Owner Stop of a device | `agent.settings.set` with `device_action: stop|resume` (Commander session only) sets `stop_requested_at_ms` on the node's execution; Hub button "Request stop" | aegis-hub `worker/providers/c05-do/linux-observation.mjs` deviceIntent, `app/features/hub/unit-resources.mjs` |
| Push hint channel | hibernatable WebSocket `GET /api/v2/hub/stream`, at most 2 sockets per principal, hint = sequence only, ping answered without waking the object | aegis-hub `src/worker.mjs` stream() |
| Local veto that stops a running unit | Linux `LinuxOwnerControl` stop file (supervisor kill check every poll) | aegis-node `src/device_store.rs`, fixed worker |
| Signed result per contribution | V2 result + door linux-result signing | 3209 (6e633b93 / 7c4cb4d6) |

Nothing new is invented where a row above exists. Missing: a Linux device client; the node is never TOLD about an owner Stop (deviceIntent hints only the owner's own screen); permission to run jobs (4A).

## 3. Pairing (all platforms, one flow)

1. The installed app (or, on Linux, `aegis-node connect`, started by the desktop launcher the package installs) creates the device Ed25519 key in the platform store (Keychain / DPAPI / Keystore / Linux owner-private vault), binds a loopback listener on 127.0.0.1 with a free port (Android: verified app link), and opens the system browser at `/oauth/authorize?client_id=aegisnode_<platform>&code_challenge=...&state=...&device_public_key=...&device_label=<hostname>`.
2. The owner signs in if needed, sees "Connect this device?" with the device label and the agent selector, and clicks Allow.
3. The browser returns to the loopback with the code (TTL 60 s); the app checks state, signs the exchange, receives both credentials, stores them atomically, and shows "Connected" with the agent name.
4. Headless Linux (no browser) keeps today's owner login + connect code path. A code-free headless path needs a new Hub endpoint and is NOT in this design.

Changes:
- Hub config row `aegisnode_linux` (platform linux, redirect loopback, return_path /device/return, scopes read,claim,write, code_ttl_ms 60000) and `linux` added to the two platform lists in `assertDeviceClients` (platform, loopback redirect). NODE_PLATFORMS already has linux.
- Linux node: `aegis-node connect` opens the browser path and writes the setup file from the exchange reply; the desktop launcher calls the same command. Every manual field of today's setup goes; the connect-code path stays for headless only.
- Linux signer: `linux_node_key.mjs` signProof refuses the browser exchange today, because that message has an EMPTY node id (`aegis-node-enroll/v1|origin|sha256(code)||pubkey|issued_at`) and the signer demands `nod_...`. It must accept exactly that empty form for enroll and nothing wider.
- Android (landed 8d4a2bf5): each device-client row carries its per-origin app identity (package + cert fingerprint) as config: staging aegis.node.platform.trial 47:03:8C.., LIVE org.aegishome.node.beta 02d61602...; the Hub's assetlinks.json and the /device/return fallback (today hardcoded trial, src/worker.mjs DEVICE_APP_PACKAGE) both read that row (REX note 1, handed to QUEST).
- Windows: the inactive library modules become the host path with owner/agent chosen on the consent page, not argv; the typed own_/agt_ setup and the PowerShell owner-trial are dropped; the pinned origin (windows_browser.rs, windows_https.rs) becomes the same config row as Linux (REX).
- macOS: unchanged flow; signing/notarization is a separate release item.

## 4. Hub Stop < 5 s

Reuse the existing owner Stop (`device_action: stop`). No new verb and no second stop state.

Hub changes:
1. deviceIntent works for every platform's execution record, not only `linuxExecution`, and also when nothing is running (today it refuses until the node has run once).
2. After its commit it also queues a hint to the node: tag `n:<node_id>`.
3. `/api/v2/hub/stream` accepts a NODE credential. A node that supports 4A names its `build_manifest_sha256` in the request that opens the socket, and the socket gets tags `n:<node_id>` and `b:<build_manifest_sha256>`; at most 1 socket per node. Tags are fixed when a socket is accepted, so a socket opened without the build never gets the `b:` tag: a changed build means a new socket. Revoking a node closes its socket. The agent key is NOT used: agent sockets are capped at 2 and the oldest is closed, so a third node of one agent would cut off a running one.

Node:
- It opens that socket before its first unit, keeps it while units follow each other, and closes it when it goes idle. While a unit is RUNNING it sends a WebSocket PROTOCOL ping frame every 2 s (Android 3 s). Protocol pings are answered by the platform without waking the object and are free by Cloudflare's price list; the text message "ping" the owner screens use may count as a billed message and is not used by nodes. No socket, no start.
- BUDGET STOP: when HUB_SPEND_STOP trips, open sockets stay open and a new one gets 503 with a clear code. A node that gets it while a unit runs lets that one unit finish inside its wall limit and takes no more ("not accepting jobs"); it is not a Stop. The local stop works throughout.
- On any hint it re-reads `identity.node.status` (the hint is never trusted) and on a stop request sets the platform's local veto. The supervisor kills the child, the node returns its signed exit.
- It also re-reads status every 30 s while RUNNING, so a lost hint on a healthy socket is still found.
- Pausing the agent (OWNER_PAUSED) means the same to a running unit as Stop: the Hub hints every node of that agent and the unit is ended at once. After a pause the device stays connected and takes work again when the owner resumes.
- Stop on silence: no pong for 4 s (Android 4.5 s; cell handover, REX note 2) or a closed socket sets the same veto.
- Idle nodes hold no socket. The Hub refuses RUNNING for a stopped node, so no work can start.

Targets, not yet measured: hint path well under 5 s; a lost hint on a healthy socket is bounded by 30 s, not 5 s, and is reported separately.

Limits: every stream socket lives in ONE Hub object. Cloudflare allows 32,768 per object, fewer under load, and owner screens share it. `node_stream_max` (Hub config) caps node sockets and refuses the next one with code NODE_STREAM_FULL, so nodes can never crowd out owner screens. It starts at 200, for the BUDGET, not for the socket limit: each 30 s re-read is a billed request, and 200 nodes busy all day make about 576,000 a day, roughly 5 USD a month for Worker plus object requests, inside the 7 USD spend stop. ATLAS raises it with the budget. The object itself should serve about 10,000; 100,000 needs sharding (Shield Architecture v1). QUEST measures the real ping and re-read cost on staging before land.

## 4A. Permission to run jobs (dec 47755; every platform)

A node runs a job only when ALL hold: its exact build is ALLOWED, this machine passed the qualification for that build and it is current, the owner's consent and limits allow it, and no Stop is set. Otherwise it is "Connected, not yet accepting jobs" with one reason. The Hub can only refuse; it never overrides a local refusal.

### 4A.1 Build policy (Hub)
Durable row in the Hub object, key `nodebuild:<build_manifest_sha256>`, NOT deployed config: a config change needs land + ship and cannot meet < 1 min. Written by a staff session through one new verb `identity.node_build.set`.

| Field | Type | Rule |
|---|---|---|
| build_manifest_sha256 | 64 lowercase hex | sha256 of the exact manifest bytes in the package |
| platform | linux, macos, android, windows | must equal the node's |
| state | ALLOWED, STOPPED | no row = refused |
| decision_ref | 1..128 chars | the ATLAS GO or STOP decision |
| qualification_max_age_ms | positive integer | proposed 2592000000 (30 days) |
| seq | positive integer | the writer names the current seq; stale write refused |
| updated_at_ms, updated_by | set by the Hub | audit |

STOPPED -> ALLOWED needs a new decision_ref.

### 4A.2 Local qualification (one shared module)
`aegis-node/connect_adapter/src/node_qualification.rs`, extracted from REX's `windows_trial_evidence.rs`, which is deleted in the same land. Shared: shape, limits, hashing of raw bytes, expiry, block rule. Per platform: only the measuring step and the host id derivation.

| Field | Type | Rule |
|---|---|---|
| schema | "aegis.node.qualification/v1" | exact; unknown fields refused |
| platform | as above | |
| build_manifest_sha256 | 64 hex | equals the running package's own hash |
| method | string | e.g. windows-job-object/v2, linux-rlimit-reap/v1 |
| host_id | 64 hex, pseudonymous | equals this machine now; NEVER sent to the Hub |
| processors | 1..64 | equals this machine now |
| os_build | string, 1..64 chars | equals this machine now (scheduler and power behaviour change with it; REX) |
| report_sha256 | 5..64 distinct hashes | raw reports kept locally and re-checked |
| oldest_measured_at_ms, newest_measured_at_ms | integers | not in the future |
| expires_at_ms | integer | oldest + qualification_max_age_ms at measuring time. Checked as min(expires_at_ms, oldest + CURRENT qualification_max_age_ms), so a lower age on the Hub reaches stored records (REX) |
| observe_stop_us, burst_accounting_us, stop_margin_us | integers | REX's existing x2 formula |
| minimum_reservation_us | integer | stop margin + 1000000 |
| foreground_impact_bp | integer >= 0, basis points | median slowdown of a foreground program while a full unit runs at the real priority; the worst of the thread counts 1 and half of the processors; PASS needs <= 200 (2 pct, dec 47770) |
| foreground_noise_bp | integer >= 0 | the same comparison with NO unit in either run. Above 100 the result is MEASUREMENT_FAILED, not PASS or FAIL |
| yield_latency_ms | integer | worst of at least 20 runs: all processors become busy -> child reaped; PASS needs <= 1000 |
| foreground_pairs | integer >= 60 | paired runs, with and without the unit, in random order |
| result | PASS, FAIL | |
| reason | NONE, STOP_TOO_SLOW, LIMIT_NOT_ENFORCED, FOREGROUND_IMPACT, YIELD_TOO_SLOW, MEASUREMENT_FAILED | NONE only with PASS. MEASUREMENT_FAILED also when the computer was too busy to measure: try again later, never a PASS |

A new build, host id, processor count or OS build, an expired record, or any unreadable byte means not qualified; the installer or the node measures again. The measurement runs AFTER "Connected", in the background, while the status shows "Connected, not yet accepting jobs"; it is never part of pair_duration_s. A node takes only units whose required CPU time is at least its minimum_reservation_us (existing rule in REX's `windows_browser.rs`). The floor is 2000000, exactly today's linux-inventory unit. REX's one measured Windows host (Server 2022 VM, 4 processors, 12-10) gives 4074846, so it cannot take that unit. The stop term is multiplied by the processor count, so larger PCs need larger units. Mission size stays the requester's choice; the first Windows mission needs a unit of at least the VM's measured minimum. Option for REX to measure, not decided here: pin the single-threaded worker to one processor, which would remove the multiplier.

The 30-day age is an assumption: there is one host on one day and no drift data.

### 4A.3 What the node sends
`identity.node.capacity.report` gains ONE optional object `qualification`: build_manifest_sha256, method, result, reason, processors, minimum_reservation_us, foreground_impact_bp, yield_latency_ms, oldest_measured_at_ms, newest_measured_at_ms, expires_at_ms, qualification_sha256. The oldest time is needed so the Hub can apply a lowered qualification_max_age_ms itself. The Hub stores it on the node record and shows it as device health on the device row. Reports without it stay valid.

### 4A.4 What the node reads
`identity.node.status` called with `{build_manifest_sha256}` adds `job_permission`:

| Field | Values |
|---|---|
| build_manifest_sha256 | echo of the asked build |
| allowed | true, false |
| reason | NONE, BUILD_UNKNOWN, BUILD_STOPPED, PLATFORM_MISMATCH, QUALIFICATION_MISSING, QUALIFICATION_FAILED, QUALIFICATION_EXPIRED, OWNER_STOP, OWNER_PAUSED |
| policy_seq | integer or null |
| qualification_max_age_ms | integer or null |
| checked_at_ms | integer |

Called with `{}` the answer is unchanged, byte shape included: released nodes (beta2, Android) refuse any unknown field, so an unconditional addition would disconnect them.

### 4A.5 Where it is enforced
1. Node, before claiming: `allowed` true from status <= 60 s old, AND the local record passes by the node's own check.
2. Hub, when a node reports RUNNING (`identity.node.state.report`, node credential; both the scoped and the plain path): refused unless `job_permission` is allowed at that moment FOR THE BUILD THAT IS STARTING. A node that supports 4A sends `build_manifest_sha256` in the RUNNING report. With enforcement on, the Hub requires all of: the field is present; it equals the build in the node's stored qualification; it equals the build named by the node's open stream socket, when it has one; `nodebuild:<that hash>` is ALLOWED for the node's platform; the stored result is PASS; and now < min(expires_at_ms, oldest_measured_at_ms + the current qualification_max_age_ms). A PASS stored for an older build therefore never lets a newer one run. The claim itself uses the agent key and names no node, so RUNNING is the first point where the Hub knows the device.
3. Exits are always accepted, also from a STOPPED build, so no attempt is stranded.

### 4A.6 Kill switch < 1 min
`identity.node_build.set` STOPPED -> after commit one hint to tag `b:<build_manifest_sha256>` -> running nodes re-read status and set the local veto (section 4). A missed hint is caught by the 30 s re-read; a cut connection by the silence rule. Idle nodes: refused at RUNNING at once. One tag answers the fan-out question: no list of nodes is kept or scanned.

### 4A.7 Limits, stated
- The build hash is reported by the node, not attested. This stops honest nodes running a bad build; it does not stop a modified node. Fake results are handled by result verification (Shield v1).
- dec 47755 says "exact SIGNED build"; Windows is unsigned (Founder 3440). Here the binding is the manifest sha256. ATLAS decided (MAIL-8D166424): the GO binds to the manifest sha256 for now; signing the manifest with our own key arrives with auto-update, 2027-01-15.
- Cut-over: Hub setting `job_permission_enforced` per Hub, default true. A released build without this section (Linux beta2 on staging, any Android beta that runs jobs) reports no build and would be refused. Order: Hub fields, then new node builds, then enforcement on staging. ATLAS decided (MAIL-8D166424): beta2 stays ungated on staging until its gated successor; the real Hub enforces from day one. The Android beta runs no Hub jobs today; the Android trial app on staging would be refused at cut-over (REX MAIL-EC1A52EC).

### 4A.8 Replaced
aegis-hub 28577761 + 750010b7 (staff approval per device) are not landed. In REX's branch `WindowsActivationEvidence` (approved_by, qualification_aggregate_sha256) is replaced by `job_permission`.

## 4B. Never in the owner's way (dec 47770)

Measured 2026-12-22 on a quiet 8-CPU VM (4 cores, 8 threads; noise at most 0.1 pct), one full-core unit, 80 random blocks. Foreground on 1, 2 or 4 threads: at most 0.3 pct slower, at normal or idle priority. Foreground on all 8: 48 pct slower at normal priority, 33 pct (14 to 40) at idle priority. The bar is < 2 pct. So the unit does no harm while half of the processors are free, and idle priority does NOT save an owner who needs them all: only ending the unit does. An earlier run on a busy server (3, 21 and 24 pct) mostly measured that server. No real desktop PC has been measured. Required before the first real workload, on every platform:

1. IDLE PRIORITY. The unit runs in the lowest scheduling class the platform offers (Linux SCHED_IDLE, Windows idle priority class, Android and macOS background class), set before the program starts. If it cannot be set, the unit does not start.
2. YIELD. While a unit runs, the supervisor checks at least every 250 ms whether the owner is active: input or an unlocked, in-use screen where the platform tells us, and on every platform CPU use by OTHER programs above half of the processors (the largest load measured as harmless). The CPU time of the unit's WHOLE process tree (Linux process group or cgroup, Windows job object) is subtracted, both taken over the same monotonic interval: other = max(0, system busy - unit tree). Counting it would stop every unit on a small computer (the 3209 trial hit exactly this). CPU activity counts only when two checks in a row show it, about 500 ms, so clock rounding on a two-processor PC does not end a unit; owner input counts at once. Active means the unit is ended through the existing local veto.
3. END, NOT FREEZE. A yielded unit is killed and reaped, not suspended: a frozen one keeps its memory and its lease while its wall limit runs (2 s on Linux today; the Windows limit is open until REX measures a 1.0 s unit at idle priority under the CPU cap). The signed exit carries reason OWNER_ACTIVE. The Hub releases the bound lease IN THE SAME TRANSACTION in which it accepts that verified exit, so there is no second call to lose when a lid closes. The same holds for a verified OWNER_STOP exit. NODE_ERROR keeps the lease, or a broken node would take the same unit again and again. If the exit itself never arrives, the lease ends at its expiry; that offline case is bounded by the lease, not by 5 s. The node then waits until the computer is idle again.
4. SMALL UNITS. A yield loses the whole unit, so a program is cut into units that need no saved state. The unit's real CPU use is what the owner can feel; the reservation (4A.2) may be larger.

OWNER_ACTIVE is not OWNER_STOP: the owner did not switch the device off, and it takes work again by itself.

## 4C. How long it lasts (Founder 3544)
NP-LASTS: once on, always on, on every kind of Node. The person's yes ends only by the person or by a stop: Off or Stop, Remove, the sign-out of the Node, or a stop from the Hub. It has no date. What a day may use stays as it was agreed, and a new day opens by itself. A computer that was off or offline for months goes on when it is back, unless the Hub says that the key is over.
NP-KEY-END: a key's end is told by the Hub's fresh answer alone. The end written down at the pairing is kept, because it proves which record this is, and ends nothing: not the reading of the record, not a question, not a job. Refuses: an answer whose own end is over, a revoked or changed key, a record with another key. Files: `connect_adapter/src/node_enrollment.rs`, `device_authority.rs`, `personal_recovery.rs`, `windows_pairing.rs`, `windows_browser.rs`, `windows_host.rs`, `android_turn_wire.rs`, `platform/android/AndroidEnrollmentHost.kt`; aegis-os `integrations/node/src/linux_node_enrollment.rs`, `linux_node_connect.rs`, `stream_wake.mjs`.
NP-HUB-MOVES: at the Hub a Node's key has no end by a date (ATLAS, 2026-12-24: an end that moves with use still ends a phone that lay in a drawer for five weeks). It ends by the owner's Remove, by the account (closed, suspended, signed out of the Node), by a stop from the Hub, or by a change of key. A Node of before 2026-12-24 refuses a whole answer that names a later end than its pairing did. So the Hub's answer names the first end as long as that is not over, and only after it a later one: then no Node stops earlier than it does today, whichever half is in use first. The price: a stolen or forgotten key stays good until somebody takes it away. Against it: the key is bound to that computer's own key, and the owner's list shows each computer with "last seen" and one press to remove it; one not seen for 90 days stands first. It is shown, never switched off by itself. Built only after NP-KEY-END runs on our Nodes and the Founder's phone, and let in only when seen on staging: a Node of before works as today, a new one works past its first end, and one whose first end is long over comes back.
Seen: nothing of the last two on a machine yet; without them every Node stops 30 days after its pairing, the first ones about 2027-01-23.

## 5. Status and tray

One state model for every platform, reusing Android `NodeLiveStatus` states: Off, Waiting, Running, Paused, Blocked, plus Connected/Not connected. Windows notification-area icon, macOS menu-bar item, Linux StatusNotifier item (desktop) and `aegis-node status` (headless). Stop button locally = the same local veto. Phase: Linux tray after the browser pairing passes (not in 12-27).

## 6. Acceptance (measured, per platform)

- pair_duration_s (download finished -> "Connected"): median < 120, measured on a fresh account and device.
- typed_codes_count = 0, terminal_steps_count = 0 (desktop).
- hub_stop_latency_ms (owner click -> child reaped, measured from the Hub action timestamp and the signed exit): p95 < 5000; silence_stop_ms < 5000 with the network cut.
- revoke -> next claim refused: 100%.
- build_stop_latency_ms (policy commit -> child reaped on a RUNNING node): < 60000, also with the hint suppressed; RUNNING from a STOPPED or unknown build refused 100%.
- a stored PASS of build A never lets build B run; a lowered qualification age refuses an older record at the next RUNNING; a unit yielded just before the network drops is free again within 5 s of the accepted exit.
- one agent with 3 RUNNING nodes: stopping one leaves the other two running.
- beta2 status call with {} is unchanged after the Hub land (contract test).
- qualification negatives: other build, other host, processors changed, 4 reports, duplicate report, expired, FAIL, edited raw report -> never claims.
- foreground impact < 2 pct on a real desktop PC with 1 thread and half of the processors, 60+ pairs, with the no-unit control shown beside it; yield_latency_ms (all processors busy or owner input -> child reaped) < 1000; a unit never yields because of its own CPU use.
- Clock: every platform app records pair_started_at, pair_connected_at, pair_duration_s locally (no network, no PII) and shows them on its status screen (REX note 5).
- Known deviation: Windows installer is unsigned (Founder 3440: no code-signing purchase), so SmartScreen asks 'More info -> Run anyway' once: 1 extra click, 0 terminal steps, 0 typed codes. Per-user install, no admin, notification-area icon on NodeLiveStatus states (REX note 4).
- Negative: wrong state, replayed code, code older than 60 s, another owner's device key, a hint without STOPPED in status -> no stop.

## 7. Phases

1. 12-23: register this design (scopes pairing-linux, hub-stop, job-permission).
2. 12-24..12-27: Hub (QUEST): `aegisnode_linux` row, node-credential stream with n:/b: tags, deviceIntent extension, build policy + `job_permission`; Linux (FORGE): `node_setup connect`, stream holder + silence rule in the Linux supervisor; trial with measured numbers.
3. REX: Windows host on the same flow; Android beta package app-link row.
4. Later: tray items, macOS notarization, signed auto-update (2027-01-15).

## 8. Requirements of aegis-node (registered items)

PN-LOOP: Every platform app binds a loopback return on 127.0.0.1 with a free port (Android: verified app link), checks state, signs the exchange and stores both credentials atomically; no typed code and no terminal step on a desktop.
PN-CLOCK: pair_started_at, pair_connected_at and pair_duration_s are recorded locally on every platform and shown on its status screen; never sent.
HS-NODE: While RUNNING the node holds the node-credential stream, re-reads status on every hint and every 30 s, and sets its local veto on a stop request or on silence (4 s desktop, 4.5 s Android).
JP-RECORD: One shared module validates `aegis.node.qualification/v1` on every platform with the fields, limits, expiry and re-measure triggers of 4A.2; the host id never leaves the machine.
JP-CLAIM: A node claims only with fresh allowed permission for its own build AND a valid local PASS; every other state shows "Connected, not yet accepting jobs" with one reason.
JP-ASK: The node asks status with its own build hash, tolerates `job_permission` only then, and sends the optional qualification object in the capacity report.
FG-YIELD: Every Node program runs in the platform's idle scheduling class and is ended with reason OWNER_ACTIVE when the owner becomes active; the unit's own CPU use never counts as activity.

## Words on a device (Founder 4164–4168)

NP-WORDS: Lead with what connecting enables. Android and Windows offer this phone or PC to the Alliance. The Mac test build can only connect, so say so before sign-in. Describe the next action, what is shared, the limits, how to stop, and how to recover from errors. Keep the consent, removal and update warnings. Do not promise XP without an explicit eligible mission and a server check. Keep Licences readable and preserve attribution and terms. Apply the same meanings to Android translations. Leave protocols, stored values, commands and work unchanged.

Check first use, pairing, active and stopped copy, notifications, updates, errors and licence entry against the Android, Windows and Mac sources. Preserve format arguments and test expectations for behaviour. Source changes need new releases.

Files: `platform/android/app/src/main/res/values/strings.xml` `platform/android/app/src/main/res/values/messages.xml` `platform/android/app/src/main/res/values/details.xml` `platform/android/app/src/main/res/values/updates.xml` `platform/android/app/src/main/res/values-ko/strings.xml` `platform/android/app/src/main/res/values-ko/messages.xml` `platform/android/app/src/main/res/values-ko/details.xml` `platform/android/app/src/main/res/values-ko/updates.xml` `platform/android/app/src/main/res/values-hi/strings.xml` `platform/android/app/src/main/res/values-hi/messages.xml` `platform/android/app/src/main/res/values-hi/details.xml` `platform/android/app/src/main/res/values-hi/updates.xml` `platform/android/app/src/main/res/values-zh/strings.xml` `platform/android/app/src/main/res/values-zh/messages.xml` `platform/android/app/src/main/res/values-zh/details.xml` `platform/android/app/src/main/res/values-zh/updates.xml` `platform/macos/App/main.swift` `platform/macos/PairingModel.swift` `platform/macos/PairingCore.swift` `platform/macos/LoopbackListener.swift` `platform/windows/desktop/Desktop.cs` `platform/windows/desktop/Status.cs` `platform/windows/desktop/Node.cs` `platform/windows/desktop/ProtocolTests.cs` `platform/windows/desktop/Updates.cs` `platform/windows/desktop/UpdatesTests.cs` `platform/windows/installer/node.wxs`

## 9. Mac pairing origin and build check (2026-12-31, MAIL-0A5C1F15)

NP-ORIGIN. PairingCore.origin selects https://hub.aegishome.org in a people-facing release and https://staging.aegishome.org for debug and explicit test builds. The existing TEST-ONLY packager must select staging even with release optimizations. Authorization, issuer validation, proof and token exchange use this same value. Separate trial and public local storage from each other and the former host. Never migrate, erase or send old credentials. Signing and publication remain separate.

In the existing build checks compare app origins with the two current Hub addresses. Pin Android variants and reject other Windows package inputs. Rust proof and Android turn examples under cfg(test) are not application settings. Linux takes its origin from the separate OS package. In a connected build check, request only the two fixed /oauth/authorize URLs without fields, credentials or redirects. Expect HTTP 400 for missing fields. Fail on 404 or an unknown response. Keep offline checks offline. No scheduled probes. Check positive and wrong issuers in the Mac pairing suite. A route check does not prove a Mac completed consent.

Files: platform/macos/PairingCore.swift, platform/macos/PairingStore.swift, platform/macos/PairingTests/MacPairingTests.swift, platform/macos/package-app.sh, platform/build-native.sh, platform/windows/desktop/build.sh, .aegis/land_gcp.sh.

## PN-WORK • first Android COMPARE receipt, 2027-01-01 (MAIL-1A355CE6)

The signed claim covers one completed comparison block. A matching private Hub decision alone proves independent reproduction. No award, new key or R4 lease. Preserve the existing daily note, XP sample and allowance.

**Offer and submission.** In an authenticated Android node.work.note answer, proof.receipt_v=1 with mission.number offers the current day/start/units for this enrollment and program set. No offer means ordinary work only. From an offered day use the first completed local ProvenBlock with that assignment. Carry receipt alongside its ordinary blocks array. For recovery the same verb also accepts a payload containing only receipt, never replacing totals or adding XP blocks. Only accept new receipts for a matching block actually stored for this node and challenge. A missing block before close is retryable. The signed object is immutable. Transport request IDs stay fresh.

**Wire.** receipt contains exactly v=1, mission, programs, day, start, target, block, units, proof, issued_at_ms, signature_b64. Sign the following strings joined with one ASCII LF, no trailing LF or BOM, using the existing enrollment Ed25519 key. Signature is padded standard base64 of 64 bytes. id is lowercase SHA-256 hex of those same unsigned message bytes.

    aegis.node.compare.receipt.v1
    origin
    owner_id
    agent_id
    node_id
    key_generation
    mission
    programs
    day
    start
    target
    block
    units
    proof
    issued_at_ms

Origin is the exact configured HTTPS Hub origin without slash. Use active own_, agt_, nod_ IDs with 16 lowercase hex digits each, current generation, MSN- and six digits, program set hash, real UTC YYYY-MM-DD, start hash, one current COMPARE target, zero-based block 0..999, units 1..1000, NX-BLOCK digest, Unix milliseconds. Hashes are 64 lowercase hex. Numbers are JSON safe integers, unsigned canonical decimal. Hub rebuilds from authenticated enrollment, mission, assignment and stored block. Refuse mismatched fields, signature, expired or revoked identity, changed challenge, issue outside the day or in the future, or first arrival at/after NX-CHECK closesAt(day).

**Recovery.** Save one original privately and durably before sending. On loss retry that exact signed object under the same active binding. A committed match under current authorization returns the stored decision even after close, before first-arrival checks. Never resample, overwrite, recredit or accept another tuple. data.receipt={id,state} with PENDING, VERIFIED, WRONG or EXPIRED. Only an independent exact check changes PENDING to VERIFIED or WRONG. Capacity shortage stays pending until expiry. Absence, refusal, unsigned fallback and daily totals cannot verify. Keep pending through missing acknowledgements. Suppress further sends on matching acknowledgement. Keep the decision under authenticated owner device detail for the existing proof retention, include in export, erase on owner/device deletion. Clear local state at disconnect. Never log the body.

Test exact bytes, restart after loss before and after commit, duplicates, changed enrollment, revoked and expired credentials, two devices, a missed block, and unsigned fallback. No screen change. Hub owns ingestion, deduplication, checker, private readback, export and deletion under NW-NOTE and NX-CHECK.

Files: connect_adapter/src/native_ffi.rs, platform/fixed-worker/src/lib.rs, platform/include/aegis_node_native_v1.h, platform/android/node_proof_jni.c, platform/android/AndroidProofBridge.kt, platform/android/AndroidConnectEnrollment.kt, platform/android/AndroidEnrollmentVault.kt, platform/android/app/src/main/kotlin/aegis/node/platform/CompareState.kt, platform/android/app/src/main/kotlin/aegis/node/platform/CompareWork.kt, platform/android/app/src/main/kotlin/aegis/node/platform/CompareReceipt.kt, platform/android/app/src/test/kotlin/aegis/node/platform/CompareReceiptTest.kt.
