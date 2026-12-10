# Windows source integration acceptance — OPS-004

Status: SOURCE WIP, NOT RUN. No Windows runner use, install, signing,
LAND, capability advertisement, live claim, submission or production
activation without the existing Founder/ATLAS gates.

Reuse existing owner Windows lane and Linux `.aegis/land_gcp.sh`.
Do not re-run the already landed ae2115e3 baseline independently.
Select the exact latest WIP SHA; confirm three locked Cargo graphs and
owner-pinned dalek/sha2 closure before the approved offline build.

## One approved candidate, staged evidence

1. Existing Linux root + adapter locked suite (regression of extracted
   shared validators, journal bytes and existing Mac/Android/Unix paths).
2. Existing Windows runner: root + adapter locked suite; fixed-worker
   release build, no signing or installation. Check no new dependency
   closure, target architecture, executable digest, exact command logs.
   New ordinary offline regression fixed_turn_journal_preserves_measured_debit_and_receipt
   covers synthetic completion, denied grant, original spool/key, single
   send intent, restart, exact receipt readback and conflict denial.
3. Real Windows CPU qualification separately measured by REX on the
   actual unnested Windows host: topology, rate readback, worst observed
   observe+stop including poll period and conservative burst accounting,
   actual clock interval and expiry. ATLAS MAIL-6F5A925B requires N >= 5
   independent measurements; use twice the worst observed envelope and
   burst, not one quiet run. Record all samples, host/topology and exact
   tool digest. Directly execute the built test exe from a non-job process,
   NOT cargo test (its enclosing Job correctly denies qualification).
   Rate cap is pacing, not cumulative accounting. Guard uses conservative
   stop margin; observed used > reserved must reject the result and retain
   full debit, never record excess as admitted usage. No claim of absolute
   OS scheduling/termination guarantees beyond measured evidence.
   A fixture number is NOT qualification. Unknown/exceeded fails.
   REX MAIL-9FA8BD91 reports a199be3a passed two actual Jobs on a GCP VM
   (171875 and 125000 cpu-us). Exact original qualify_cpu v2 source and
   receipt are preserved from 5d5c619f (tool blob c8401b81, receipt blob
   92cc835d); original binary/raw logs stay in that REX native ref.
   The passing gate used the quiet job8 envelope, not the final worst-of
   five envelope. At four processors the latter is observe+stop 495274 us
   and burst 1093750 us, giving a 3074846 us stop margin and minimum
   reservation 4074846 us under current stop_at. The existing 2000000 us
   phone mission cannot qualify on that envelope. Do not weaken the bound
   or reuse VM qualification for a different device. The offline
   platform/windows/aggregate-qualification.ps1 tool emits worst-of >=5
   x2 evidence, refuses duplicate or incompatible reports, and never
   marks its output approved. Actual same-host/tool provenance, expiry
   and independent qualification approval remain required.
   Under explicit approval only, run the ignored test
   qualified_fixed_worker_full_local_turn using the exact pinned Worker
   release and measured envelope. It exercises real Job containment and
   two sequential fixed workloads in one private ledger with actual Job CPU
   usage, power/idle observation, synthetic local/Hub grants and synthetic
   completion markers (no real credentials, Hub claim or submit). Reopens
   the same ledger between turns; checks exact measured debit and tombstones.
   Approved launch/runtime split (ATLAS MAIL-58EC9F14): fixture admission
   samples expire after 1 s, matching the native observation TTL. The held
   plan validates samples before durable admission; recheck before process
   creation and first resume. Expiry before resume stops and retains debit.
   Once resumed, original lease/grant/status/credential/device/qualification
   deadlines bound the same invocation, with existing Job monitor, power,
   CPU/memory and clock checks. No sample TTL inflation or new network cadence.
   Pure CpuExecutionWindow regressions cover start expiry, running expiry,
   unknown/insufficient evidence, safety denial and no deadline extension.
   This is still a fixture grant/receipt gate, not live Hub admission or
   independently measured qualification. No production mutation enabled.
   Inputs: AEGIS_TRIAL_RATE_BP,
   AEGIS_TRIAL_PROCESSORS, AEGIS_TRIAL_OBSERVE_STOP_US,
   AEGIS_TRIAL_BURST_US, AEGIS_TRIAL_MEASURED_AT_MS,
   AEGIS_TRIAL_EXPIRES_AT_MS, AEGIS_TRIAL_RESERVED_CPU_US,
   AEGIS_TRIAL_TOTAL_CPU_US (explicit total >= twice per-turn reservation),
   AEGIS_TRIAL_MEMORY_BYTES, AEGIS_TRIAL_WORKER_DIR,
   AEGIS_TRIAL_WORKER_SHA256. Owner supplies values; no defaults.
4. Existing Hub CPU contract reuse approved by ATLAS MAIL-F1D61C0C.
   Source candidate connects original sealed credential, current owner
   consent, exact fixed-workload selection, durable hold before lease.claim,
   fresh CURRENT_LEASE and observation, actual Job and measured settlement,
   durable send intent before review.submit, exact historical receipt before
   local completion marker. FIRST_WINDOWS_MUTATION_ENABLED remains false;
   no live call, CLI or automatic loop. Require independent exact-head T2,
   verified workload criteria, host qualification, protected installer
   consent/stop source, signed provenance/security and explicit activation.
   Under Founder approval: approved test-only
   package; real browser consent, cancel before exchange, return/focus,
   protected receipt reopen and exact node+agent status. Confirm TLS
   negotiation and fail closed on wrong key/expired status. Verify explicit
   renew-allocation confirmation, expired prior period, preserved archive,
   credential expiry, cancellation and unresolved-claim denial. Actual
   mission mutation and bounded CPU capability require additional
   source wiring and explicit authorization; historical read/settle
   commands never grant it. No synthetic result may become real credit.
5. REX owner + independent T2, exact SHA and logs; ATLAS decision before
   LAND. Founder device validation is distinct from owner runner evidence.

Report root/adapter/fixed-worker counts and actual named gates; preserve
all original receipts and charges. A successful fixture is not an actual
Hub turn, package signature, install, or production resource capability.
