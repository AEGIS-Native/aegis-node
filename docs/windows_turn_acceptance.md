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
   approved runner: topology, CPU rate readback, worst observed observe+stop
   latency and conservative burst accounting, actual clock interval and
   expiry. A fixture number is NOT qualification. Unknown/exceeded fails.
   Under explicit approval only, run the ignored test
   qualified_fixed_worker_full_local_turn using the exact pinned Worker
   release and measured envelope. It exercises real Job containment and
   two sequential fixed workloads in one private ledger with actual Job CPU
   usage, power/idle observation, synthetic local/Hub grants and synthetic
   completion markers (no real credentials, Hub claim or submit). Reopens
   the same ledger between turns; checks exact measured debit and tombstones.
   This does NOT prove live idle admission: native idle observations expire
   after 1 s, so the real admission/lease timing contract remains a gate.
   Inputs: AEGIS_TRIAL_RATE_BP,
   AEGIS_TRIAL_PROCESSORS, AEGIS_TRIAL_OBSERVE_STOP_US,
   AEGIS_TRIAL_BURST_US, AEGIS_TRIAL_MEASURED_AT_MS,
   AEGIS_TRIAL_EXPIRES_AT_MS, AEGIS_TRIAL_RESERVED_CPU_US,
   AEGIS_TRIAL_TOTAL_CPU_US (explicit total >= twice per-turn reservation),
   AEGIS_TRIAL_MEMORY_BYTES, AEGIS_TRIAL_WORKER_DIR,
   AEGIS_TRIAL_WORKER_SHA256. Owner supplies values; no defaults.
4. AFTER Base Camp and QUEST's compatible Hub contract, independent
   provenance/security review and Founder approval: approved test-only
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
