# aegis-node change history

## Android 0.1.16 (candidate, Founder 4333–4334)

[PN-LOG](docs/design/android-node-app-ux-v1.md) keeps the recent log on the running page whenever one whole row fits above the controls. Read older lines without jumping on updates and open the Start guide from Details. Version code 16. [Draft update notice](docs/releases/android-0.1.16.md).
The trial walk supports one named 0.1.16 case per batch and offline verification of all nine batches before reporting success.


## Android 0.1.15 (candidate, Founder 4325–4327)

[PN-DAY](docs/design/node-pairing-shared-v1.md) shows the Hub’s sampled day check in Details in four languages. The day covers the owner’s Nodes. Uses the existing work reply without a new request.

## Automatic phone jobs (candidate, Founder 3969–3975)

Android refreshes the job list, runs new finite work first, retires COMPARE when codes arrive and reports checked code candidates through the existing Node identity. See [the phone loop](docs/design/node-compare-v1.md#11-automatic-pickup-founder-39693975-supersedes-the-order-in-section-1). The untouched-device walk is pending.

## Foundry reports on the common pool (runner 0.4.0, candidate)

The runner accepts `foundry-test/1` for a Solidity diff and counts the completed tests from Forge JSON. It uses the image’s pinned Forge and solc inside the existing offline cage. If the base enables FFI, the runner mounts a read-only configuration for the test and checks that only FFI changed. A diff that adds or changes project settings is refused. The starter, machine image and Hub must support this kind before use. See RP-FOUNDRY in docs/design/node-pool-s1-v1.md.

## The common pool runs a project the way its makers test it

A second kind, `node-project/1`: the project's own `npm test` from the base commit, after its own `prepare` and `build`, with the parts of its `package-lock.json`. The runner fetches each part from npm's registry and compares its SHA-512; npm lays them out inside the cage, without a network and without their scripts. A change can not turn its own judge off: `scripts` and `.npmrc` go back to the base. See docs/design/node-pool-project-v1.md.

A repository is taken as its makers wrote it: every printable name, long ones too, and links that stay inside. Our own rule had shut out seven of twenty real projects for nothing.

## The common pool takes long work (Founder 3549)

The project's own work has 30 minutes instead of 2, 2 GB of memory, 256 processes and 4 GB of disk; an archive may have 100 MB and 1 GB unpacked. Our own steps keep 2 minutes. While the project works, `live.log` beside the record holds the cleaned end of its log, new every 20 seconds. All of the log is kept until its tests are counted, no longer only the last 1 MB.

A download that stalls is given up after 12 seconds and asked again from the beginning; the run that took 78 seconds had waited before its tests. The runner says on stderr how long each of its steps took.

## A runner for the common pool (node-pool-s1)

One program for a fresh Linux machine: it takes the text an AI handed in, lays its diff over the mission's repository and runs the project's own tests in a cage without a network. Before every run it tries to get out of its own cage and does not start when it can. See docs/design/node-pool-s1-v1.md and platform/pool-runner/tests/hostile.rs.

## Android: the phone says what it can do, and shows it first (MAIL-5D98FFC6)

The phone no longer answers missions with a fixed calculation: that was no answer to anybody. After an install or an update it computes one unit of a real program (S1, ML-KEM) in the program slot, inside the app's own child and limits, and compares the answer with the known one. Only then it says that it can help. No mission can use a phone yet, and the screen says so. A claim that an older version still holds is left to its lease.

Once started it stays on: after a restart of the phone and after an update the app goes on by itself, until its owner taps Stop or switches that off (Founder 3544).

What the cage can not read or start is a fault of the machine and is said as one: with a caller that keeps new files to itself a good diff was called one that does not fit.

## Android: three steps and an app that tells the truth (48441, POST-9F79E0B5)

Connect, Settings, Running with the breathing shield; every sentence in English and Korean. RUNNING is a job, not a check. New settings are used at once. The cable counts as the charger. The node can start again after a restart, by the owner's choice. The trial app talks to staging.aegishome.org. See docs/design/android-node-app-ux-v1.md and platform/android/BACKGROUND.md.

## Linux reaper evidence (46730)

Share the existing worker with the opt-in host. Bind measured exit to the original attempt and ordered start. See platform/fixed-worker/README.md.

## Linux claim preflight (46682, 46706)

Require exact private demand before reservation. Check NE9 identity formats against the updated Hub consumer fixture. No new transport or permission.

## Linux Connect request and exit checks (46706)

Check the pinned demand, measured exit and original observation on recovery. Preserve legacy rejection and exercise delayed exit against the next start. See docs/core.md.

## Private Linux offline check (46707)

Expose opt-in A/B checks in the existing worker with the same supervisor and durable stop. Extend Connect request comparisons for 46706. No remote activation.

## Private Linux owner control (46682, 46706)

Persist local stop, check pressure and preserve the original device lock and CPU ledger. Share child wait and reap with the isolated inventory exercise. Reject delayed exit from an earlier lease. See docs/core.md and platform/fixed-worker/README.md.

## Private Linux inventory (46683–46684)

Extend the existing fixed CPU worker with an in-memory operation for two pinned package inventories. Preserve the zero benchmark and require the existing Linux system zlib for this target. See platform/fixed-worker/README.md.

## Private Linux claim controls (46682, 46687)

Reuse the durable CPU hold and verified Connect session. Distinguish request and provider authority, definitive refusal and uncertain recovery. See docs/core.md. No installed claimant or new transport.

## 2026-12-18 · Native source `c7e3c7140ec9`

Preserve the fence for uncertain runs, enforce private state and limit reads to the active lease.
