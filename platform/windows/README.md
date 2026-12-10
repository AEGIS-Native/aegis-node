# AEGIS Node Windows — TEST ONLY

Source WIP. This package is unsigned, not an installer, not an authenticated
release and not a production runtime. Nothing is activated at login.

Use the existing locked adapter and fixed-worker builds on an explicitly
approved Windows runner. Fetch the reviewed locks before the offline build
using the existing runner procedure. Run package-trial.ps1 with the exact
approved HEAD, target and a new output directory; it does not run tests.
The archive manifest records hashes, not trust. Independently confirm the
source, executable and DLL/package provenance before any installation.
Signing requires Founder approval. Never bypass Windows security warnings.

The owner installer must provide four distinct, absolute private NTFS
directories (key, receipt, original CPU ledger, worker), the existing
protected device slot identifier, independently authenticated worker release
SHA256, and the selected owner and agent IDs. Do not use mission-supplied
configuration. Explicit install-pair uses the existing DeviceKeyVault initializer on
empty owner-private data roots and a pinned Worker package, then pairs
through the browser and creates the original CPU ledger once after fresh
authenticated status and a separately owner-selected allocation.
It consumes its install ticket even on failure and refuses nonempty roots.
It is not exposed as an automatic repair or a retry command. The host
never creates a new identity or ledger on an open failure.

Host commands (explicit owner actions):
- install-check: checks the four existing private NTFS roots by physical
  directory identity and pins the supplied Worker digest. No provisioning,
  signed provenance proof, or network call.
- resume-pair: same allocation arguments as install-pair; only the existing
  validated device with empty receipt and ledger roots is eligible. Confirm
  independently that no previous exchange occurred and nothing was deleted.
  Reuses the key; no automatic retry. Receipt-present/ledger-missing or
  interrupted exchange requires reconciliation, never a new ledger.
- install-pair: after the normal arguments supply cpu-us, expiry-ms and
  max-leases. Confirm the explicit fresh install. Uses the original DPAPI
  key initializer, pairing and CPU ledger create-new path. Existing records
  deny the operation. A partial installation is preserved, not retried.
- pair: opens the system browser, uses the existing DPAPI signer, accepts the
  validated loopback return, restores the own window when permitted and saves
  the validated dual receipt. Close the window to cancel before exchange;
  after exchange begins preserve the durable outcome. Do not retry
  uncertain exchanges.
- renew-allocation: after the normal arguments supply cpu-us, expiry-ms and
  max-leases. Explicit confirmation of the exact new local allocation, fresh
  sealed node/agent status, original locked ledger and exact terminal receipts
  are required. No overlapping period, missing ledger, credential expiry or
  unresolved attempt is accepted. Preserves old snapshots and all history.
  Local renewal is not a worker grant; no worker starts.
- status: fresh authenticated node status, original ledger inspection and
  pinned Worker hash verification. Prints only diagnostic state.
- recover-claim: historical claim receipt for the original locked CPU hold.
  No join or refund, UNKNOWN and positive results retain the hold.
- recover-return: supply the original lease ID after the normal arguments.
  Uses only an exact existing candidate and its private original spool/send
  intent, validates original hashes and sealed identity, then reads review.get.
  No intent means UNKNOWN; incomplete or different records fail closed.
  No spool creation, submit, credit, settlement or capability advertisement.
  The shared Windows spool and send-intent writer is fixture-gated;
  no production first-submission caller exists yet.
- settle-return: same original lease argument. A positive authenticated
  historical receipt may be recorded once in the original private
  journal. Rechecks exact candidate and both original byte hashes after
  authentication; refuses conflicting/staged records. Retains the
  candidate, original charge and review state. Never submits or accepts.
- turn-preflight: specify one exact issue ID after the existing arguments.
  Reuse the common CPU contract validation with the sealed agent identity;
  read only, then report the blocked turn, exit 3. No remote claims,
  execution, submissions or capability advertisements.

No Windows tests, build, install or LAND have been performed by this
source change. The approved bounded combined CPU semantics are disabled
until Hub support, measured qualification, independent review, signed
provenance and fresh local authority are established. No auto-start or
unattended background service is installed.
