# AEGIS Node Windows — TEST ONLY

Source WIP. This package is unsigned, not an installer, not an authenticated
release and not a production runtime. Nothing is activated at login.

Use the existing locked adapter and fixed-worker builds on an explicitly
approved Windows runner. Fetch the reviewed locks before the offline build
using the existing runner procedure. Run package-trial.ps1 with the exact
approved HEAD, target and a new output directory; it does not run tests.
The archive also contains the exact reviewed standalone CPU qualifier, its
source and offline aggregation script. Packaging never executes a qualifier
or claims host qualification. The manifest records hashes, not trust.
Independently confirm the
source, executable and DLL/package provenance before any installation.
Signing requires Founder approval. Never bypass Windows security warnings.
The signed-provenance requirement remains the release rule; the narrow owner
trial exception below applies only to the explicitly approved TEST-ONLY build.

## Owner trial (unsigned, TEST-ONLY)

ATLAS decision windows-trial-signing (CMT-0A73B1E5, CMT-3881AFF8)
authorizes an unsigned internal trial on the explicitly consenting owner's
own Windows PC only. Before opening or extracting the ZIP, independently
compare its SHA256 with the exact approved receipt retained on private Drive;
then verify the manifest's source_head, target, all per-file hashes and
signed=false, execution_enabled=false, qualification_approved=false.
A mismatch or unknown provenance stops the trial. The manifest is not a
public signature or an execution grant. Only the owner may acknowledge the
normal SmartScreen prompt for those exact verified files once. If policy
blocks execution, stop; do not disable security or change any trust store.
No remote access, credential transfer, unattended install, public distribution
or LAND. This exception does not alter release signing requirements, the
protected local consent checks or any runtime gate. For this owner trial only,
apply the hash-verification exception to the signing steps in Actual-device
acceptance below. Keep all other acceptance requirements unchanged.
Execution of Hub work stays disabled until ATLAS explicitly names the host
and exact activated build; this package does not enable that execution.

## Integrated owner trial setup (source candidate)

After independent ZIP/manifest provenance verification, run the packaged
setup-owner-trial.ps1 once with the approved manifest SHA256, a NEW absolute
local workspace, selected owner/agent/label and explicit CPU microseconds,
memory bytes, expiry UTC epoch milliseconds and lease slots. The script
requires interactive owner confirmations, provisions a new protected NTFS
workspace without altering existing ACLs, copies and verifies the exact
package, generates the original slot once, and retains owner-config.json.
It reuses install-pair, the native consent dialog, the existing five-run
qualifier and trial-report. The raw evidence stays in the private evidence
directory. Hub receives only hashes through the existing capacity report;
unknown available capacity stays unknown. Staff independently reviews
the actual reports before writing the per-node approval. No automatic
retry, re-enrollment, reset, trust-store modification or work activation.
Failure preserves the partial installation. Do not run this against v2
or any prior partial workspace. The integrated source is not yet T2 tested.

The old explicit installer path remains for controlled recovery.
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
  The guarded first-submission caller exists in the integration source,
  but remains disabled and is not exposed by this read-only command.
- settle-return: same original lease argument. A positive authenticated
  historical receipt may be recorded once in the original private
  journal. Rechecks exact candidate and both original byte hashes after
  authentication; refuses conflicting/staged records. Retains the
  candidate, original charge and review state. Never submits or accepts.
- turn-preflight: specify one exact issue ID after the existing arguments.
  Reuse the common CPU contract validation with the sealed agent identity;
  read only, then report the blocked turn, exit 3. No remote claims,
  execution, submissions or capability advertisements.

- consent-init: use the original installation arguments plus explicit CPU
  ceiling and expiry-ms. No policy-directory argument. A default-Cancel native
  dialog precedes fresh sealed identity/status and the original locked
  allocation check. The fixed receipt-root owner-consent-v1 directory has
  a slot/owner/agent identity record and serialized append-only generation
  selector. Store exactly one immutable DPAPI-protected first generation.
- consent-stop: separate command, only original receipt-dir, slot-tag-hex,
  owner-id and agent-id. No Worker image, installation guard, ledger or
  network required. Under the selector lock mark the current generation
  permanently stopped without acquiring its running vault lock. Unknown
  or missing policy denies work; failed stop reports unverified (close the
  active owner host and reconcile). Existing history is never deleted.
- consent-reauthorize: original installation arguments plus explicit CPU
  ceiling and expiry. Requires explicit confirmation, fresh exact identity,
  original terminal ledger held locked through publication, a verified
  stopped prior generation and its released exclusive vault lock. Preserve
  all generations and stop markers. A partial newest generation never
  falls back to an older policy. No caller-selected path, automatic restart
  or live execution CLI. FIRST_WINDOWS_MUTATION_ENABLED remains false.
  The protected NTFS/DPAPI threat model excludes malicious same-user
  administration and external rollback; no hardware attestation claimed.

## Actual-device acceptance (not automatic)
The existing Hub CPU contract is approved for reuse; the integration source
received ATLAS T2 PASS at a3cf4d63 (MAIL-20D77FC2). That verdict is source-only.
This package path remains unsigned and inactive. No installation, LAND or
first live mutation is authorized by the package, manifest or source verdict.

1. Owner and REX identify one actual Windows host and architecture; obtain
   explicit approval for the exact test package, signing and local execution.
   Keep the original key, receipt and ledger; no reset to pass a test.
2. On that host verify signed provenance and exact file hashes. Run the
   qualifier directly from a non-job process under explicit owner approval.
   Capture at least five independent JSON stdout reports, retaining each
   stderr log. Each report includes its own embedded source SHA256,
   actual executable SHA256 and pseudonymous MachineGuid-derived host id.
   Aggregate with -Report, -ToolSource, -ExpectedToolSha256, -ToolBinary
   and -ExpectedBinarySha256 from the independently verified exact package
   (after any signing). Mixed host, source or binary identity is denied.
   The host hash correlates reports; it is not independent device
   attestation. Owner and REX still verify the same actual machine and
   tool provenance. Never transfer another host's measurements or retrofit
   identities onto legacy reports. The aggregator output is not a grant.
   Use an LF checkout; package-trial checks source bytes against the exact
   Git blob and refuses CRLF/filter changes before compiling the qualifier.
3. Use existing install-check and, only for an explicitly confirmed new
   installation, install-pair; otherwise status and original reconciliation.
   Verify actual browser consent, return/focus, exact node/agent binding and
   sealed status after reopen. No first mutation during pairing.
4. Before any first mutation: independently verify actual protected local
   consent/stop source and host qualification; select an existing authorized
   exact fixed-workload mission with sufficient reservation under that host's
   measured envelope, and obtain ATLAS explicit GO naming the host and exact
   activated build. Do not mint or resize a mission simply to pass the gate.
5. After GO only: capture one original claim, actual Job CPU, exact submission
   receipt and durable local settlement; repeat using a distinct authorized
   mission and fresh sample. Stop and reconcile on unknown outcome. Preserve
   independent review; submission is not acceptance or XP.

No auto-start, unattended background service or activation is installed.
FIRST_WINDOWS_MUTATION_ENABLED remains false in this package candidate.
