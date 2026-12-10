# CPU observation / execution authority — NE-13 proposed contract

Status: proposal and pure shared policy candidate only. Do not LAND or enable
production admission. Preserve the exact Windows gate 4c698a7e authorized by
ATLAS MAIL-DC2B4F01. This separate main-based patch exists because the native
write lane cannot fork a WIP ref. Integrate only after independent review and
exact-head test coordination; append this proposal to the Windows acceptance
document on the integrated branch.

## Existing defect
GetSystemTimes observation is valid for 1000 ms after sampling. The current
cpu_held_plan on Windows WIP uses the minimum of observation expiry and all
authorization deadlines as the whole worker deadline. Increasing sample TTL is
not a fix. A fresh sample is evidence of recent idle availability, not a
promise of future CPU or a live grant.

## Proposed boundaries
1. Preserve exact resource profile, owner consent, pinned worker, authenticated
   claim, local grant, durable hold/charge and replay checks. Before claim and
   again before first resume, verify current observations, required CPU and
   actual enforced capacity. The launch cutoff is min(observed expiry,
   enforced expiry, authority deadline, measured qualification expiry).
   A stale sample after claim must stop before resume and reconcile the
   original hold/lease; never retry blindly or mint capacity.
2. Once the same attempt is running, keep its finite reservation, cumulative
   Job user+kernel CPU guard, measured worst-case stop margin, memory and
   topology enforcement, local stop/power/thermal protection and exact process
   drain. Running cutoff is min(original authenticated lease, local grant,
   node/agent credential and status freshness, device window, independently
   measured qualification, any stricter approved bound). Never extend that
   original cutoff via a resource sample or a later refresh.
3. Monitor on the existing bounded Job polling path; no new periodic network
   traffic by default. Before authority freshness expires, stop/reconcile or
   use the already authorized fresh status mechanism if compatible. Unknown
   safety, revoked consent, clock regression, expired authority or failed
   containment stops immediately with existing uncertain-state fences.
   The new predicate is not a proof of successful monitoring or prior launch.
4. Only positive completed/reaped work can settle measured CPU; preserve
   stopped/uncertain debit and original receipt. Each new turn requires a new
   observation, new authorized lease and durable claim. No fake 1 us sample,
   idle credit refill, or arbitrary daily cap.
5. Existing Android/Mac/Linux callers retain their stricter deadline until
   each provider's qualification and monitoring integration is reviewed.
   Do not broaden existing Hub contract or enable Windows mutation before
   QUEST's compatible bounded CPU contract and independent T2.

## Tests
Pure policy: expired/unknown/insufficient sample, expired qualification,
   exclusive start cutoff, running cutoff independent of sample expiry,
   revocation/safety denial, no deadline extension or clock regression.
Integration: claim-to-resume sample expiry, stop before resume with preserved
   original hold; long running job past observation TTL but within exact
   grant/qualification; stop on revocation/expiry; two turns with measured
   settlement and no replay. The existing approved Windows gate uses fixture
   grants/receipts and is distinct from actual Hub admission.
