# Android background lifecycle — opt-in observation trial

Founder CMT-E9984E09 requires screen-off, Activity-independent operation and
recovery after lawful OS wake. Use the built-in JobScheduler, no external
dependency or perpetual foreground service. One persisted periodic job,
15 min minimum trial cadence, Android controls actual timing. Explicit local
user consent and numeric resource limits, default disabled. Pause commits
disabled before cancelling; no restart from Activity or boot broadcast.
RECEIVE_BOOT_COMPLETED is necessary for setPersisted(true), not a boot receiver
or direct boot key access. No internet, wake lock, alarm, exemption or
background execution of remote missions. Local diagnostic aggregate only.

This is the actual OS scheduling/observation path, not the completed resident
mission host. Once signed device proof, actual CPU evidence, authenticated
claim, local delegation and return path are integrated, reuse this one
lifecycle callback for bounded work/recovery instead of a second scheduler.
No auto-redeem or blind retry; stop signal and current policy must be checked
throughout execution. Worker package and CPU supervisor remain the candidate
from 8e57c538. Do not equate an observed battery/memory sample with available
CPU time or hard execution limits. Device 24h test must measure real screen-off
wake times, energy and work/return receipts separately; force-stop, Doze,
reboot and policy cancellation are mandatory negative cases.

References: https://developer.android.com/reference/android/app/job/JobScheduler
https://developer.android.com/reference/android/app/job/JobService
