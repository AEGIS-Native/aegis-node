# Android device acceptance — NE3/NE4/NE9
Status: pending; this document is a test protocol, not a test result or authority.

Use the existing exact-head GCP Android evidence (APK SHA256, source SHA,
JUnit, packaged native ABI, ELF interpreter/entry, extraction configuration,
permissions, unsigned status, disposal). No repeat of completed gate.
The GCP Android lane is build-only; no device or emulator is supplied.

Gate 1: REX/ATLAS verify exact head and owner LAND; retain the unsigned
artifact. Only after explicit Founder authorization, sign a separate trial
artifact using a dedicated test-only signer and approved isolated trial app
identity. No release signer or personal key export. Record source SHA,
unsigned SHA, signed SHA and signer certificate SHA256. Verify the signed
artifact with existing package-native.sh verification where compatible,
or approved SDK apksigner/apkanalyzer. Never install an unsigned artifact.

Gate 2: approved physical ARM64 Android device, API >=29 for observation
and >=33 plus actual AndroidKeyStore Ed25519 support for enrollment.
Use owner-approved local ADB or manual installation; no cloud account,
new paid hardware, remote debugging, credential transfer or device reset
is assumed. If no approved physical device is available, report BLOCKED.
An emulator can screen lifecycle behavior but cannot prove real battery,
OEM Doze behavior or device Keystore support. Do not expand the GCP lane
to a paid device farm without separate approval.

Gate 3: existing 8edcdf9c candidate scope is inactive diagnostic only.
After approved installation, verify package identity/ABI, resource sample,
explicit opt-in and pause; screen off, exit Activity, lawful OS wake,
reboot persistence, low battery/thermal/memory refusal, force-stop respected.
Compare actual observation count/time before and after; do not force
JobScheduler or disable Doze to manufacture a sustained result. Capture
only app-specific test observations and aggregate CPU/battery, no device
serial, account data, screenshots of secrets, full system logs or raw keys.
Run 24h screen-off/background observation with actual wake intervals and
measured battery change; missing wakes are evidence, not auto PASS.

Gate 4: separate activation candidate after authorized integration of
existing Connect, enrollment, local consent, typed CPU_TIME_US_V1 hold,
worker execution and return. Test one registered mission from selection
through exact hold, claim, actual bounded process execution and wait/reap,
positive measured CPU within reservation, memory and wall-time limits,
candidate persistence, submit, independent review and owner acceptance.
Use approved test-only identity, origin and credentials, no production
mutation. Verify key/credential revocation, pause mid-run, process loss,
network interruption and reboot; no replay, charge refund or duplicate
submission. Never mark this gate complete on the diagnostic APK.
Uncertain process state remains charged and requires exact reconciliation.

Report by gate with source/artifact hashes, device class/API/ABI (not
serial), time window, actual observations, PASS/FAIL/BLOCKED, stop/reap
and recovery receipts. No default activation, signing or spending
authority follows from this protocol.
