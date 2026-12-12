# Android enrollment vault (inactive implementation)

Uses the existing AndroidExistingDeviceCrypto / NE9 Ed25519 protocol.
Android 13+ KeyStore provider support is checked by a real sign operation.
The explicit initialization marker and existing aliases are not removed
after failure; recovery never generates a replacement key. AES-GCM seals
one validated binding plus bearer in app-private noBackupFilesDir.
The vault is not yet wired to the existing Rust EnrollmentStore callback,
nor a live authenticated Connect flow. No Activity calls it. No credential
creation or permission expansion occurs in this change. Need exact-head
SDK test, real device key generation/verification, tamper/duplicate/crash
tests, owner-approved enrollment and fresh status, and execution fencing.
The file-lock/rename/fsync behavior is a candidate until device-tested.
Do not enable work on a sealed record alone.

Android CTS Ed25519 generator reference:
https://android.googlesource.com/platform/cts/+/0654dfb282ea2f11faa2b8784493e8cc89ed4285/tests/tests/keystore/src/android/keystore/cts/KeyPairGeneratorTest.java
Android KeyGenParameterSpec AES-GCM reference:
https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec

Device key read (CLO 2026-12-11, "-107 SIGNING_KEY"): measured call by call on the API 33, 34 and 35
google_apis x86_64 images. The Keystore makes the Ed25519 key, `getKey`, `getCertificate` and sign work.
`KeyStore.getEntry` throws for that key (PrivateKeyEntry: "private key algorithm does not match algorithm
of public key in end entity certificate"), and no installed provider can verify Ed25519 or make a software
Ed25519 key (NoSuchAlgorithmException). So AndroidExistingDeviceCrypto reads key and certificate separately,
and its local self-check uses the platform verifier where one exists and the deterministic repeat signature
only where none does. The Hub remains the verifier of every signature. The software fallback is unchanged
and works only where the platform has an Ed25519 provider. On-device check:
`diagnostics/DeviceKeyOnDeviceCheck.kt` (app_process, no APK, no secret).

## Enrollment refusal labels (-109 diagnostics)

A `-109 NATIVE_ENROLL` refusal now leaves closed labels in logcat (tag
`AegisEnrollDiag`), and changes nothing else: same checks, same verdict, no
retry, nothing sealed on refusal.

- `NATIVE_REFUSAL stage=<S> check=<C> code=<s>.<c>`: native hands the first
  refusing step to the host as op 23 (two bytes). Stages: REQUEST, DEVICE_KEY,
  BEFORE_DISPATCH, RESERVE, TRANSPORT, ENVELOPE_PARSE, ENVELOPE_FIELD,
  RESPONSE_WINDOW, ACCEPT, PUBLISH, PANIC. For ACCEPT the check names the
  `accept_fresh_enrollment` group (e.g. PARSE_UNKNOWN_FIELD, ISSUED_AT).
- `ENROLL_HTTP call=<n> status=<http> bytes=<len>`: app-level enroll calls by
  this transport (1 expected; a second Hub-side POST with call=1 is below the
  app) and the HTTP status.
- `ENROLL_ENVELOPE / ENROLL_DATA / ENROLL_DATA_NODE / ENROLL_DATA_RECORD`:
  known JSON key names per object (a fixed list in `EnrollWireShape.kt`;
  other key names are only counted as `unknown=N`, never printed), plus the
  envelope status and error code as closed
  labels: one of the fixed words in `EnrollWireShape.kt`, else OTHER (the
  response's own value is never printed). The scan never builds a string longer than 48 bytes,
  so the bearer is never copied into a String. Check:
  `diagnostics/EnrollWireShapeCheck.kt` (JVM, no APK).
