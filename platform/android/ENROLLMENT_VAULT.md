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
