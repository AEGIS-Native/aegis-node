# Personal platform host primitives (NE4/NE9, inactive candidate)

Use the existing Rust Core, Connect DeviceCrypto, EnrollmentStore,
DeviceConsentSource, CpuTimeDevice and authenticated Hub protocol.
No alternative credential or resource ledger. This candidate supplies native
primitives, not a runnable mobile app, Rust FFI bridge, enrollment store,
worker containment proof or operating system scheduler.

* macOS 12+: CryptoKit Curve25519.Signing (Ed25519), an explicitly initialized
  device-only Data Protection Keychain item; existing-key signing refuses an
  absent key. The signed app must have the correct Keychain entitlement. This
  is software key material protected by Keychain, NOT a Secure Enclave key.
  ProcessInfo supplies real thermal and low-power state. Power-source/battery
  and available memory observations still need an actual host reader.
* Android API 29+: read PowerManager thermal and power saver, BatteryManager
  charge/capacity, ActivityManager memory state once on demand. API 33+ has
  standard Ed25519 support but AndroidKeyStore provider support must be proven
  on the actual device. Existing-key-only signer fails closed when unsupported.
  No implicit ECDSA substitution or export of a private key. A separately
  reviewed compatible protected-key solution is needed on unsupported devices.

Official API references:
- https://developer.apple.com/documentation/cryptokit/storing-cryptokit-keys-in-the-keychain
- https://developer.apple.com/documentation/cryptokit/curve25519
- https://developer.android.com/reference/java/security/Signature
- https://developer.android.com/reference/android/os/PowerManager
- https://developer.android.com/reference/android/os/BatteryManager

The owner supplies thresholds and all lifecycle/foreground/stop evidence.
These power and thermal observations may only narrow the existing consent
path; cannot authorize work, provide same-unit idle CPU capacity or prove
hard cumulative CPU enforcement. No background timer or automatic service.
Do not use before actual signed app/SDK build, native test device verification,
shared binding/receipt integration, protected enrollment persistence,
cancellation/reap and enforced same-unit resource proof. No platform
activation until Linux closure/owner release gates.

## Build and install boundary

The macOS SwiftPM manifest compiles only the existing native library on a
supported Mac. Build with the local approved Xcode/Swift toolchain:
`swift build --package-path platform/macos`. This is not an app bundle,
signed installer, or entitlement proof. The Android Kotlin file must be
compiled against an actual Android SDK (API 33 or newer for the existing-key
signer); integrate it into the owner-reviewed app module rather than
introducing a second application identity or unpinned Gradle toolchain.

The Rust `NativeDeviceCrypto` wrapper reuses the existing DeviceCrypto proof
construction, validates lengths/platform and pins the existing public key.
It is a typed in-process binding contract, not yet Swift C ABI or Android JNI.
Platform glue must implement NativeKeyOps without exporting private keys and
serialize signing with key rotation. Synthetic tests cannot prove Keychain
or Keystore support. Do not produce or install a runnable package until
actual SDK build, signing/entitlements, binding, enrollment persistence,
resource enforcement, restart and independent review pass.
