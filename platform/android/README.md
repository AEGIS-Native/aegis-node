# Android first app host (inactive trial)
Decision ATLAS MAIL-575E53F8. Reuses the two existing Kotlin native
sources and ABI-matched Rust/JNI library; no second runtime or app account.
Only debug variant, explicitly unsigned. Trial app ID is isolated and not
the release identity. No network or background permissions. Activity loads
the library and displays actual local resource observations; enrollment
and work are disabled. Loading the library is not proof of signing or execution.

Toolchain candidate pinned: JDK 17, Gradle 8.9, AGP 8.7.3, Kotlin 2.2.21,
SDK 35, Build Tools 34.0.0, NDK 27.0.12077973 (REX to validate approved
checksummed cache and compatibility before build). References:
https://developer.android.com/build/releases/agp-8-7-0-release-notes
https://kotlinlang.org/docs/gradle-configure-project.html

Existing build-native.sh android generates ABI-matching Rust/JNI .so.
From approved runner with prefilled dependencies, use:
```
gradle --offline --no-daemon --max-workers=1 -p platform/android \
  -PaegisAbi=arm64-v8a -PaegisNativeDir=/absolute/reviewed/ndk/output \
  :app:testDebugUnitTest :app:assembleDebug
```
The official GCP lane must validate artifact SHA256, ABI, manifest,
test results and unsigned status, and dispose within existing budget.
Do not install this unsigned APK. A later authorized signer and real
device test are required. No actual mission, protected enrollment store,
signer provisioning, hard CPU/memory enforcement, restart or 24h proof
in this trial host. No release candidate until these are implemented and tested.
