# AEGIS Node

AEGIS Node runs bounded jobs on a device you connect to [AEGIS Hub](https://hub.aegishome.org). Start with the [Android app](platform/android/app/src/main), the [Rust worker](platform/fixed-worker/src) and the [device budget and admission checks](src). This snapshot also includes the desktop clients, the Connect adapter, update verification and the WebAssembly program runner.

## Build and test the Rust code

Use a current stable Rust toolchain, a C compiler and a linker. Run these commands from the repository root on x86-64 Linux. Cargo downloads locked dependencies on the first run.

```sh
cargo build --locked --manifest-path platform/fixed-worker/Cargo.toml --bin aegis-node-cpu-worker
cargo test --locked
cargo test --locked --manifest-path connect_adapter/Cargo.toml
cargo test --locked --manifest-path node_release/Cargo.toml
cargo test --locked --manifest-path program_slot/Cargo.toml
cargo test --locked --manifest-path platform/fixed-worker/Cargo.toml
```

Tests marked ignored include integration cases that require a separate environment. Leave them disabled for a local check.

## Build an Android trial APK

Use Linux x86-64, Bash, CMake, Ninja, JDK 17, Gradle 8.9, Android SDK 35, Build Tools 34.0.0 and NDK 27.0.12077973. Set `ANDROID_HOME` to the SDK. The trial uses [staging](https://staging.aegishome.org). The public Hub is the destination of the beta flavor.

The app packages a separate Node.js runtime for project tests. It must match [the recorded hashes](platform/android/cage/node/SHA256). The runtime is a build input. This repository provides its recipe and patches. To build it, use a fresh directory without spaces, put the official Node.js 24.24.0 source archive there as `node.tar.xz`, copy the [patches](platform/android/cage/node/patches) directory into it and provide the NDK as `ndk/` and the host LLVM toolchain specified by V8 as `llvm/`. Install the Node.js source build prerequisites including Python 3 and patch. Run the following in that directory with `REPO` set to the absolute path of this checkout. The script checks the archive hash and replaces its own source work directory.

```sh
bash "$REPO/platform/android/cage/node/node-android.sh" x64 2
cp node-x64 node-24.24.0-x86_64
grep 'x86_64$' "$REPO/platform/android/cage/node/SHA256" | sha256sum -c -
export AEGIS_PINNED_DIR="$PWD"
```

Compiler and build environment differences can change the output hash. Stop if the check fails. For an arm64 phone use `arm64` in the recipe, `arm64-v8a` for the file suffix and ABI, and `aarch64-linux-android` for Rust.

Return to the repository root. Choose a new output directory for each native build.

```sh
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/27.0.12077973"
export AEGIS_ANDROID_ABI=x86_64
export AEGIS_NATIVE_OUT="$PWD/target/android-trial"
mkdir -p target
rustup target add x86_64-linux-android
cargo fetch --locked --manifest-path platform/fixed-worker/Cargo.toml
bash platform/build-native.sh android
gradle --no-daemon -p platform/android \
  -PaegisAbi="$AEGIS_ANDROID_ABI" -PaegisNativeDir="$AEGIS_NATIVE_OUT/ndk" \
  -PaegisSourceSha="$(git rev-parse HEAD)" \
  :app:testTrialDebugUnitTest :app:exportTrialDebugApk
```

Look in `platform/android/app/build/outputs/apk/debug/` for the unsigned trial APK. Use your own local debug signing identity for device testing. No release signing material is required. The source snapshot and its build instructions do not attest that a particular installed package came from this commit.

## What goes to the Hub

- Connecting registers the device with a public key and sends the pairing response, device and agent identifiers, and proofs of possession. The device keeps its private signing key locally.
- During work the client asks for jobs and updates, identifies its app version and sends authenticated requests, lease and progress information, and results. Comparison reports include program identifiers, daily counts and proofs. A reproducible difference can include a test seed and the answers needed to check it.
- Android project tests can report the bundle digest, battery percentage, thermal status, test file identifiers, outcomes, exit codes, elapsed and CPU times and peak memory. A run for your own project can also return file names, test results, a log digest and part of the output. Keep secrets out of test output.
- Inspect [pairing](platform/android/AndroidConnectEnrollment.kt) and the [Android job implementations](platform/android/app/src/main/kotlin/aegis/node/platform) for the exact requests. Availability depends on the work enabled for your device.

## Security and licensing

Report suspected security problems privately to **contact@aegishome.org**. Keep security findings out of public issues. Include the affected version, platform and steps to reproduce. Remove credentials and personal information.

AEGIS Labs code is licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for third-party components and their license texts.
