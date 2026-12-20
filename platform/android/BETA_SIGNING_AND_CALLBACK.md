# Android External Beta (`org.aegishome.node.beta`) — Callback, Signing & Lifecycle

Branch baseline: `aegis-node` `main` `c7e3c7140ec9964b5a9f56d38bf0482ef52e5ef2` (`dec:45887` / `MAIL-811A6F82`).

## Variants
- **`trial`** (unchanged staging trial): `aegis.node.platform.trial`, callback `https://ai-agent-world-staging.tradefabric-ops.workers.dev/device/return`.
- **`beta`** (isolated external beta config): `org.aegishome.node.beta`, callback `https://hub.aegishome.org/device/return`.
- `release` build type remains disabled (`enable = false`) and `signingConfig = null` until an external beta signing key is approved. No trial keys are used for public distribution.

## Required External Beta Gates (before signing/distributing)
1. **Hub `assetlinks.json` registration (`aegis-hub`)**:
   - Currently `shared/device-clients.mjs:14` and `src/worker.mjs:1319` register only `aegis.node.platform.trial`.
   - Add `org.aegishome.node.beta` and its approved signing cert SHA-256 fingerprint to `app_links` so `https://hub.aegishome.org/.well-known/assetlinks.json` satisfies `android:autoVerify="true"`.
2. **External beta signing decision**:
   - Prior internal test signing key owner: **REX** (`MAIL-D924D5A3`, public fingerprint `47038c28e627efa4fe65abc29ae2b150c581b6a42da2ffebbea54666ccd557a6`, scoped strictly to internal test / `43668`).
   - Provision a separate external beta signing key via Founder approval (never reuse the internal trial key for external beta).
3. **Origin allowlist alignment**:
   - `ConnectCodeParser.kt:21` currently allows only `STAGING_ORIGIN` (`https://ai-agent-world-staging.tradefabric-ops.workers.dev`). Pairing against `https://hub.aegishome.org` requires a flavor-scoped origin config when the beta Hub endpoint is opened.

## Tester Lifecycle (Draft)
- **Install**: Sideload the signed `org.aegishome.node.beta` APK on Android 10+ (`minSdk=29`, `arm64-v8a`).
- **Pair**: Sign in on `https://hub.aegishome.org`, create a Node pairing code, and complete `/device/return`.
- **Stop / Revoke**: Stop the visible foreground service notification or revoke the Node in Command Center.
- **Uninstall**: Android Settings → Apps → AEGIS Node Beta → Uninstall (clears local app data and vault keys).
- **Report failures**: Capture app version label, closed error code shown on screen, and UTC timestamp (never share tokens or pairing codes).
