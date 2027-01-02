# Android Node App UX Flow v1 (dec:48441 / dec:48428)

- **Author**: ARGON (Design)
- **Implementation**: REX (Android UI & state wiring) + NEO (human copy & string pass)
- **Governing Decisions**: `dec:48441` (Founder 3490), `dec:48428` (Founder 3487), `dec:48049` (explicit unchecked consent), Decision 29300 (one-flow browser pairing)
- **Lenses**: V1 (Human-first clarity), V4 (Honest boundaries)
- **Technical Constraint**: Pure Android Framework SDK (`platform/android/app/build.gradle.kts` has zero third-party UI dependencies; all views use standard Android Views, `GradientDrawable`, `Canvas`/`Path`, and `ValueAnimator`).

---

## 1. Core Architectural Shift: From 3-Card Developer Form to a 3-Step App Flow

The current `TrialActivity.kt` renders a single vertical scroll of three developer cards in reverse order (`Status` -> `Background limits` -> `Connect to AEGIS Hub`). On first launch, the required pairing action sits at the bottom of the scroll.

**New App State Machine (3 Guided Steps + Returning User Direct Entry):**

| App State | Entry Condition | Screen Shown |
| :--- | :--- | :--- |
| **Step 1: Connect** | Not yet enrolled (`!isPaired`) | Full-focus onboarding screen: AEGIS Shield emblem, 1-sentence value/boundary note, primary `Connect to AEGIS Hub` CTA, folded manual code fallback |
| **Step 2: Settings** | Enrolled (`isPaired`), no saved limits and first-time setup not confirmed, OR owner tapped `Settings` from Step 3 | Guided limits screen with **RECOMMENDED** presets pre-selected (editable), clear consent boundary note, primary `Save & Continue` / `Start Node` CTA |
| **Step 3: Running** | Enrolled (`isPaired`) and setup confirmed (default screen on every subsequent launch) | App-grade main screen: Top human status line -> Center **AEGIS Shield Pulse Stage** -> Contribution pill + Hub link -> **Live Terminal Status** -> Pinned **Start / Stop** bar (never covering animation) -> Folded **Details** accordion |

Returning users land directly on **Step 3 (Running)** and can reach Step 2 (`Settings`) or Step 1 (`Connection`) from compact header/bar actions without losing enrollment state.

---

## 2. Step-by-Step Screen Specification

### Global Top Bar (All Steps, 44dp min-height)
- Background: `#1D2644` (matching AEGIS Hub mobile `.topline`).
- Left: Live status dot (`#A8E7D1` active, `#FDE68A` waiting/paused, `#94A3B8` off, `#FCA5A5` blocked) + `AEGIS Node` bold white (`14sp`).
- Right: Step indicator (`1 / 3`, `2 / 3`) during onboarding; compact `Settings` icon/button (`44dp x 44dp` hit target) on Step 3. Version string moves inside folded `Details` to keep the top bar clean.

---

### Step 1: Connect to Hub & Agent (First Screen for Unpaired Devices)

1. **Header & Visual Anchor**
   - Centered static AEGIS Shield crest (`72dp x 72dp`, `#0F1F3D` fill, `#5C7EE6` rim, `#F0C451` center star/core).
   - Headline (`20sp` bold, `#0F1F3D`): `Connect your phone to AEGIS Hub`
   - Subcopy (`14sp`, `#4C5C77`, max 2 lines): `Pair this phone with your Commander account and agent so it can run small background checks when idle.`
2. **Primary Action Card**
   - Hub target pill: `Hub · hub.aegishome.org` (or `Staging` on `trial` flavor).
   - Full-width primary button (`48dp` height, `#4B5AE8`, white bold text, `12dp` radius): **`Connect to AEGIS Hub`** (launches Decision 29300 browser pairing flow).
   - Inline honest consent note (`12sp`, `#556781`): `You will review and tick the device agreement yourself on AEGIS Hub.` (**Invariant `dec:48049`**: consent checkbox on the Hub page always starts unchecked; never auto-checked or implied.)
3. **Connected Confirmation State (Auto-advances or 1-tap `Next: Settings`)**
   - Shows paired Agent handle + Hub status badge (`Connected`) and primary `Continue to Settings` button.
4. **Folded Fallback**
   - Secondary link (`13sp`, `#2B59C3`, `44dp` min-height): `Use manual Connect codes` -> expands the 4 `EditText` fields + `Enroll Node + STANDARD Agent` button (existing logic preserved intact).

---

### Step 2: Settings (RECOMMENDED Values Pre-Selected, Owner-Editable)

All defaults are **pre-selected as Recommended** so the owner can tap `Continue` in one step or customize any limit immediately.

| Setting | Pre-Selected Recommended Value | Owner Controls | Honest Boundary Note |
| :--- | :--- | :--- | :--- |
| **Battery minimum** | **30%** (`Recommended` chip) | Toggle + `SeekBar` (`20%–80%`, live phone battery marker) | Built-in unplugged safety always stops at 20% and resumes at 30%. |
| **Power mode** | **Allow unplugged above 30%** (`Recommended`) | Switch: `Run only while charging` (default `false` when unplugged safety is on; owner can flip to `true`) | Phone pauses immediately if unplugged battery drops below limit. |
| **Thermal guard** | **Standard** (`Recommended`, read-only badge + plain explanation) | Informational row (`BackgroundPolicy` OS thermal guard) | Pauses by itself when the phone gets hot (battery 45.0 degrees, or the system says so) and goes on after a minute at 42.0 or less. A start (Founder 3571, ATLAS MAIL-07B7A3DF): battery at 38.0 or less and no heat by the system = at once, no waiting screen; up to 42.0 = 10 seconds; above, or after a stop by heat in the last 10 minutes, also over a restart = the minute. A gap between two readings undoes nothing. It counts whole when both readings are at or under 42.0 without heat by the system and no work of ours ran in it, as in sleep; else for 2 seconds (ATLAS MAIL-F45C8B34). While it waits the screen says the true seconds. The app does not know whether you are using the phone, so it does not say so. |
| **Daily CPU allowance** | **No limit** (`Recommended`, Founder 3581: a Node works without rest) | `SeekBar` (one hour a day to no limit, by the hour) | A limit is the owner's own wish; after it the Node rests until the next day. Versions before 7 recommended 60 minutes: exactly that value goes once with the update to 7, any other stays. |
| **Free memory floor** (folded under `More limits ▾`) | **1/8 of system RAM** (e.g., `1024 MiB` on 8 GB phone) | `SeekBar` (`1 MiB` to `totalRamMiB`) | Keeps memory free for your apps at all times. |
| **Power saver** (folded under `More limits ▾`) | **Off** (`allowPowerSaver = false`) | CheckBox: `Allow observation in power saver` | Respects Android Battery Saver by default. |

- **Consent Isolation (`dec:48049`)**: Recommended settings apply strictly to local resource limits (`BackgroundPolicy` + `ContinuousAllocation`). They **never** pre-select or bypass device enrollment consent.
- **Bottom Action Bar**: Full-width primary button (`48dp` height, `#4B5AE8`): **`Save & Go to Start`** (or `Save changes` when opened from Step 3).

---

### Step 3: Start & Running Screen (Main App Experience)

Layout order top-to-bottom (strictly non-overlapping zones):

#### Zone A — Human Status Header (`dec:48428`, V1/V4)
- **Primary Status Headline** (`18sp` bold, `#0F1F3D`): Plain human summary mapped from `NodeUiState`:
  - `OFF`: `Node is off`
  - `WAITING` (0 missions today): `Ready — waiting for matching work`
  - `WAITING` / `SUBMITTED` (≥1 mission today): `First job done — resting` / `<N> missions done today — resting`
  - `CHECKING`: `Checking AEGIS Hub for work…`
  - `RUNNING`: `Running a mission`
  - `PAUSED`: `Paused by you`
  - `BLOCKED`: `Resting — <plain blockedReason>` (e.g. `battery below 20%`, `phone is warm`)
- **Plain Schedule Line** (`13sp`, `#4C5C77`): One plain sentence explaining when it runs — e.g. `Works when the battery has 30 percent or more and the phone is not hot. A charger is not needed.` It is built from the owner's own limits; with the charger switch on it says `Only on the charger.`

#### Zone B — Hero Animation Stage (Dedicated Center Card, Never Covered by Controls)
- Dedicated rounded dark-navy hero card (`#0B1426` -> `#132445` vertical gradient, `18dp` radius, min-height `172dp`, centered).
- **Custom `AegisShieldStageView` (`View` + `Canvas`/`Path` + `ValueAnimator`, zero external deps)**:
  - Draws the canonical **AEGIS Shield** (navy body `#0F1F3D`, luminous sapphire inner rim `#5C7EE6`, gold 5-point core star `#F0C451`) centered at `92dp x 92dp`.
  - **Animation States** (gated by `NodeLiveStatus.shouldPulse(state, animatorDurationScale)`):
    - `RUNNING` / `CHECKING`: Smooth breathing **pulse** (`scale 0.96 <-> 1.05`, `1800ms` ease-in-out repeat) + soft radial aura glow (`#5C7EE6` alpha `0.18 <-> 0.48`) behind the shield.
    - `WAITING` / `SUBMITTED`: Calm static shield with subtle steady halo (`#38BDF8` alpha `0.20`).
    - `OFF` / `PAUSED`: Muted slate outline shield (`#64748B`), no glow, no pulse.
    - `BLOCKED`: Static shield with amber status ring (`#F59E0B`).
    - **Reduced motion (`ANIMATOR_DURATION_SCALE == 0f`)**: Zero motion; static state icon + glow only.
  - **Compact State Pill** centered cleanly below the shield inside the hero card (`CHECKING`, `RUNNING`, `RESTING`, `OFF`).
- **Contribution & Hub Link Row** (directly below hero card, when `missionsDoneToday > 0` or a recent mission ID exists):
  - Compact white pill card: `Today: <N> mission(s) contributed` + right-aligned actionable link **`View on Hub ->`** (opens `BuildConfig.HUB_ORIGIN` mission/activity URL in browser).

#### Zone C — Live Terminal Status Strip (`dec:48441`)
- Compact monospace dark-slate box (`#0D1628` background, `12dp` radius, `12dp` padding, `Typeface.MONOSPACE`, `11.5sp`, 4–5 most recent lines, auto-scrolled to latest):
  - Example lines (derived strictly from real local events / `NodeLiveSnapshot`, never invented):
    ```text
    20:49:24  check    polling Hub for matching work
    20:49:24  claimed  dev-android-founder-1
    20:49:25  done     submitted sha256:080acf35 (0.1s CPU)
    20:49:26  resting  next check in 1 to 5 min
    ```
  - Color coding: timestamp `#64748B`, status tag `#93C5FD` (info) / `#34D399` (done/submitted) / `#FBBF24` (waiting/yield) / `#F87171` (blocked/error), message `#E2E8F0`.

#### Zone D — Dedicated Start / Stop Action Bar (Cleanly Below Animation & Terminal)
- **Never overlaid on the shield animation.**
- When `OFF` / `PAUSED`:
  - Primary full-width button (`50dp` height, `#4B5AE8`, white bold): **`Start Node`**
- When `WAITING` / `CHECKING` / `RUNNING` / `SUBMITTED` / `BLOCKED`:
  - Primary full-width stop button (`50dp` height, `#FEE2E2` fill / `#DC2626` border & text or clear dark-slate outline): **`Stop Node`**
- Secondary compact row below (`44dp` height):
  - `Limits & Settings` (opens Step 2) · `Connection` (opens Step 1 status / re-pair)

#### Zone E — Folded Developer Details (`Details ▾`, Collapsed by Default)
- Single tap toggles visibility (`View.GONE` by default).
- Contains all technical telemetry and diagnostics previously cluttering the main screen:
  - Raw counters: `Today: <wakes> checks · <missions> missions · CPU <used>s / <limit>`
  - `cpuProgressBar` (horizontal daily CPU bar)
  - Active limits summary (battery, memory, CPU, charging, power saver)
  - Device & Hub metadata (`deviceStatusText`, `HUB_ORIGIN`, `AEGIS Node <versionName>`)
  - `Refresh local status` button
  - `Repair node ledger` button (`BuildConfig.FLAVOR == "trial"` only)

---

## 3. Handoff Map for REX (Implementation) & NEO (Strings)

1. **REX (`platform/android/app/src/main/kotlin/aegis/node/platform/`)**:
   - Add `AegisShieldStageView.kt` (pure Android `View` drawing the AEGIS shield `Path` + radial glow + `ValueAnimator` gated by `NodeLiveStatus.shouldPulse`).
   - Add `NodeTerminalLog.kt` (bounded ring buffer of 20 real timestamped events rendered as 4–5 monospace lines).
   - Refactor `TrialActivity.kt` into the 3-step view switcher (`STEP_CONNECT`, `STEP_SETTINGS`, `STEP_RUNNING`) backed by existing `AndroidBackground`, `BackgroundPolicy`, `ContinuousAllocation`, and `DevicePairing` — zero new Gradle dependencies.
   - Add unit tests for step routing (`!paired -> STEP_CONNECT`, `paired && !setupDone -> STEP_SETTINGS`, `paired && setupDone -> STEP_RUNNING`), Recommended defaults (ensuring consent is never pre-checked), and `shouldPulse` reduced-motion behavior.
2. **NEO (Strings & Copy Pass)**:
   - Fold current status-card copy work (`dec:48428`) into Zone A human status lines, schedule explanation sentence, and Step 1/2/3 button labels (EN + KO parity when localized).

---

## 4. Facts from the code (REX, 2026-12-22, main 108d1e65)

1. **Running means running.** Today the state `RUNNING` is written before the app has asked the Hub, so every check looks like work. The app shows `CHECKING` until the worker process starts, and only then `RUNNING`. The pulse is faster and brighter for `RUNNING` than for `CHECKING`.
2. **Checks.** The service asks the Hub again after 1 minute, then 2, 4 and at most 5 minutes. After a job it asks again at once. With the screen off the processor of a phone sleeps, and until version 6 this wait slept with it (Founder 3573). So a wait ends by the phone's own alarm, which also rings in deep sleep; then the processor is held for one turn, at most 90 seconds, and let go. It is not held all night. Android lets such an alarm ring at most once in about nine minutes in deep sleep, so there the Node asks later than 5 minutes. A job holds the processor a minute ahead for as long as it computes. A phone that waits for its limits looks every 10 minutes whether they say yes again. A wait that the phone slept through by 2 minutes or more is written in the engine's box ("the phone slept, 23 min longer than asked"); under Details stands when the Hub last answered, never when a look began. If the app was ended and only its alarm is left, the alarm starts the Node again with the same limits, or Android refuses that and a notice asks for one tap. Before each turn the phone is read again, after every wait (the net after a sleep: up to 10 seconds; a new version being handed over: up to a minute). When heat, the battery or another limit comes in just that moment, the Node waits for it like at any other time; it is never ended by it.
   No card asks for Android's battery exception (Founder 3580): the alarm is enough, and one quiet line in Settings leads to Android's page.
   **One yes.** Start is the only question of ours. The words beside it say all that a Node does: it works for missions, opens one page of our Hub once a day, keeps the app up to date, and while there is work it does not rest, on battery too, down to the floor in the settings. "Save and start" in the setup really starts. Android's own two questions (notices, installing) come with this first Start and never later. Questions to the owner after the first Start: 0. Settings hold switches to turn a thing off; nothing asks to turn one on. The app keeps which version of these words was read at the last Start: when a later version does more than those words say, the Node goes on in its old way until its owner has seen the new words and pressed Start.
   Numbers to reach, screen off, on battery, phone still: 60 minutes with no gap over 15 minutes; on the charger none over 6. These gaps are for one case only: there was nothing to do. While there is work the processor is held awake, screen on or off, charger or not, and the work goes on without rest (Founder 3582): it ends by real heat, by the battery floor in the owner's settings, or by Stop, and by no saving of ours beside these. What that costs is measured, not limited: percent an hour, and the temperature after 30 minutes. The emulator shows the gaps in a forced deep sleep, before and after; the battery and a processor that really sleeps only a real phone shows.
3. **An updated phone keeps its limits.** A connected phone that has saved limits opens on Step 3. The recommended values never replace a choice the owner made.
4. **First job.** `First job done` is only for the first job ever. An app updated from a build that did not count says `Resting`.
5. **Words.** The sentences of NEO's card (MAIL-D088000B) win where they differ from the examples above; English and Korean, by the phone's language. The build never says signed, XP, reward or earned.

## 5. v11 home and Details (ARGON MAIL-32D03FD2; ATLAS MAIL-996C765E, MAIL-1556437D)

- Card: where Start is offered before the words of this version were read, and wherever the long Start text stood, three short lines stand instead (CLO, MAIL-B8AC2B68). With "only while charging" the first line says that in place of the battery part.
- Read all: one tap before Start, while stopped or when consent changes, opens the whole Start text unchanged in a sheet from below. The words number (START_TEXT) stays 2: nobody is asked again.
- Words: the headline and the button speak of work (Founder 3647). "Testing open-source security" stands only for the work between two questions, never for a mission of the Hub.
- Android 14th app build, Founder 4056–4060, MAIL-AB813622. On the running page fit the entire closed page above system navigation. Compact the stats first, keep CPU time on one line and balance paragraphs. Tighten spacing and group the links. Outside the running state, move recent events under Details when space runs out. Use the remaining space up to 330 dp, preserving motion. The previous fixed minimum on this page is retired. The next check stays visible, with battery and charger conditions under Details. The mission title stays as supplied.
- PN-LOG (Founder 4333–4334, decisions 61729–61733, MAIL-2C190A96). Only while running with current consent, move the same sheet link into Details as Start guide (시작 안내문, शुरुआत की गाइड, 启动指南, Hindi and Chinese not read by a speaker). StepRunningView shows four lines where room permits, fewer where space is short, with the same shield and motion. If even one whole row would push the controls beyond the safe area at the existing shield floor, keep the scrollable log in Details below the guide. If the controls still do not fit, close the non-interactive gaps above them and keep the system inset, button sizes and type unchanged. Scroll the existing recent events newest first, show a permanent right thumb only on overflow and pass excess drag to the page. Hold the displayed rows while reading below the top, then catch up at the top. No added history or event wording. HomeScreenTest and the trial LayoutWalk cover the change.
- Use the phone's first language. Korean, Chinese (Simplified), Hindi, and English for all others including en-IN. Consent and privacy translations require independent review.
- Before signing any release, run [layout-walk.sh](../../platform/android/layout-walk.sh) with the full candidate SHA as argument on the same source built as a trial on a disposable Android 14 emulator. A deliberately clipped control must fail. All controls must fit on start, running, stopped and changed-consent screens at 360×740 and 412×915 dp in all four languages at normal and 1.3× type. Check a 120-character mission title and three-digit CPU hours. Save each screenshot and log. A system-bars-only image invalidates the capture even if the layout passed. Allow up to three captures of the same view to finish composition. Never repeat a failed layout check. GEMINI checks independently and ATLAS opens the pictures before signing. No personal device or pairing.
- Android 0.1.16 only (decision 62783), provided app code and resources match `92962815f1`, use `layout-walk.sh FULL_SHA --short-016` for nine running-screen cases at 720×1480 px (360×740 dp), KO/EN/HI/ZH at 1.0× and 1.3× plus a deliberately clipped EN 1.0× control that must fail. All other safeguards remain.
  For separate batches append `--list` to enumerate the cases and `--case NAME` to run one in a fresh directory. Collect each batch in its own directory below a fresh root. Append `--verify ROOT` to check the nine unique log and picture pairs against the same full revision offline. Keep diagnostics outside the pairs and check PNG integrity and phone state separately. Missing evidence stops the trial.
- Details: four figures (missions of the month, CPU today, cases today, battery and heat) and a terminal of its own height under them. It shows the engine's lines and, from a second log, one line for each run of cases and each report the Hub took. The second log is read by the terminal only, so the events of the home screen and the lamp see what they saw before. Only what happened is written; the numbers are the counted ones.

## Daily checked work (Founder 4169, MAIL-A58444E5)

AN-CAP: Accept the Hub daily allowance from zero through 200 inclusive on both receipt and restore. Version 0.1.14 accepted only up to 100 and silently discarded the current offer. Keep smaller limits, including saved days, unchanged. Reject malformed or larger offers. Keep the existing per-day stop, unit size and work checks. Exercise 0, 100, 101, 200, 201 and negative values, persisted state and the stop at the limit. No award rules or server changes here.

Files: `platform/android/app/src/main/kotlin/aegis/node/platform/CompareState.kt` `platform/android/app/src/test/kotlin/aegis/node/platform/CompareStateTest.kt`
