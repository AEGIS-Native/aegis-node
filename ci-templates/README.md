'# CI workflow templates (REX, 2026-12-11; ATLAS MAIL-D2BB17E3, Founder 2942)

Copy a file to .github/workflows/ on YOUR aki/<name> branch and change the '\''on.push.branches'\'' pattern to your branch prefix (for example '\''aki/ci-**'\''). They are inert here (kept under ci-templates/). Included GitHub-hosted minutes only; no secrets are embedded and none are needed except where noted.

| file | runner | what it runs |
|---|---|---|
| mac-full.yml | macos-latest | ONE full declared regression: root + connect_adapter + fixed-worker cargo test, fixed-worker static archive, swift build, swift test (all link tests) |
| mac-focus4.yml | macos-latest | focused: replace the __ROOT__/__ADAPTER__/__FW__/__SWIFT__ placeholders (test-name filters; "-" skips Swift) |
| node-candidate.yml | ubuntu-24.04 + macos-latest | push on aki/**: Rust (root + connect_adapter) and Swift (fixed-worker archive, swift build, all link tests) in one file |\n| ne13-focus2.yml | ubuntu-24.04 | focused Rust tests (filters) |
| ne13-win-tests.yml | windows-latest | Windows lane (CPU-authority / worker tests) |

Not shared (stay with REX): the Android emulator job (needs the staging test-owner session as a masked secret).
Read a run: GET /repos/AEGIS-Native/aegis-node/actions/runs?head_sha=<sha>, then the job log; a queued or missing run is "not run", never a result.
'
