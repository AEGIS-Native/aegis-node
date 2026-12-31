#!/bin/bash
# Owner land recipe; same immutable Node tree for all workspaces. Three lanes side by side (12-24: one after the
# other took 28 min; the longest single build, connect_adapter, takes 11). A red build ends its own lane; the
# landing is green only when every build of every lane ended green, and the count of them is checked.
set -euo pipefail
: "${AEGIS_BIN:?run through aegis land}"
# NP-ORIGIN. The owner checks fixed public routes before renting any builders.
# Never make a request to a URL supplied by the candidate or by a package.
check_pairing_route() {
  local origin=$1 status attempt
  for attempt in 1 2 3; do
    status=$(curl -q -s --proto '=https' --max-time 8 -o /dev/null -w '%{http_code}' "$origin/oauth/authorize") || status=000
    case "$status" in
      400) echo "$origin pairing route present (missing fields, not consent)"; return 0 ;;
      000|5??) echo "Hub not reached: $origin HTTP $status ($attempt/3)" >&2 ;;
      *) echo "Unexpected pairing route: $origin HTTP $status" >&2; return 1 ;;
    esac
    if (( attempt < 3 )); then sleep "$attempt"; fi
  done
  return 1
}
trial=https://staging.aegishome.org
public=https://hub.aegishome.org
mac=platform/macos/PairingCore.swift
android=platform/android/app/build.gradle.kts
# Fail closed on missing definitions, extra origins and swapped variants.
[[ $(awk '/#if DEBUG \|\| AEGIS_NODE_STAGING/{mode="trial"} /#else/{mode="public"}
          /static let origin = /{gsub(/"/,"",$5); print mode,$5}' "$mac") == "trial $trial"$'\n'"public $public" ]] ||
  { echo 'Mac pairing origins changed' >&2; exit 1; }
[[ $(awk -F'"' '/create\("/{flavor=$2} /buildConfigField.*"HUB_ORIGIN"/{sub(/\\$/,"",$7);print flavor,$7}' "$android") == "trial $trial"$'\n'"beta $public" ]] ||
  { echo 'Android pairing origins changed' >&2; exit 1; }
grep -Fq 'origin + "/oauth/authorize?' "$mac" &&
  grep -Fq 'PairingCore.origin + "/oauth/token"' platform/macos/PairingModel.swift ||
  { echo 'Mac authorization and exchange must share the build origin' >&2; exit 1; }
grep -Eq '^swift build .* -Xswiftc -DAEGIS_NODE_STAGING ' platform/macos/package-app.sh ||
  { echo 'Mac test package must select staging' >&2; exit 1; }
grep -Fq "  $public|$trial) ;;" platform/windows/desktop/build.sh ||
  { echo 'Windows pairing origins changed' >&2; exit 1; }
check_pairing_route "$trial" || exit 1
check_pairing_route "$public" || exit 1
t=$(mktemp -d "${TMPDIR:-/tmp}/anode_land.XXXXXX")
done_dir=$(mktemp -d "${TMPDIR:-/tmp}/anode_done.XXXXXX")
a=""; b=""; c=""
trap 'kill $a $b $c 2>/dev/null || :; rm -r --one-file-system -- "$t" "$done_dir"' EXIT
trap 'exit 143' TERM INT
mkdir "$t/rust"
git archive HEAD | tar -x -C "$t/rust"
build() { # NAME ARGS... : one build on its own machine; a file in done_dir only when it ended green
  local name=$1; shift
  "$AEGIS_BIN" gcpbuild --untrusted "$t" "$@" --tests "_" && touch "$done_dir/$name"
}
( build workspace workspace &&
  build release aegis-node-release --bin release_check --dir node_release &&
  build program-slot aegis-node-program-slot --bin aegis-node-slot-check --dir program_slot ) & a=$!
( build adapter workspace --dir connect_adapter ) & b=$!
# Crates with their own workspace: the workspace build does not reach them.
( build linux-slot aegis-node-linux-slot --bin aegis-node-slot-child --dir platform/linux-slot &&
  build fixed-worker aegis-node-fixed-worker --bin aegis-node-cpu-worker --dir platform/fixed-worker &&
  build pool-runner aegis-node-pool-runner --bin aegis-pool-runner --dir platform/pool-runner ) & c=$!
rc=0
for lane in "$a" "$b" "$c"; do wait "$lane" || { r=$?; case $rc in 0|75) rc=$r;; esac; }; done   # 75 (no quota: land waits and comes again) goes out only when no lane is red
n=$(find "$done_dir" -type f | wc -l)
echo "land lanes: $n of 7 builds green"
[ "$rc" = 0 ] || exit "$rc"
[ "$n" = 7 ]
