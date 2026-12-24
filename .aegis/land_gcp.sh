#!/bin/bash
# Owner land recipe; same immutable Node tree for all workspaces. Three lanes side by side (12-24: one after the
# other took 28 min; the longest single build, connect_adapter, takes 11). A red build ends its own lane; the
# landing is green only when every build of every lane ended green, and the count of them is checked.
set -euo pipefail
: "${AEGIS_BIN:?run through aegis land}"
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
