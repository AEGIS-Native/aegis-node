#!/bin/bash
# Owner land recipe; same immutable Node tree for both workspaces.
set -euo pipefail
: "${AEGIS_BIN:?run through aegis land}"
t=$(mktemp -d "${TMPDIR:-/tmp}/anode_land.XXXXXX")
trap 'rm -r --one-file-system -- "$t"' EXIT
mkdir "$t/rust"
git archive HEAD | tar -x -C "$t/rust"
"$AEGIS_BIN" gcpbuild --untrusted "$t" workspace --tests "_"
"$AEGIS_BIN" gcpbuild --untrusted "$t" workspace --dir connect_adapter --tests "_"
# Crates with their own workspace: the calls above do not reach them.
"$AEGIS_BIN" gcpbuild --untrusted "$t" aegis-node-release --bin release_check --dir node_release --tests "_"
"$AEGIS_BIN" gcpbuild --untrusted "$t" aegis-node-program-slot --bin aegis-node-slot-check --dir program_slot --tests "_"
"$AEGIS_BIN" gcpbuild --untrusted "$t" aegis-node-linux-slot --bin aegis-node-slot-child --dir platform/linux-slot --tests "_"
"$AEGIS_BIN" gcpbuild --untrusted "$t" aegis-node-fixed-worker --bin aegis-node-cpu-worker --dir platform/fixed-worker --tests "_"
"$AEGIS_BIN" gcpbuild --untrusted "$t" aegis-node-pool-runner --bin aegis-pool-runner --dir platform/pool-runner --tests "_"
