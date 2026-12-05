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
