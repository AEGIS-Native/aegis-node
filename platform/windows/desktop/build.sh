#!/bin/bash
# Build the TEST-ONLY Windows shell from this checkout and pin its host, measuring tool, Worker and Hub address.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
# HOST_EXE, TOOL_EXE and WORKER_EXE are the artifacts of `aegis gcpbuild ... --target x86_64-pc-windows-gnu`
# at this exact checkout (aegis-node-windows-host, qualify_cpu, aegis-node-cpu-worker); each SHA256 is the one
# its GCPBUILD line printed. MCS may name the C# compiler.
[[ $# == 8 ]] || { echo 'Usage: build.sh NEW_OUT_DIR ORIGIN_TXT HOST_EXE HOST_SHA256 TOOL_EXE TOOL_SHA256 WORKER_EXE WORKER_SHA256' >&2; exit 2; }
for n in 3 5 7; do f=${!n}; m=$((n+1)); [[ ${!m} =~ ^[0-9a-f]{64}$ && $(sha256sum "$f" | cut -d' ' -f1) == "${!m}" ]] || { echo "$f does not match its SHA256" >&2; exit 2; }; done
[[ $(wc -l < "$2") == 1 ]] || { echo 'ORIGIN_TXT must be one line' >&2; exit 2; }
origin=$(cat "$2")
[[ $origin =~ ^https://[^[:space:]]+$ ]] || { echo 'ORIGIN_TXT must be one https line' >&2; exit 2; }
git -C "$repo" diff --quiet HEAD -- && test -z "$(git -C "$repo" ls-files --others --exclude-standard)" || exit 3
head=$(git -C "$repo" rev-parse HEAD)
mkdir -- "$1"
cp "$3" "$1/aegis-node-windows-host.exe"
cp "$5" "$1/qualify_cpu.exe"
cp "$7" "$1/aegis-node-cpu-worker.exe"
python3 - "$1" "$head" <<'PY'
from pathlib import Path
import hashlib,re,sys,json
digest=lambda b:hashlib.sha256(b).hexdigest()
out=Path(sys.argv[1])
# What every Windows has. A program that needs anything else (VCRUNTIME140.dll) does not start on a clean
# computer: Windows shows a box nobody sees and the program hangs for ever.
SYSTEM={'advapi32','bcrypt','bcryptprimitives','crypt32','dbghelp','iphlpapi','kernel32','msvcrt','ntdll','shell32',
    'user32','userenv','winhttp','ws2_32','api-ms-win-core-synch-l1-2-0'}
def program(name):
    b=(out/name).read_bytes()
    if not b.startswith(b'MZ') or len(b)>=16000000: raise ValueError('invalid '+name)
    needs={m.decode().lower()[:-4] for m in re.findall(rb'[A-Za-z0-9_.-]{3,60}\.[dD][lL][lL](?=\0)',b)}
    if needs-SYSTEM or 'kernel32' not in needs: raise ValueError(name+' needs '+', '.join(sorted(needs-SYSTEM) or ['nothing it names']))
    return digest(b)
host,worker,tool=(program(n) for n in ('aegis-node-windows-host.exe','aegis-node-cpu-worker.exe','qualify_cpu.exe'))
manifest=json.dumps(dict(source_head=sys.argv[2],target='x86_64-pc-windows-gnu',worker_source=sys.argv[2],
    test_only=True, signed=False, execution_enabled=False,sharing_enabled=False,hub_checkin=False,
    sha256={'aegis-node-windows-host.exe':host,'aegis-node-cpu-worker.exe':worker,'qualify_cpu.exe':tool}),sort_keys=True,indent=2).encode()
(out/'BUILD-MANIFEST.json').write_bytes(manifest)
(out/'RuntimePins.cs').write_text('static class RuntimePins { public const string Host="'+host+'", Tool="'+tool+'", Worker="'+worker+'", Manifest="'+digest(manifest)+'"; }\n')
PY
cp -- "$2" "$1/aegis-node-origin.txt"
printf 'static class ShellPins { public const string Origin="%s"; }\n' \
    "$(sha256sum "$1/aegis-node-origin.txt" | cut -d' ' -f1)" > "$1/ShellPins.cs"
cd "$1"
${MCS:-mcs} -optimize+ -warnaserror -target:winexe -platform:x64 -r:System.Windows.Forms,System.Drawing,System.Security \
    -resource:aegis-node-windows-host.exe,aegis-node-windows-host.exe -resource:aegis-node-cpu-worker.exe,aegis-node-cpu-worker.exe \
    -resource:qualify_cpu.exe,qualify_cpu.exe \
    -resource:BUILD-MANIFEST.json,BUILD-MANIFEST.json -resource:aegis-node-origin.txt,aegis-node-origin.txt \
    -out:AEGIS-Node.exe RuntimePins.cs ShellPins.cs "$here"/{Desktop,Node,Status}.cs
cp "$here/START-HERE.txt" .
zip=AEGIS-Node-Windows-x64-2.3.0-rc7.zip
python3 -m zipfile -c "$zip" AEGIS-Node.exe START-HERE.txt BUILD-MANIFEST.json
sha256sum "$zip" | tee "$zip.sha256"
