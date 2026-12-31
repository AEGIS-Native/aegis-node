#!/bin/bash
# Build the unsigned Windows package (windows-node-installer-v1) from this checkout: the app, which pins its host, measuring tool, Worker and
# Hub address, and the package of Windows Installer that lays them. MCS, WIXL and MSIBUILD may name the C# compiler,
# the package builder (wixl 0.103) and msibuild (msitools).
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
# HOST_EXE, TOOL_EXE and WORKER_EXE are the artifacts of `aegis gcpbuild ... --target x86_64-pc-windows-gnu`
# at this exact checkout (aegis-node-windows-host, qualify_cpu, aegis-node-cpu-worker); each SHA256 is the one
# its GCPBUILD line printed.
[[ $# == 9 && $9 =~ ^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,4})$ ]] || { echo 'Usage: build.sh NEW_OUT_DIR ORIGIN_TXT HOST_EXE HOST_SHA256 TOOL_EXE TOOL_SHA256 WORKER_EXE WORKER_SHA256 VERSION(x.y.z: Windows Installer compares these three numbers and no more)' >&2; exit 2; }
for n in 3 5 7; do f=${!n}; m=$((n+1)); [[ ${!m} =~ ^[0-9a-f]{64}$ && $(sha256sum "$f" | cut -d' ' -f1) == "${!m}" ]] || { echo "$f does not match its SHA256" >&2; exit 2; }; done
[[ $(wc -l < "$2") == 1 ]] || { echo 'ORIGIN_TXT must be one line' >&2; exit 2; }
origin=$(cat "$2")
case "$origin" in
  https://hub.aegishome.org|https://staging.aegishome.org) ;;
  *) echo 'ORIGIN_TXT must name the Hub or staging' >&2; exit 2 ;;
esac
printf '%s\n' "$origin" | cmp -s - "$2" || { echo 'ORIGIN_TXT has extra bytes' >&2; exit 2; }
git -C "$repo" diff --quiet HEAD -- && test -z "$(git -C "$repo" ls-files --others --exclude-standard)" || exit 3
head=$(git -C "$repo" rev-parse HEAD)
mkdir -- "$1"
cp "$3" "$1/aegis-node-windows-host.exe"
cp "$5" "$1/qualify_cpu.exe"
cp "$7" "$1/aegis-node-cpu-worker.exe"
python3 - "$1" "$head" "${TRIAL:-}" "$9" <<'PY'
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
    version=sys.argv[4], trial=sys.argv[3], signed=False,
    sha256={'aegis-node-windows-host.exe':host,'aegis-node-cpu-worker.exe':worker,'qualify_cpu.exe':tool}),sort_keys=True,indent=2).encode()
(out/'BUILD-MANIFEST.json').write_bytes(manifest)
(out/'RuntimePins.cs').write_text('static class RuntimePins { public const string Host="'+host+'", Tool="'+tool+'", Worker="'+worker+'", Manifest="'+digest(manifest)+'"; }\n')
PY
printf '%s\n' "$origin" > "$1/aegis-node-origin.txt"
printf 'static class ShellPins { public const string Origin="%s", Version="%s"; }\n' \
    "$(sha256sum "$1/aegis-node-origin.txt" | cut -d' ' -f1)" "$9" > "$1/ShellPins.cs"
# What the file says about itself in its Properties: who made it and which version it is, the same as everywhere else.
n=$9.0
cat > "$1/About.cs" <<CS
using System.Reflection;
[assembly: AssemblyTitle("AEGIS Node")]
[assembly: AssemblyDescription("Lets this PC do small jobs for AEGIS while you do not need it.")]
[assembly: AssemblyProduct("AEGIS Node")]
[assembly: AssemblyCompany("AEGIS Labs")]
[assembly: AssemblyCopyright("AEGIS Labs")]
[assembly: AssemblyVersion("3.0.0.0")]
[assembly: AssemblyFileVersion("$n")]
[assembly: AssemblyInformationalVersion("$9")]
CS
cd "$1"
# TRIAL: words for the compiler in a package of our own walks (TRIAL, WONT_STAND). Such a package says so in its manifest.
${MCS:-mcs} -optimize+ ${TRIAL:+-define:$TRIAL} -warnaserror -target:winexe -platform:x64 -r:System.Windows.Forms.dll,System.Drawing.dll,System.Security.dll \
    -out:AEGIS-Node.exe RuntimePins.cs ShellPins.cs About.cs "$here"/{App,Desktop,Node,Status,Updates}.cs
# One source, one package: the compiler gives the same bytes every time, the package keeps the time of a file, so it is the commit's, and the
# number under which Windows knows the package comes from the programs in it. Two different builds never share it.
at=$(git -C "$repo" log -1 --format=%ct)
touch -d "@$at" AEGIS-Node.exe aegis-node-windows-host.exe qualify_cpu.exe aegis-node-cpu-worker.exe BUILD-MANIFEST.json aegis-node-origin.txt
code=$(python3 -c 'import sys,uuid;print("{%s}"%str(uuid.uuid5(uuid.UUID("5c0e5a35-2b0f-4c5e-9e55-3b1b0b4c7a10")," ".join(sys.argv[1:]))).upper())' \
    "$9" "$(sha256sum < AEGIS-Node.exe | cut -d' ' -f1)" "$(sha256sum < BUILD-MANIFEST.json | cut -d' ' -f1)" "$(sha256sum < aegis-node-origin.txt | cut -d' ' -f1)")
package=AEGIS-Node-$9-windows-x86_64.msi
${WIXL:-wixl} -a x64 -D "V=$9" -D "CODE=$code" -D IN=. -o "$package" "$here/../installer/node.wxs"
python3 "$here/../installer/finish.py" "$package" "$at" "$code"
echo "$code" > product-code.txt
sha256sum "$package" | tee "$package.sha256"
