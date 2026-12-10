# TEST-ONLY Windows source packaging. Run only on a separately approved
# runner; no installation, signing, tests, deployment or existing-dir wipe.
param(
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{40}$')][string]$ExpectedHead,
    [Parameter(Mandatory=$true)][ValidateSet('x86_64-pc-windows-msvc','aarch64-pc-windows-msvc')][string]$Target,
    [Parameter(Mandatory=$true)][string]$OutDir
)
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Windows runner required' }
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$head = (& git -C $root rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $head -cne $ExpectedHead) { throw 'Exact HEAD required' }
$dirty = & git -C $root status --porcelain --untracked-files=normal
if ($LASTEXITCODE -ne 0 -or $dirty) { throw 'Clean checkout required' }
$out = [IO.Path]::GetFullPath($OutDir)
if (Test-Path -LiteralPath $out) { throw 'Output must be absent; no overwrite' }
# Build only the existing locked binaries, in fresh explicit target dirs.
New-Item -ItemType Directory -Path $out -ErrorAction Stop | Out-Null
$adapter = Join-Path $root 'connect_adapter/Cargo.toml'
$worker = Join-Path $root 'platform/fixed-worker/Cargo.toml'
$hostTarget = Join-Path $out 'build-host'
$workerTarget = Join-Path $out 'build-worker'
& cargo build --locked --offline --release --target $Target --target-dir $hostTarget --manifest-path $adapter --bin aegis-node-windows-host
if ($LASTEXITCODE -ne 0) { throw 'Host build failed' }
& cargo build --locked --offline --release --target $Target --target-dir $workerTarget --manifest-path $worker --bin aegis-node-cpu-worker
if ($LASTEXITCODE -ne 0) { throw 'Worker build failed' }
$hostExe = Join-Path $hostTarget "$Target/release/aegis-node-windows-host.exe"
$workerExe = Join-Path $workerTarget "$Target/release/aegis-node-cpu-worker.exe"
if (!(Test-Path -LiteralPath $hostExe -PathType Leaf) -or !(Test-Path -LiteralPath $workerExe -PathType Leaf)) { throw 'Exact build outputs missing' }
# Build the original reviewed standalone qualifier from the same exact
# source; do NOT execute it, aggregate evidence, sign or enable work here.
$qualifier = Join-Path $out 'qualify_cpu.exe'
$qualSource = Join-Path $PSScriptRoot 'qualify_cpu.rs'
# Even if a checkout filter or core.autocrlf is configured, refuse a
# source-byte mismatch against the exact reviewed Git blob before building.
$expectedBlob = (& git -C $root rev-parse "$head`:platform/windows/qualify_cpu.rs").Trim()
if ($LASTEXITCODE -ne 0) { throw 'Qualifier blob unavailable' }
$actualBlob = (& git -C $root hash-object --no-filters -- $qualSource).Trim()
if ($LASTEXITCODE -ne 0 -or $expectedBlob -cne $actualBlob) { throw 'Qualifier source bytes differ from reviewed blob; use LF checkout' }
& rustc --edition 2021 -O --target $Target $qualSource -o $qualifier
if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $qualifier -PathType Leaf)) { throw 'Qualification tool build failed' }
$stage = Join-Path $out 'AEGISNode-Windows-TEST-ONLY'
New-Item -ItemType Directory -Path $stage | Out-Null
Copy-Item -LiteralPath $hostExe -Destination $stage
Copy-Item -LiteralPath $workerExe -Destination $stage
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'README.md') -Destination $stage
Copy-Item -LiteralPath $qualifier -Destination $stage
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'qualify_cpu.rs') -Destination $stage
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'aggregate-qualification.ps1') -Destination $stage
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'qualify-owner-trial.ps1') -Destination $stage
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'setup-owner-trial.ps1') -Destination $stage
$files = @{}
foreach ($name in @('aegis-node-windows-host.exe','aegis-node-cpu-worker.exe','qualify_cpu.exe',
    'qualify_cpu.rs','aggregate-qualification.ps1','qualify-owner-trial.ps1','setup-owner-trial.ps1','README.md')) {
    $files[$name] = (Get-FileHash -LiteralPath (Join-Path $stage $name) -Algorithm SHA256).Hash.ToLowerInvariant()
}
[ordered]@{ source_head=$head; target=$Target; test_only=$true; signed=$false;
    execution_enabled=$false; qualification_approved=$false; sha256=$files } | ConvertTo-Json -Depth 4 |
    Set-Content -LiteralPath (Join-Path $stage 'BUILD-MANIFEST.json') -Encoding UTF8
$zip = Join-Path $out "AEGISNode-Windows-$Target-TEST-ONLY.zip"
Compress-Archive -LiteralPath $stage -DestinationPath $zip
Get-FileHash -LiteralPath $zip -Algorithm SHA256
