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
$stage = Join-Path $out 'AEGISNode-Windows-TEST-ONLY'
New-Item -ItemType Directory -Path $stage | Out-Null
Copy-Item -LiteralPath $hostExe -Destination $stage
Copy-Item -LiteralPath $workerExe -Destination $stage
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'README.md') -Destination $stage
$files = @{}
foreach ($name in @('aegis-node-windows-host.exe','aegis-node-cpu-worker.exe','README.md')) {
    $files[$name] = (Get-FileHash -LiteralPath (Join-Path $stage $name) -Algorithm SHA256).Hash.ToLowerInvariant()
}
[ordered]@{ source_head=$head; target=$Target; test_only=$true; signed=$false;
    execution_enabled=$false; sha256=$files } | ConvertTo-Json -Depth 4 |
    Set-Content -LiteralPath (Join-Path $stage 'BUILD-MANIFEST.json') -Encoding UTF8
$zip = Join-Path $out "AEGISNode-Windows-$Target-TEST-ONLY.zip"
Compress-Archive -LiteralPath $stage -DestinationPath $zip
Get-FileHash -LiteralPath $zip -Algorithm SHA256
