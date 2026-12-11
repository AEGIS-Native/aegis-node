# TEST ONLY. Explicit owner session; no automatic activation or repair.
# Verify the ZIP independently against the approved private receipt BEFORE
# opening it. This script independently checks the expected manifest hash.
[CmdletBinding(SupportsShouldProcess,ConfirmImpact='High')]
param(
 [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedManifestSha256,
 [Parameter(Mandatory=$true)][string]$Workspace,
 [Parameter(Mandatory=$true)][ValidatePattern('^own_[a-f0-9]{16}$')][string]$OwnerId,
 [Parameter(Mandatory=$true)][ValidatePattern('^agt_[a-f0-9]{16}$')][string]$AgentId,
 [Parameter(Mandatory=$true)][string]$Label,
 [Parameter(Mandatory=$true)][ValidateRange(1,9007199254740991)][long]$CpuUs,
 [Parameter(Mandatory=$true)][ValidateRange(1,9007199254740991)][long]$MemoryBytes,
 [Parameter(Mandatory=$true)][ValidateRange(1,9007199254740991)][long]$ExpiryMs,
 [Parameter(Mandatory=$true)][ValidateRange(1,2147483647)][int]$MaxLeases
)
$ErrorActionPreference='Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or
    $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { throw 'Actual x64 Windows desktop required' }
if ($ExpiryMs -le [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) { throw 'Owner allocation expired' }
if ([string]::IsNullOrWhiteSpace($Label) -or $Label.Length -gt 80 -or $Label -match '[\x00-\x1f<>]') { throw 'Invalid label' }
$source=(Resolve-Path -LiteralPath $PSScriptRoot).Path
$root=[IO.Path]::GetFullPath($Workspace)
if ((Test-Path -LiteralPath $root) -or $root -ieq $source -or
    $root.StartsWith($source+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) {
 throw 'Choose a fresh workspace outside the unpacked package; preserve earlier installations'
}
function Hash([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
$manifestPath=Join-Path $source 'BUILD-MANIFEST.json'
if ((Hash $manifestPath) -cne $ExpectedManifestSha256) { throw 'Manifest hash mismatch' }
$m=Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ($m.source_head -cnotmatch '^[a-f0-9]{40}$' -or $m.target -cne 'x86_64-pc-windows-msvc' -or
    $m.test_only -isnot [bool] -or -not $m.test_only -or $m.signed -isnot [bool] -or $m.signed -or
    $m.execution_enabled -isnot [bool] -or $m.execution_enabled -or
    $m.qualification_approved -isnot [bool] -or $m.qualification_approved) { throw 'Wrong trial manifest' }
$names=@('README.md','aggregate-qualification.ps1','aegis-node-windows-host.exe',
 'qualify_cpu.exe','aegis-node-cpu-worker.exe','qualify_cpu.rs','qualify-owner-trial.ps1','setup-owner-trial.ps1')
if (@($m.sha256.PSObject.Properties).Count -ne $names.Count) { throw 'Unexpected manifest files' }
foreach ($name in $names) {
 $p=$m.sha256.PSObject.Properties[$name]
 if ($null -eq $p -or $p.Value -cnotmatch '^[a-f0-9]{64}$' -or (Hash (Join-Path $source $name)) -cne $p.Value) {
  throw "File hash mismatch: $name"
 }
}
if (-not $PSCmdlet.ShouldProcess($root,'Create private workspace, pair, authorize local CPU, run five measurements and report exact hashes for staff review')) { return }
& (Join-Path $source 'aegis-node-windows-host.exe') 'prepare-owner-root' $root
if ($LASTEXITCODE -ne 0) { throw 'Workspace preparation incomplete; preserve state' }
$package=Join-Path $root 'package';$data=Join-Path $root 'data';$evidence=Join-Path $root 'evidence'
$provisioner=Join-Path $source 'aegis-node-windows-host.exe'
function Open-FreshPrivateFile([string]$Directory,[string]$Name) {
 & $provisioner 'prepare-trial-file' $Directory $Name
 if ($LASTEXITCODE -ne 0) { throw 'Private trial file preparation failed; preserve state' }
 $f=[IO.File]::Open((Join-Path $Directory $Name),[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::None)
 if ($f.Length -ne 0) { $f.Dispose(); throw 'Unexpected nonempty trial file' }
 return $f
}
foreach ($name in $names+@('BUILD-MANIFEST.json')) {
 $to=Join-Path $package $name
 $inputFile=[IO.File]::Open((Join-Path $source $name),[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try {
  $outputFile=Open-FreshPrivateFile $package $name
  try { $inputFile.CopyTo($outputFile); $outputFile.Flush($true) } finally { $outputFile.Dispose() }
 } finally { $inputFile.Dispose() }
 $expected=if ($name -eq 'BUILD-MANIFEST.json') {$ExpectedManifestSha256} else {$m.sha256.PSObject.Properties[$name].Value}
 if ((Hash $to) -cne $expected) { throw "Private package copy mismatch: $name" }
}
# One original slot, non-secret identifier; never regenerate on reopen.
$bytes=New-Object byte[] 32
$rng=[Security.Cryptography.RandomNumberGenerator]::Create()
try {$rng.GetBytes($bytes)} finally {$rng.Dispose()}
$slot=([BitConverter]::ToString($bytes)).Replace('-','').ToLowerInvariant()
if ($slot -ceq ('0'*64)) { throw 'Slot generation failed' }
$key=Join-Path $data 'device';$receipt=Join-Path $data 'receipt';$ledger=Join-Path $data 'ledger'
$worker=$m.sha256.'aegis-node-cpu-worker.exe'
$config=[ordered]@{schema='aegis.windows.owner-trial.v1';key_dir=$key;receipt_dir=$receipt;ledger_dir=$ledger;
 worker_dir=$package;slot_tag=$slot;worker_sha256=$worker;owner_id=$OwnerId;agent_id=$AgentId;label=$Label;
 evidence_dir=$evidence;build_manifest_sha256=$ExpectedManifestSha256;cpu_us=$CpuUs;memory_bytes=$MemoryBytes;expiry_ms=$ExpiryMs;max_leases=$MaxLeases}
$configPath=Join-Path $root 'owner-config.json'
$raw=[Text.Encoding]::UTF8.GetBytes(($config|ConvertTo-Json -Depth 4))
$f=Open-FreshPrivateFile $root 'owner-config.json'
try {$f.Write($raw,0,$raw.Length);$f.Flush($true)} finally {$f.Dispose()}
if ([Convert]::ToBase64String([IO.File]::ReadAllBytes($configPath)) -cne [Convert]::ToBase64String($raw)) { throw 'Config readback failed' }
$common=@($key,$receipt,$ledger,$package,$slot,$worker,$OwnerId,$AgentId,$Label)
$hostExe=Join-Path $package 'aegis-node-windows-host.exe'
& $hostExe 'install-pair' @common ([string]$CpuUs) ([string]$ExpiryMs) ([string]$MaxLeases)
if ($LASTEXITCODE -ne 0) { throw 'Pairing or ledger unverified; no automatic retry' }
& $hostExe 'consent-init' @common ([string]$CpuUs) ([string]$ExpiryMs)
if ($LASTEXITCODE -ne 0) { throw 'Owner consent not verified; no qualification or work' }
& (Join-Path $package 'qualify-owner-trial.ps1') -ExpectedManifestSha256 $ExpectedManifestSha256 -EvidenceDir $evidence -PreparedPrivateEvidenceDir
if (-not (Test-Path -LiteralPath (Join-Path $evidence 'qualification-aggregate.json'))) { throw 'Qualification incomplete' }
& $hostExe 'trial-report' @common $evidence
if ($LASTEXITCODE -ne 0) { throw 'Evidence report unverified; preserve original files and reconcile' }
Write-Host 'SETUP COMPLETE: exact evidence reported. Wait for independent staff approval; no work has been activated.'
Write-Host 'Original owner-config.json and evidence directory are retained privately for the same-session supervised turn.'
