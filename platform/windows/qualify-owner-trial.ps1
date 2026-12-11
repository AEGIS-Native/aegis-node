# Owner-local, explicit qualification stage of the integrated Windows trial.
# Does not install, enroll, claim, submit, publish capacity or activate work.
# Run only after exact package provenance and owner's approval are established.
[CmdletBinding(SupportsShouldProcess,ConfirmImpact='High')]
param(
 [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedManifestSha256,
 [Parameter(Mandatory=$true)][string]$EvidenceDir,
 [switch]$PreparedPrivateEvidenceDir
)
$ErrorActionPreference='Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or
    -not [Environment]::Is64BitOperatingSystem -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {
 throw 'Actual x64 Windows desktop required'
}
$root = (Resolve-Path -LiteralPath $PSScriptRoot).Path
$manifestPath = Join-Path $root 'BUILD-MANIFEST.json'
function Hash([string]$Path) {
 (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}
if ((Hash $manifestPath) -cne $ExpectedManifestSha256) { throw 'Manifest hash mismatch' }
$m = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ($m.source_head -cnotmatch '^[a-f0-9]{40}$' -or $m.target -cne 'x86_64-pc-windows-msvc' -or
    $m.test_only -isnot [bool] -or -not $m.test_only -or $m.signed -isnot [bool] -or $m.signed -or
    $m.execution_enabled -isnot [bool] -or $m.execution_enabled -or
    $m.qualification_approved -isnot [bool] -or $m.qualification_approved) {
 throw 'Wrong trial manifest'
}
$names = @('README.md','aggregate-qualification.ps1','aegis-node-windows-host.exe',
 'qualify_cpu.exe','aegis-node-cpu-worker.exe','qualify_cpu.rs','qualify-owner-trial.ps1','setup-owner-trial.ps1')
if (@($m.sha256.PSObject.Properties).Count -ne $names.Count) { throw 'Unexpected manifest files' }
foreach ($name in $names) {
 $expected = $m.sha256.PSObject.Properties[$name]
 if ($null -eq $expected -or $expected.Value -cnotmatch '^[a-f0-9]{64}$' -or
     (Hash (Join-Path $root $name)) -cne $expected.Value) { throw "File hash mismatch: $name" }
}
$out = [IO.Path]::GetFullPath($EvidenceDir)
if ($PreparedPrivateEvidenceDir) {
 $item=Get-Item -LiteralPath $out
 if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
     @(Get-ChildItem -LiteralPath $out -Force).Count -ne 0) { throw 'Prepared evidence directory not fresh' }
} elseif (Test-Path -LiteralPath $out) { throw 'Use a new evidence directory; preserve prior evidence' }
if ($out -ieq $root -or $out.StartsWith($root + [IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) {
 throw 'Evidence must not alter the package directory'
}
if (-not $PSCmdlet.ShouldProcess($out,'Run five independent CPU qualification measurements on this computer')) { return }
# The existing standalone qualifier rejects nested Job environments.
# Invoke directly, with raw stdout and separate stderr retained for every run.
$provisioner=Join-Path $root 'aegis-node-windows-host.exe'
if (-not $PreparedPrivateEvidenceDir) {
 & $provisioner 'prepare-trial-evidence' $out
 if ($LASTEXITCODE -ne 0) { throw 'Private evidence directory preparation failed; preserve state' }
}
function Prepare-EvidenceFile([string]$Name) {
 & $provisioner 'prepare-trial-file' $out $Name
 if ($LASTEXITCODE -ne 0) { throw 'Private evidence file preparation failed; preserve state' }
}
$tool = Join-Path $root 'qualify_cpu.exe'
$reports = @()
for ($i=1;$i -le 5;$i++) {
 $report = Join-Path $out ("report-{0}.json" -f $i)
 $stderr = Join-Path $out ("report-{0}.stderr.log" -f $i)
 if ((Hash $tool) -cne $m.sha256.'qualify_cpu.exe') { throw 'Qualifier changed' }
 # Create with an explicit user SID first; redirection writes the existing
 # empty files, not new default-owner objects. Preserve raw stdout/stderr.
 Prepare-EvidenceFile ("report-{0}.json" -f $i)
 Prepare-EvidenceFile ("report-{0}.stderr.log" -f $i)
 $p=Start-Process -FilePath $tool -NoNewWindow -Wait -PassThru -RedirectStandardOutput $report -RedirectStandardError $stderr
 if ($p.ExitCode -ne 0) { throw "Measurement $i failed; preserve evidence and reconcile" }
 $reports += $report
}
$aggregate = Join-Path $out 'qualification-aggregate.json'
$json=& (Join-Path $root 'aggregate-qualification.ps1') -Report $reports -ToolSource (Join-Path $root 'qualify_cpu.rs') -ExpectedToolSha256 $m.sha256.'qualify_cpu.rs' -ToolBinary $tool -ExpectedBinarySha256 $m.sha256.'qualify_cpu.exe'
$raw=[Text.Encoding]::UTF8.GetBytes(($json -join "`n"))
if ($raw.Length -eq 0 -or $raw.Length -gt 65536) { throw 'Invalid aggregate size' }
Prepare-EvidenceFile 'qualification-aggregate.json'
$f=[IO.File]::Open($aggregate,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::None)
try {
 if ($f.Length -ne 0) { throw 'Unexpected nonempty aggregate' }
 $f.Write($raw,0,$raw.Length); $f.Flush($true)
} finally { $f.Dispose() }
if ((Hash $manifestPath) -cne $ExpectedManifestSha256) { throw 'Manifest changed' }
[ordered]@{ build_manifest_sha256=$ExpectedManifestSha256
 qualification_aggregate_sha256=(Hash $aggregate)
 measurement_count=5; qualification_approved=$false; execution_enabled=$false } | ConvertTo-Json
