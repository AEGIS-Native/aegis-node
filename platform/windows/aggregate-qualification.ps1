# Offline aggregation of exact qualify_cpu v2 JSON stdout reports.
# Run only on owner-reviewed evidence from the same actual host and tool.
# Does not execute workers, install anything, or grant runtime authority.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string[]]$Report,
    [Parameter(Mandatory=$true)][string]$ExpectedToolSha256,
    [Parameter(Mandatory=$true)][string]$ToolSource
)
$ErrorActionPreference = 'Stop'
if ($Report.Count -lt 5) { throw 'Need at least five independent measurements' }
if ($ExpectedToolSha256 -cnotmatch '^[a-f0-9]{64}$') { throw 'Invalid expected source SHA256' }
if ((Get-FileHash -LiteralPath $ToolSource -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedToolSha256) {
    throw 'Qualification tool source hash mismatch'
}
$maxSafe = [decimal]9007199254740991
function Read-UInt($o, [string]$name, [decimal]$min, [decimal]$max) {
    $p = $o.PSObject.Properties[$name]
    if ($null -eq $p -or $null -eq $p.Value -or
        $p.Value -is [string] -or $p.Value -is [bool] -or
        $p.Value -is [array] -or $p.Value -is [pscustomobject]) { throw "Missing or invalid $name" }
    $n = [decimal]$p.Value
    if ($n -ne [decimal]::Truncate($n) -or $n -lt $min -or $n -gt $max) { throw "Invalid $name" }
    return $n
}
$seenPaths = @{}
$seenHashes = @{}
$seenTimes = @{}
$rows = @()
$processors = $null
$rate = $null
$worstObserve = [decimal]0
$worstBurst = [decimal]0
foreach ($file in $Report) {
    $item = Get-Item -LiteralPath $file
    if ($item.PSIsContainer -or $item.Length -gt 65536 -or $item.Length -eq 0) { throw 'Invalid report file' }
    $path = $item.FullName
    $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($seenPaths.ContainsKey($path) -or $seenHashes.ContainsKey($hash)) { throw 'Duplicate measurement' }
    $seenPaths[$path] = $true
    $seenHashes[$hash] = $true
    $v = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    if ($v -is [array] -or $v.unnested -isnot [bool] -or -not $v.unnested) { throw 'Unqualified or nested process' }
    $p = Read-UInt $v processors 1 64
    $r = Read-UInt $v rate_bp_set 1 10000
    $rb = Read-UInt $v rate_bp_readback 1 10000
    if ($r -ne $rb) { throw 'Rate readback mismatch' }
    if ($null -eq $processors) { $processors = $p; $rate = $r }
    if ($p -ne $processors -or $r -ne $rate) { throw 'Topology or rate mismatch' }
    $at = Read-UInt $v measured_at_ms 1 $maxSafe
    if ($seenTimes.ContainsKey([string]$at)) { throw 'Duplicate measurement timestamp' }
    $seenTimes[[string]$at] = $true
    $trials = Read-UInt $v trials 1 100000
    $obs = Read-UInt $v observe_stop_us_max 1 $maxSafe
    $period = Read-UInt $v poll_period_us_max 1 $maxSafe
    $both = Read-UInt $v observe_stop_with_period_us_max 1 $maxSafe
    $burst = Read-UInt $v burst_accounting_us_max 0 $maxSafe
    if ($both -ne ($obs + $period)) { throw 'Inconsistent poll/stop metric' }
    $worstObserve = [Math]::Max($worstObserve, $both)
    $worstBurst = [Math]::Max($worstBurst, $burst)
    $rows += [ordered]@{ sha256=$hash; measured_at_ms=[long]$at; trials=[int]$trials;
        observe_stop_with_period_us_max=[long]$both; burst_accounting_us_max=[long]$burst }
}
$observe = $worstObserve * 2
$burstBound = $worstBurst * 2
if ($burstBound -le 0) { throw 'No positive measured burst; cannot qualify' }
$margin = [Math]::Max([decimal]1000000, $observe * $processors + $burstBound)
$minimum = $margin + 1000000
if ($minimum -gt $maxSafe) { throw 'Envelope outside shared CPU profile bounds' }
[ordered]@{
    schema='aegis.windows.cpu-qualification.aggregate.v1'
    qualification_approved=$false
    requires_same_host_and_tool_attestation=$true
    tool_source_sha256=$ExpectedToolSha256
    measurement_count=$rows.Count
    multiplier=2
    processors=[int]$processors
    rate_basis_points=[int]$rate
    observe_stop_us=[long]$observe
    burst_accounting_us=[long]$burstBound
    stop_margin_us=[long]$margin
    minimum_reservation_us=[long]$minimum
    measurements=$rows
} | ConvertTo-Json -Depth 5
