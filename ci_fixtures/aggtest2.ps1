$ErrorActionPreference='Continue'
$script='platform/windows/aggregate-qualification.ps1'
$src='platform/windows/qualify_cpu.rs'
$exe=Join-Path $env:RUNNER_TEMP 'pkg\AEGISNode-Windows-TEST-ONLY\qualify_cpu.exe'
$srcSha=(Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash.ToLowerInvariant()
$binSha=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host ('SRC_SHA256 '+$srcSha); Write-Host ('BIN_SHA256 '+$binSha)
$host1=('ab'*32); $host2=('cd'*32)
$old=@('job4','job5','job6','job7','job8')
function Make($name,$o,$mut){ $j=Get-Content ('ci_fixtures/'+$o+'.json') -Raw | ConvertFrom-Json
  $h=[ordered]@{ schema='aegis.windows.cpu-qualification.report.v2'; tool_source_sha256=$srcSha; tool_binary_sha256=$binSha; host_id=$host1 }
  foreach($p in $j.PSObject.Properties){ $h[$p.Name]=$p.Value }
  if($mut){ & $mut $h }
  $path='ci_fixtures/v2_'+$name+'.json'; ($h | ConvertTo-Json -Depth 4) | Set-Content $path; return $path }
$good=$old | ForEach-Object { Make $_ $_ $null }
function Run($reports,$es,$tb,$eb){
  $o=''; $rc=0
  try{ $o=(& $script -Report $reports -ExpectedToolSha256 $es -ToolSource $src -ExpectedBinarySha256 $eb -ToolBinary $tb | Out-String) }catch{ $rc=1; $o=$_.Exception.Message }
  return @{ rc=$rc; out=$o } }
$fail=0
function Check($n,$c,$d){ if($c){ Write-Host ('PASS '+$n) } else { Write-Host ('FAIL '+$n+' :: '+$d); $script:fail++ } }
$r=Run $good $srcSha $exe $binSha
$j=$null; try{ $j=$r.out | ConvertFrom-Json }catch{}
Check 'valid v2 set: exit 0' ($r.rc -eq 0 -and $j) ('rc='+$r.rc+' '+$r.out.Substring(0,[Math]::Min(300,$r.out.Length)))
if($j){ Write-Host ('RESULT schema='+$j.schema+' observe_stop_us='+$j.observe_stop_us+' burst_accounting_us='+$j.burst_accounting_us+' stop_margin_us='+$j.stop_margin_us+' minimum_reservation_us='+$j.minimum_reservation_us+' approved='+$j.qualification_approved+' count='+$j.measurement_count+' host='+$j.host_id)
  Check 'valid v2 numbers' ($j.observe_stop_us -eq 495274 -and $j.burst_accounting_us -eq 1093750 -and $j.stop_margin_us -eq 3074846 -and $j.minimum_reservation_us -eq 4074846 -and $j.qualification_approved -eq $false -and $j.schema -ceq 'aegis.windows.cpu-qualification.aggregate.v2') 'values differ' }
$r=Run $good[0..3] $srcSha $exe $binSha; Check 'reject fewer than five' ($r.rc -ne 0 -and $r.out -match 'at least five') $r.out
$r=Run $good ('0'*64) $exe $binSha; Check 'reject wrong expected source hash' ($r.rc -ne 0 -and $r.out -match 'source hash mismatch') $r.out
$r=Run $good $srcSha $exe ('0'*64); Check 'reject wrong expected binary hash' ($r.rc -ne 0 -and $r.out -match 'binary hash mismatch') $r.out
$r=Run $good $srcSha $src $binSha; Check 'reject a binary file that is not the qualifier' ($r.rc -ne 0 -and $r.out -match 'binary hash mismatch') $r.out
$m1=Make 'nohost' 'job8' { param($h) $h.Remove('host_id') }
$r=Run @($good[0..3]+$m1) $srcSha $exe $binSha; Check 'reject missing host identity' ($r.rc -ne 0 -and $r.out -match 'report identity') $r.out
$m2=Make 'zerohost' 'job8' { param($h) $h.host_id=('0'*64) }
$r=Run @($good[0..3]+$m2) $srcSha $exe $binSha; Check 'reject all-zero host identity' ($r.rc -ne 0 -and $r.out -match 'report identity') $r.out
$m3=Make 'mixhost' 'job8' { param($h) $h.host_id=$host2 }
$r=Run @($good[0..3]+$m3) $srcSha $exe $binSha; Check 'reject mixed host reports' ($r.rc -ne 0 -and $r.out -match 'Mixed host') $r.out
$m4=Make 'badsrc' 'job8' { param($h) $h.tool_source_sha256=('1'*64) }
$r=Run @($good[0..3]+$m4) $srcSha $exe $binSha; Check 'reject a report carrying another source hash' ($r.rc -ne 0 -and $r.out -match 'report identity') $r.out
$m5=Make 'badbin' 'job8' { param($h) $h.tool_binary_sha256=('2'*64) }
$r=Run @($good[0..3]+$m5) $srcSha $exe $binSha; Check 'reject a report carrying another binary hash' ($r.rc -ne 0 -and $r.out -match 'report identity') $r.out
$r=Run @($good[0..3]+'ci_fixtures/job8.json') $srcSha $exe $binSha; Check 'reject a legacy v1 report mixed in' ($r.rc -ne 0 -and $r.out -match 'report identity') $r.out
$m6=Make 'topo' 'job8' { param($h) $h.processors=2 }
$r=Run @($good[0..3]+$m6) $srcSha $exe $binSha; Check 'reject topology mismatch' ($r.rc -ne 0 -and $r.out -match 'Topology') $r.out
$r=Run @($good+$good[0]) $srcSha $exe $binSha; Check 'reject duplicate path' ($r.rc -ne 0 -and $r.out -match 'Duplicate') $r.out
Write-Host ('SUMMARY failures='+$fail)
exit $fail
