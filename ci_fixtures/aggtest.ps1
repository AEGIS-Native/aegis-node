$ErrorActionPreference='Continue'
$script='platform/windows/aggregate-qualification.ps1'
$tool='platform/windows/qualify_cpu.rs'
$sha=(Get-FileHash -LiteralPath $tool -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host ('TOOL_SHA256 '+$sha)
$f=@('job4','job5','job6','job7','job8') | ForEach-Object { 'ci_fixtures/'+$_+'.json' }
function Run($name,[string[]]$reports,[string]$expected){
  $o=''; $rc=0
  try{ $o=(& $script -Report $reports -ExpectedToolSha256 $expected -ToolSource $tool | Out-String) }catch{ $rc=1; $o=$_.Exception.Message }
  return @{ rc=$rc; out=$o }
}
$fail=0
function Check($name,$cond,$detail){ if($cond){ Write-Host ('PASS '+$name) } else { Write-Host ('FAIL '+$name+' :: '+$detail); $script:fail++ } }
$r=Run 'positive' $f $sha
$j=$null; try{ $j=$r.out | ConvertFrom-Json }catch{}
Check 'positive exit 0 and JSON' ($r.rc -eq 0 -and $j) ('rc='+$r.rc+' '+$r.out.Substring(0,[Math]::Min(300,$r.out.Length)))
if($j){
  Write-Host ('RESULT observe_stop_us='+$j.observe_stop_us+' burst_accounting_us='+$j.burst_accounting_us+' stop_margin_us='+$j.stop_margin_us+' minimum_reservation_us='+$j.minimum_reservation_us+' approved='+$j.qualification_approved+' count='+$j.measurement_count+' processors='+$j.processors+' rate='+$j.rate_basis_points)
  Check 'values 495274/1093750/3074846/4074846' ($j.observe_stop_us -eq 495274 -and $j.burst_accounting_us -eq 1093750 -and $j.stop_margin_us -eq 3074846 -and $j.minimum_reservation_us -eq 4074846) 'values differ'
  Check 'qualification_approved is false' ($j.qualification_approved -eq $false) 'not false'
}
$r=Run 'four' $f[0..3] $sha;                      Check 'reject fewer than five' ($r.rc -ne 0 -and $r.out -match 'at least five') $r.out
$r=Run 'dup' @($f[0],$f[1],$f[2],$f[3],'ci_fixtures/job4.json') $sha; Check 'reject duplicate path' ($r.rc -ne 0 -and $r.out -match 'Duplicate') $r.out
Copy-Item ci_fixtures/job4.json ci_fixtures/copy_of_job4.json
$r=Run 'duphash' @($f[1],$f[2],$f[3],$f[4],'ci_fixtures/copy_of_job4.json','ci_fixtures/job4.json') $sha; Check 'reject duplicate content' ($r.rc -ne 0 -and $r.out -match 'Duplicate') $r.out
$r=Run 'badhash' $f ('0'*64);                    Check 'reject wrong tool hash' ($r.rc -ne 0 -and $r.out -match 'hash mismatch') $r.out
$r=Run 'badfmt' $f 'ABC';                        Check 'reject invalid expected hash' ($r.rc -ne 0 -and $r.out -match 'Invalid expected') $r.out
(Get-Content ci_fixtures/job8.json -Raw).Replace('"processors":4','"processors":2') | Set-Content ci_fixtures/topo.json
$r=Run 'topo' @($f[0],$f[1],$f[2],$f[3],'ci_fixtures/topo.json') $sha;    Check 'reject topology mismatch' ($r.rc -ne 0 -and $r.out -match 'Topology') $r.out
(Get-Content ci_fixtures/job8.json -Raw).Replace('"rate_bp_readback":5000','"rate_bp_readback":4999') | Set-Content ci_fixtures/rate.json
$r=Run 'rate' @($f[0],$f[1],$f[2],$f[3],'ci_fixtures/rate.json') $sha;    Check 'reject rate readback mismatch' ($r.rc -ne 0 -and $r.out -match 'Rate readback') $r.out
Write-Host ('SUMMARY failures='+$fail)
exit $fail
