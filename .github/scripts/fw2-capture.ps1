# doc#27 Phase 2 (T-11, T-16, T-17, T-18): what the shells of the firewall
# fallback did in one Process Monitor capture. The test notes each shell it
# started in <Out>\<Name>-pids.tsv (pid, shell, variant, judged, note); for
# each of them this lists every file operation below -Roots, every image
# loaded from outside Windows and the shell's own folder, every access to
# HKCU's .NET Framework key and every COM lookup that a user hive answered.
# Writes <Name>-shells.txt and <Name>-shell-events.csv to -Out.
# Exit 1: a judged shell did something below -Roots (unless -ReportOnly).
param(
  [Parameter(Mandatory)][string]$Name,
  # Directories a user controls in this capture.
  [Parameter(Mandatory)][string[]]$Roots,
  [switch]$ReportOnly,
  [string]$Procmon = 'C:\pm\Procmon64.exe',
  [string]$Out = 'C:\pm\out'
)
$ErrorActionPreference = 'Stop'
& $Procmon /AcceptEula /Terminate
Start-Sleep -Seconds 5
$verdict = [System.Collections.Generic.List[string]]::new()
$notes = "$Out\$Name-pids.tsv"
if (-not (Test-Path $notes)) {
  $verdict.Add("FAIL: [$Name] the test left no $notes")
  $verdict | Tee-Object "$Out\$Name-shells.txt" | Write-Host
  exit 1
}
Start-Process $Procmon -ArgumentList '/AcceptEula','/Quiet','/OpenLog',"C:\pm\$Name.pml",'/SaveAs',"C:\pm\$Name.csv" -Wait
$rows = Import-Csv "C:\pm\$Name.csv"
Remove-Item "C:\pm\$Name.csv"
$shells = @(Get-Content $notes | Where-Object { $_ } | ForEach-Object {
    $shellPid, $shell, $variant, $judged, $note = $_ -split "`t", 5
    [pscustomobject]@{ Pid = $shellPid; Shell = $shell; Variant = $variant; Judged = ($judged -eq 'true'); Note = $note }
  })
$byPid = @{}
foreach ($s in $shells) { $byPid[$s.Pid] = $s }
$ours = @($rows | Where-Object { $byPid.ContainsKey($_.PID) -and $_.'Process Name' -match '^(pwsh|powershell)\.exe$' })
$ours | Export-Csv "$Out\$Name-shell-events.csv" -NoTypeInformation
$verdict.Add("[$Name] events: $($rows.Count) captured, $($ours.Count) by $($shells.Count) shells")
$below = { param($path) foreach ($root in $Roots) { if ($path.StartsWith($root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) -or $path -ieq $root.TrimEnd('\')) { return $true } } $false }
$windows = $env:SystemRoot.TrimEnd('\') + '\'
$trusted = @("$($windows)System32\", "$($windows)WinSxS\", "$($windows)Microsoft.NET\", "$($windows)assembly\", "$env:ProgramFiles\PowerShell\")
$userHive = '^(HKCU|HKU\\[^\\]+)(?=\\|$)'
function Add-Group($title, $events, $show) {
  $lines = @($events | ForEach-Object $show | Group-Object | Sort-Object Name | ForEach-Object { '{0,7}  {1}' -f $_.Count, $_.Name })
  $script:verdict.Add("    ${title}: $(@($events).Count)")
  $lines | ForEach-Object { $script:verdict.Add("    $_") }
}
foreach ($s in $shells) {
  $mine = @($ours | Where-Object { $_.PID -eq $s.Pid })
  $verdict.Add("  $($s.Shell) $($s.Variant) (pid $($s.Pid), judged: $($s.Judged)): $($mine.Count) events; $($s.Note)")
  if ($mine.Count -eq 0) { $verdict.Add("FAIL: no events by $($s.Shell) $($s.Variant)"); continue }
  $files = @($mine | Where-Object { $_.Operation -notlike 'Reg*' -and (& $below $_.Path) })
  $done = @($files | Where-Object { $_.Result -eq 'SUCCESS' -or $_.Operation -eq 'Load Image' })
  $written = @($done | Where-Object { $_.Operation -in 'WriteFile','SetEndOfFileInformationFile','SetRenameInformationFile','SetDispositionInformationFile' -or $_.Detail -match 'OpenResult: (Created|Overwritten|Superseded)' })
  $loads = @($mine | Where-Object { $_.Operation -eq 'Load Image' })
  $foreign = @($loads | Where-Object { $p = $_.Path; -not ($trusted | Where-Object { $p.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }) })
  $reg = @($mine | Where-Object { $_.Operation -like 'Reg*' -and $_.Path -match $userHive })
  $netfx = @($reg | Where-Object { $_.Path -match '\\Software\\Microsoft\\\.NETFramework(\\|$)' })
  $com = @($reg | Where-Object { $_.Path -match '(Classes)\\(CLSID|Interface|AppID|TypeLib)\\' -and $_.Result -eq 'SUCCESS' })
  Add-Group 'operations that succeeded below the user-controlled directories' $done { "$($_.Operation) $($_.Path)" }
  Add-Group 'of those, creations and writes' $written { "$($_.Operation) $($_.Path) $($_.Detail -replace ',.*OpenResult', ' OpenResult')" }
  Add-Group 'operations that failed there' @($files | Where-Object { $_ -notin $done }) { "$($_.Operation) $($_.Path) $($_.Result)" }
  Add-Group 'images loaded from outside Windows and the shell''s folder' $foreign { $_.Path }
  Add-Group 'accesses to the user''s .NET Framework key' $netfx { "$($_.Operation) $($_.Path -replace $userHive, 'HKCU') $($_.Result)" }
  Add-Group 'COM lookups a user hive answered' $com { "$($_.Operation) $($_.Path -replace $userHive, 'HKCU')" }
  if ($s.Judged -and -not $ReportOnly -and $done.Count -gt 0) {
    $verdict.Add("FAIL: $($s.Shell) as the product starts it did $($done.Count) operations below the user-controlled directories")
  }
}
$verdict | Out-File "$Out\$Name-shells.txt"
$verdict | Write-Host
if ($verdict | Where-Object { $_ -like 'FAIL:*' }) { exit 1 }
exit 0
