# Pure parser tests: no network operations or subprocesses.
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../src/windows/excluded_ports.ps1"
$header = @('TCP', '起始端口      结束端口', '----------    --------')
foreach ($row in @('49813 49813 *', '49799 49813', '49813 49876', '49152 65535')) {
    if (-not (Test-MagicDnsPortExcluded ($header + $row))) { throw 'missed excluded port' }
}
if (Test-MagicDnsPortExcluded ($header + @(' 49000   49812 ', '49814 49913', '* - Administered port exclusions.'))) {
    throw 'matched an adjacent range'
}
if (Test-MagicDnsPortExcluded $header) { throw 'matched an empty range table' }
foreach ($bad in @('50100 49800', '49800 unknown', '65500 65536')) {
    $rejected = $false
    try { $null = Test-MagicDnsPortExcluded ($header + $bad) } catch { $rejected = $true }
    if (-not $rejected) { throw 'accepted an invalid range' }
}
$rejected = $false
try { $null = Test-MagicDnsPortExcluded @('unexpected output') } catch { $rejected = $true }
if (-not $rejected) { throw 'accepted a missing range table' }
