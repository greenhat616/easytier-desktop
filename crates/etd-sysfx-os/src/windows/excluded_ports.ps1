# netsh localizes headings and the footnote. The range table uses two
# dashed column headings, decimal endpoints and an optional administered '*'.
function Test-MagicDnsPortExcluded([string[]] $Lines) {
    $inTable = $false
    $reserved = $false
    foreach ($line in $Lines) {
        if (-not $inTable) {
            $inTable = $line -match '^\s*-+\s+-+\s*$'
            continue
        }
        if ($line -match '^\s*$|^\s*\*\s*-') { continue }
        if ($line -notmatch '^\s*([0-9]+)\s+([0-9]+)\s*\*?\s*$') {
            throw 'Invalid TCP exclusion table'
        }
        $first = [int]$Matches[1]
        $last = [int]$Matches[2]
        if ($first -gt $last -or $last -gt 65535) { throw 'Invalid TCP exclusion range' }
        if ($first -le 49813 -and 49813 -le $last) { $reserved = $true }
    }
    if (-not $inTable) { throw 'Missing TCP exclusion table' }
    return $reserved
}
