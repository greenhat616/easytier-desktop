# Pipe event data to the local proof scanner only. Never print it to CI.
param([Parameter(Mandatory)][string]$WindowStart, [Parameter(Mandatory)][string]$Channels)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
try {
    $session = [System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession
    $logs = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($name in ($Channels | ConvertFrom-Json)) { [void]$logs.Add($name) }
    foreach ($name in $session.GetProviderNames()) {
        if ($name -notmatch 'EasyTier|^etd-host($|[-.])') { continue }
        $provider = [System.Diagnostics.Eventing.Reader.ProviderMetadata]::new($name)
        try {
            foreach ($link in $provider.LogLinks) { [void]$logs.Add($link.LogName) }
        } finally { $provider.Dispose() }
    }
    foreach ($log in $logs) {
        # A record from each discovered channel header distinguishes an empty log from a failed read.
        [Console]::WriteLine((@{channel=$log} | ConvertTo-Json -Compress))
        $query = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new($log, 'LogName',
            "*[System[TimeCreated[@SystemTime >= '$WindowStart']]]")
        $reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
        try {
            while ($null -ne ($record = $reader.ReadEvent())) {
                try {
                    $xml = $record.ToXml()
                    $message = $record.FormatDescription()
                    [Console]::WriteLine((@{
                        channel=$log; provider=$record.ProviderName; id=$record.Id
                        xml=$xml; message=$message
                    } | ConvertTo-Json -Compress))
                } finally { $record.Dispose() }
            }
            foreach ($status in $reader.LogStatus) {
                if ($status.StatusCode -ne 0) { throw 'Incomplete event query' }
            }
        } finally { $reader.Dispose() }
    }
} catch { exit 1 }
