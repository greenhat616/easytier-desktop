# Match only synthetic proof markers on the disposable runner. The pipe contains
# per-channel counts, probe identifiers and fixed error codes, never event data.
param([Parameter(Mandatory)][string]$Mode)
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_ACTIONS -ne 'true' -or
    $env:ETD_G2_CI -ne '1' -or $env:GITHUB_REF_NAME -ne 'wbs/CA-windows-key-proof' -or
    $env:RUNNER_ARCH -ne 'X64' -or $Mode -notin 'required','full') { exit 2 }
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
try {
    # Keep the exact UTC bounds in the Event Log XPath. PowerShell's default
    # JSON date conversion interpolates DateTime using a locale-specific format.
    $inputData = [Console]::In.ReadToEnd() | ConvertFrom-Json -DateKind String
    $utcBound = '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$'
    if ($inputData.start -cnotmatch $utcBound -or $inputData.end -cnotmatch $utcBound -or
        [string]::CompareOrdinal($inputData.start, $inputData.end) -gt 0) { throw 'Invalid UTC window' }
    $session = [System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession
    $required = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($name in $inputData.channels) { [void]$required.Add($name) }
    foreach ($name in $session.GetProviderNames()) {
        if ($name -notmatch 'EasyTier|^etd-host($|[-.])' -and $name -ne 'Service Control Manager') { continue }
        $provider = [System.Diagnostics.Eventing.Reader.ProviderMetadata]::new($name)
        try {
            foreach ($link in $provider.LogLinks) { [void]$required.Add($link.LogName) }
        } finally { $provider.Dispose() }
    }
    $logs = [Collections.Generic.HashSet[string]]::new($required, [StringComparer]::OrdinalIgnoreCase)
    if ($Mode -eq 'full') { $logs.UnionWith($session.GetLogNames()) }

    Add-Type -TypeDefinition @"
using System;
using System.Text;
public class ProofMarkers {
    private readonly byte[][] patterns;
    public ProofMarkers(string[] encoded) {
        patterns = Array.ConvertAll(encoded, Convert.FromBase64String);
        foreach (var p in patterns) if (p.Length == 0) throw new ArgumentException();
    }
    public bool ContainsBytes(byte[] data) {
        foreach (var p in patterns) if (data.AsSpan().IndexOf(p) >= 0) return true;
        return false;
    }
    public bool ContainsText(string value) {
        return value != null && ContainsBytes(Encoding.UTF8.GetBytes(value));
    }
}
"@
    $matcher = [ProofMarkers]::new([string[]]$inputData.patterns)
    $binaryMatcher = [ProofMarkers]::new([string[]]$inputData.binaryPatterns)
    $queryText = "*[System[TimeCreated[@SystemTime >= '$($inputData.start)' and @SystemTime <= '$($inputData.end)']]]"
    foreach ($log in $logs) {
        $mustRead = $required.Contains($log)
        $summary = [ordered]@{channel=$log; required=$mustRead; state='read'; records=0; bytes=0
            unformatted=0; scm=0; hits=0; probes=@(); sentinelXml=0; sentinelMessage=0; sentinelBinary=0}
        try {
            if (!$mustRead) {
                $config = [System.Diagnostics.Eventing.Reader.EventLogConfiguration]::new($log)
                try { if (!$config.IsEnabled) { continue } } finally { $config.Dispose() }
            }
            $query = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new($log, 'LogName', $queryText)
            $reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
            try {
                while ($null -ne ($record = $reader.ReadEvent())) {
                    try {
                        $xml = $record.ToXml()
                        $message = $null
                        try { $message = $record.FormatDescription() } catch {}
                        if ($null -eq $message) { $summary.unformatted++ }
                        $summary.records++
                        $summary.bytes += [Text.Encoding]::UTF8.GetByteCount($xml)
                        $matched = $matcher.ContainsText($xml) -or $matcher.ContainsText($message)
                        $isProbe = $record.Id -eq 147 -and (
                            ($log -eq 'Application' -and $record.ProviderName -eq 'ETDProofApplication') -or
                            ($log -eq 'System' -and $record.ProviderName -eq 'ETDProofSystem'))
                        $isScm = $log -eq 'System' -and $record.ProviderName -eq 'Service Control Manager'
                        # Decode XML escapes in attributes and text as well as scanning the raw XML.
                        $document = [xml]$xml
                        foreach ($node in $document.SelectNodes('//text()|//@*')) {
                            $value = $node.Value
                            if ($matcher.ContainsText($value)) { $matched = $true }
                            if ($isProbe -and $value -cin $inputData.probes) { $summary.probes += $value }
                            if ($isScm -and $value -in 'easytier-desk-host','EasyTier Desktop Host') {
                                $summary.scm++
                                $isScm = $false
                            }
                        }
                        $binaryHit = $false
                        foreach ($binary in $document.SelectNodes("//*[local-name()='Binary']")) {
                            $hexValue = $binary.InnerText
                            if ($hexValue -match '^([0-9a-fA-F]{2})+$' -and
                                $binaryMatcher.ContainsBytes([Convert]::FromHexString($hexValue))) {
                                $binaryHit = $true
                            }
                        }
                        foreach ($property in $record.Properties) {
                            if ($property.Value -is [byte[]] -and $binaryMatcher.ContainsBytes($property.Value)) {
                                $binaryHit = $true
                            }
                        }
                        if ($binaryHit -and $inputData.sentinel -and $log -eq 'Application' -and
                            $record.Id -eq 148 -and $record.ProviderName -eq 'ETDProofApplication') {
                            $summary.sentinelBinary++
                        }
                        if ($matched -or $binaryHit) { $summary.hits++ }
                        if ($isProbe -and $inputData.sentinel) {
                            if ($matcher.ContainsText($xml)) { $summary.sentinelXml++ }
                            if ($matcher.ContainsText($message)) { $summary.sentinelMessage++ }
                        }
                    } finally { $record.Dispose() }
                }
                foreach ($status in $reader.LogStatus) {
                    if ($status.StatusCode -ne 0) { throw 'Incomplete event query' }
                }
            } finally { $reader.Dispose() }
        } catch {
            $summary.state = 'unreadable'
        }
        [Console]::WriteLine(($summary | ConvertTo-Json -Compress))
    }
    [Console]::WriteLine('{"complete":true}')
} catch { exit 1 }
