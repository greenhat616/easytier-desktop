# Match only synthetic proof markers on the disposable runner. The pipe contains
# per-channel counts, probe identifiers and fixed error codes, never event data.
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_ACTIONS -ne 'true' -or
    $env:ETD_G2_CI -ne '1' -or $env:GITHUB_REF_NAME -cnotin @('wbs/CA-windows-key-proof','wbs/CB-windows-network-proof') -or
    $env:RUNNER_ARCH -ne 'X64') { exit 2 }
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
    $productProvider = 'EasyTier|^etd-(host|ctl|core)($|[-.])'
    foreach ($name in $session.GetProviderNames()) {
        if ($name -notmatch $productProvider) { continue }
        $provider = [System.Diagnostics.Eventing.Reader.ProviderMetadata]::new($name)
        try {
            foreach ($link in $provider.LogLinks) {
                if ($link.LogName -ne 'Security') { [void]$required.Add($link.LogName) }
            }
        } finally { $provider.Dispose() }
    }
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
    foreach ($log in $required) {
        $summary = [ordered]@{channel=$log; state='read'; records=0; bytes=0
            unformatted=0; scm=0; hits=0; probes=@(); sentinelXml=0; sentinelMessage=0; sentinelBinary=0}
        try {
            $query = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new($log, 'LogName', $queryText)
            $reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
            try {
                while ($null -ne ($record = $reader.ReadEvent())) {
                    try {
                        $providerName = $record.ProviderName
                        $isControl = ($log -eq 'Application' -and $providerName -eq 'ETDProofApplication' -and
                                      $record.Id -in 147,148) -or
                                     ($log -eq 'System' -and $providerName -eq 'ETDProofSystem' -and $record.Id -eq 147)
                        $isScm = $log -eq 'System' -and $providerName -eq 'Service Control Manager'
                        if (!$isControl -and !$isScm -and $providerName -notmatch $productProvider) { continue }
                        $xml = $record.ToXml()
                        $document = [xml]$xml
                        $nodes = $document.SelectNodes('//text()|//@*')
                        if ($isScm) {
                            if (!($nodes | Where-Object { $_.Value -in 'easytier-desk-host','EasyTier Desktop Host' })) {
                                continue
                            }
                            $summary.scm++
                        }
                        $message = $null
                        try { $message = $record.FormatDescription() } catch {}
                        if ($null -eq $message) { $summary.unformatted++ }
                        $summary.records++
                        $summary.bytes += [Text.Encoding]::UTF8.GetByteCount($xml)
                        $matched = $matcher.ContainsText($xml) -or $matcher.ContainsText($message)
                        $isProbe = $isControl -and $record.Id -eq 147
                        foreach ($node in $nodes) {
                            $value = $node.Value
                            if ($matcher.ContainsText($value)) { $matched = $true }
                            if ($isProbe -and $value -cin $inputData.probes) { $summary.probes += $value }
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
