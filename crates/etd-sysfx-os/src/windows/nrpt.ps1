# Read-only preflight for the pinned kernel's NrptRule::policy_check. Names
# are JSON data on stdin. Never emit namespaces, policy rows or server IPs.
$ErrorActionPreference = 'Stop'
try {
    [Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
    $request = [Console]::In.ReadToEnd()
    $netsh = [IO.Path]::Combine([Environment]::SystemDirectory, 'netsh.exe')
    $info = [Diagnostics.ProcessStartInfo]::new($netsh, 'interface ipv4 show excludedportrange protocol=tcp store=active')
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $process = [Diagnostics.Process]::Start($info)
    try {
        $output = $process.StandardOutput.ReadToEndAsync()
        if (-not $process.WaitForExit(4000)) {
            $process.Kill()
            $process.WaitForExit()
            exit 1
        }
        if ($process.ExitCode -ne 0) { exit 1 }
        $ranges = $output.GetAwaiter().GetResult() -split '\r?\n'
    } finally {
        $process.Dispose()
    }
    if (Test-MagicDnsPortExcluded $ranges) { exit 22 }
    $env:PSModulePath = "$PSHOME\Modules"
    Import-Module "$PSHOME\Modules\Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1"
    Import-Module "$PSHOME\Modules\DnsClient\DnsClient.psd1"
    $names = ConvertFrom-Json -InputObject $request
    $effective = @(DnsClient\Get-DnsClientNrptPolicy -Effective -ErrorAction Stop)
    foreach ($policy in $effective) {
        foreach ($namespace in $policy.Namespace) {
            $name = $namespace.Trim('.')
            foreach ($domain in $names) {
                if ($name -eq $domain -or $name.EndsWith('.' + $domain, [StringComparison]::OrdinalIgnoreCase)) {
                    $servers = @($policy.NameServers | ForEach-Object { ([ipaddress] $_).ToString() } | Sort-Object -Unique)
                    if (($servers -join ';') -ne '100.100.100.101') { exit 21 }
                }
            }
        }
    }
    exit 20
} catch {
    exit 1
}
