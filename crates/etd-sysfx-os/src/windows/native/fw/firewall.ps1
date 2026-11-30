# The firewall fallback's script (doc#27 section 4.3). Constant: it is sent
# as it is, and request data arrives as JSON on standard input, one request
# per line, never as script text. Every answer is one line of UTF-8 JSON.
#
# No module is autoloaded: autoloading searches the user's Documents module
# directory (a known folder HKCU can redirect) and reads the module analysis
# cache. The two modules used are imported by absolute path.
$PSModuleAutoLoadingPreference = 'None'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# Microsoft.PowerShell.Utility: ConvertFrom-Json, ConvertTo-Json
# NetSecurity: Get-NetFirewallRule, Get-NetFirewallApplicationFilter, Remove-NetFirewallRule
Import-Module -Name ([IO.Path]::Combine($PSHOME,'Modules','Microsoft.PowerShell.Utility','Microsoft.PowerShell.Utility.psd1'))
Import-Module -Name ([IO.Path]::Combine([Environment]::SystemDirectory,'WindowsPowerShell','v1.0','Modules','NetSecurity','NetSecurity.psd1'))
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$programRule = '^EasyTier (?:[A-Za-z]:\\|\\\\).+ \((Inbound|Outbound)\)$'
function Program($rule) {
    $a = @($rule | Get-NetFirewallApplicationFilter)
    if ($a.Count -ne 1) { throw 'Ambiguous firewall application condition' }
    return [string]$a[0].Program
}
# Every rule of the persistent store as it is, whatever its state: the host
# decides what can be relied on, with the rules of the native path. The
# application condition costs a query per rule, so it is read only where the
# host uses it: for the rule on record and for program rules.
function Rules {
    Get-NetFirewallRule -PolicyStore PersistentStore | ForEach-Object {
        $row = @{id=$_.Name;name=$_.DisplayName;group=$_.Group;direction=[int]$_.Direction;status=[uint32]$_.StatusCode;owner=$_.Owner;program=$null;bad=$false}
        try {
            if ($_.Name -eq $q.id -or $_.DisplayName -match $programRule) { $row.program = Program $_ }
        } catch { $row.bad = $true }
        $row
    }
}
# Delete the one rule with the recorded id, after the same checks the host
# made on the listing. A message starting with "changed:" says the rule is
# no longer the recorded one.
function Remove {
    $r = @(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.Name -eq $q.id -and $_.DisplayName -eq $q.name -and (!$q.group -or $_.Group -eq $q.group) })
    if ($r.Count -ne 1) { throw 'changed: the rule is not the one that was recorded (id, name or group differ)' }
    if ($q.program) {
        if ((Program $r[0]).Replace('\\?\','') -ine $q.program -or $r[0].Direction.ToString() -ine $q.direction) { throw "changed: the rule's program or direction is not the one that was recorded" }
    }
    $r[0] | Remove-NetFirewallRule -ErrorAction Stop
    return 'removed'
}
function Execute-Request {
    switch ($q.op) {
        'rules' { return @(Rules) }
        'delete' { return Remove }
        #@ci
        default { throw 'Unknown operation' }
    }
}
while ($null -ne ($line = [Console]::In.ReadLine())) {
    $response = try {
        $script:q = ConvertFrom-Json $line
        $result = Execute-Request
        @{result=@($result | Where-Object { $null -ne $_ })}
    } catch { @{error=[string]$_.Exception.Message} }
    [Console]::Out.WriteLine((ConvertTo-Json -InputObject $response -Depth 6 -Compress))
    [Console]::Out.Flush()
}
exit 0
