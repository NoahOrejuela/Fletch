# Windows evidence and response for Fletch, using only what ships with Windows (PowerShell 5.1 or later).
# Called by host.py:  windows.ps1 ACTION HOST [A] [B] [C] [D]
#
# Every action prints one line per fact, in the form the skills' Check patterns read. A source that is missing or
# cannot be read is said so in words: silence must never look like "nothing happened".
# Reading the Security log, other users' processes and Defender's exclusions needs an elevated prompt.

param(
    [Parameter(Mandatory = $true)][string]$Action,
    [Parameter(Mandatory = $true)][string]$Target,
    [string]$A = 'any', [string]$B = '', [string]$C = '', [string]$D = ''
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Import-Module Microsoft.PowerShell.Management, Microsoft.PowerShell.Utility   # by name: looking them up by command scans every module
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch { }

# -- shared by every action; sent along when the host is another machine ---------------------------------------------
$Common = {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $Me = [Environment]::MachineName.ToLower()
    $Store = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Fletch'

    function Clean($Value, [int]$Max = 300) {   # evidence is attacker-controlled: one line, no stray quotes, bounded
        $s = ("$Value" -replace '[\x00-\x1f\x7f]+', ' ' -replace '"', "'").Trim()
        if ($s.Length -gt $Max) { $s = $s.Substring(0, $Max) + '...' }
        $s
    }
    function Stamp($When) {
        if ($null -eq $When -or ([datetime]$When).Year -lt 1980) { return '' }   # Windows' zero is 1601
        ([datetime]$When).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
    function Row([string]$Head, $Fields) {      # Head key="value" ..., empty values left out
        $parts = @($Head)
        foreach ($k in $Fields.Keys) {
            $max = 300
            if ($k -eq 'ScriptBlock') { $max = 1500 }
            $v = Clean $Fields[$k] $max
            if ($v -eq '' -or $v -eq '-') { continue }
            if ($v -match '^[0-9.:]+$') { $parts += "$k=$v" } else { $parts += "$k=""$v""" }
        }
        $parts -join ' '
    }
    function Try-Section([string]$What, [scriptblock]$Body) {
        try {
            $rows = @(& $Body)
            if ($rows.Count) { $rows } else { "${What}: none found" }
        } catch { "${What}: COULD NOT READ: $(Clean $_.Exception.Message)" }
    }
    function Has-Text($Text, [string]$Want) {
        $Want -eq 'any' -or "$Text".IndexOf($Want, [StringComparison]::OrdinalIgnoreCase) -ge 0
    }
    # The firewall through its COM interface: the NetSecurity cmdlets took over 30 s for one rule on a small machine
    function Firewall { New-Object -ComObject HNetCfg.FwPolicy2 }
    function Firewall-Off($Fw) {                 # why local rules would not be enforced; '' when they are
        $why = @()
        foreach ($t in @{ N = 1; Name = 'Domain' }, @{ N = 2; Name = 'Private' }, @{ N = 4; Name = 'Public' }) {
            if (($Fw.CurrentProfileTypes -band $t.N) -and -not $Fw.FirewallEnabled($t.N)) { $why += "the $($t.Name) firewall profile is off" }
        }
        if ($Fw.LocalPolicyModifyState -eq 1) { $why += 'group policy overrides local rules' }
        $why -join '; '
    }
    function Firewall-Rule($Fw, [string]$Name) { try { $Fw.Rules.Item($Name) } catch { } }   # throws when there is none
    function Protected-Service([string]$Name) {  # Windows, its security and the way back in stop working without these
        $Name -match '^(RpcSs|RpcEptMapper|DcomLaunch|LSM|SamSs|Netlogon|NTDS|DNS|Kdc|KeyIso|EventLog|Schedule|Winmgmt|WinRM|mpssvc|BFE|Dnscache|Dhcp|nsi|LanmanServer|LanmanWorkstation|gpsvc|ProfSvc|PlugPlay|Power|CryptSvc|TrustedInstaller|WinDefend|WdNisSvc|Sense|wscsvc|Sysmon.*|MpsSvc)$'
    }
    function Get-Task([string]$Full) {
        $cut = $Full.LastIndexOf('\')
        @(Get-ScheduledTask -TaskPath $Full.Substring(0, $cut + 1) -TaskName $Full.Substring($cut + 1))[0]
    }
    function Quarantine-Record([string]$Path) {
        if (-not (Test-Path -LiteralPath $Store)) { return }
        $dir = Private-Store 'quarantine'
        Get-ChildItem -LiteralPath $dir -Filter '*.json' | Sort-Object LastWriteTimeUtc -Descending | ForEach-Object {
            $r = Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json
            if ($r.path -eq $Path) { [pscustomobject]@{ path = $r.path; sha256 = $r.sha256; held = $r.held; record = $_.FullName } }
        } | Select-Object -First 1
    }
    function Private-Store([string]$Name) {
        # Any user may create folders in ProgramData, and restore writes where a record says: so the store must belong
        # to administrators, and one that somebody else made first is never trusted.
        if (-not (Test-Path -LiteralPath $Store)) {
            New-Item -ItemType Directory -Path $Store | Out-Null
            & icacls.exe $Store /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
            $bad = $LASTEXITCODE
            & icacls.exe $Store /setowner '*S-1-5-32-544' | Out-Null
            if ($bad -or $LASTEXITCODE) { throw "could not restrict $Store to administrators" }
        }
        $owner = (Get-Acl -LiteralPath $Store).GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($owner -notin 'S-1-5-32-544', 'S-1-5-18') { throw "refused: $Store belongs to $owner, not to administrators. Look at who made it, then remove it" }
        $dir = Join-Path $Store $Name
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
        $dir
    }
    function Not-Elevated {
        try { -not (New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
        catch { $false }
    }
}

$Actions = @{}

# -- evidence -------------------------------------------------------------------------------------------------------
# processes HOST TEXT|any
$Actions['processes'] = {
    $want = $p.A
    $all = @(Get-CimInstance Win32_Process)
    $byId = @{}; foreach ($x in $all) { $byId[[int]$x.ProcessId] = $x }
    $owner = @{}
    try { Get-Process -IncludeUserName | ForEach-Object { $owner[[int]$_.Id] = $_.UserName } }
    catch { 'note: process owners need an elevated prompt' }
    $hits = @($all | Where-Object { (Has-Text $_.Name $want) -or (Has-Text $_.ExecutablePath $want) -or (Has-Text $_.CommandLine $want) -or "$($_.ProcessId)" -eq $want } | Sort-Object CreationDate)
    foreach ($x in ($hits | Select-Object -Last 200)) {
        $up = $byId[[int]$x.ParentProcessId]
        $parent = 'exited'                       # a parent younger than its child is a reused process id
        if ($up -and $up.CreationDate -le $x.CreationDate) { $parent = $up.Name }
        $image = $x.ExecutablePath; if (-not $image) { $image = $x.Name }
        Row "$(Stamp $x.CreationDate) $Me process" ([ordered]@{ pid = $x.ProcessId; ppid = $x.ParentProcessId
            Image = $image; Parent = $parent; User = $owner[[int]$x.ProcessId]; CommandLine = $x.CommandLine })
    }
    "$($hits.Count) of $($all.Count) running processes match '$(Clean $want)'" + $(if ($hits.Count -gt 200) { '; the newest 200 are shown' })
}

# connections HOST TEXT|any
$Actions['connections'] = {
    $want = $p.A
    $procs = @{}; Get-CimInstance Win32_Process | ForEach-Object { $procs[[int]$_.ProcessId] = $_ }
    $names = @{}; try { Get-DnsClientCache | ForEach-Object { if ($_.Data) { $names["$($_.Data)"] = $_.Entry } } } catch { }
    $rows = @(Get-NetTCPConnection | Where-Object { "$($_.State)" -ne 'Bound' } |
        Sort-Object @{ Expression = { "$($_.State)" -eq 'Listen' } }, RemoteAddress | ForEach-Object {
            $x = $procs[[int]$_.OwningProcess]
            $image = ''; if ($x) { $image = $x.ExecutablePath; if (-not $image) { $image = $x.Name } }
            Row "$(Stamp $_.CreationTime) $Me connection" ([ordered]@{ State = $_.State; Image = $image; pid = $_.OwningProcess
                Local = "$($_.LocalAddress) port $($_.LocalPort)"; DestinationIp = $_.RemoteAddress; DestinationPort = $_.RemotePort
                Name = $names["$($_.RemoteAddress)"] })
        } | Where-Object { Has-Text $_ $want })
    $rows | Select-Object -First 200
    "$($rows.Count) TCP connections and listeners match '$(Clean $want)' right now; earlier ones are in host_events kind=network" + $(if ($rows.Count -gt 200) { '; 200 are shown' })
}

# events HOST KIND HOURS TEXT|any LIMIT
$Actions['events'] = {
    $sec = 'Security'; $sys = 'Microsoft-Windows-Sysmon/Operational'
    $kinds = @{
        privilege      = @(, @($sec, 4672))
        logon          = @(, @($sec, 4624, 4648))
        failed_logon   = @(@($sec, 4625, 4771, 4776), @($sec, 4740))
        account_change = @(@($sec, 4720, 4722, 4724, 4725, 4726, 4728, 4732, 4738, 4756), @($sec, 4719))
        service        = @(@('System', 7045), @($sec, 4697))
        task           = @(@($sec, 4698, 4702), @('Microsoft-Windows-TaskScheduler/Operational', 106, 140))
        process        = @(@($sys, 1), @($sec, 4688))
        network        = @(, @($sys, 3))
        dns            = @(, @($sys, 22))
        file           = @(@($sys, 11, 15), @($sys, 23, 26))
        registry       = @(, @($sys, 12, 13, 14))
        process_access = @(, @($sys, 8, 10))
        powershell     = @(@('Microsoft-Windows-PowerShell/Operational', 4104), @('Windows PowerShell', 400))
        wmi            = @(@($sys, 19, 20, 21), @('Microsoft-Windows-WMI-Activity/Operational', 5861))
        antivirus      = @(, @('Microsoft-Windows-Windows Defender/Operational', 1006, 1116, 1117, 1121, 5001, 5007, 5010, 5012, 5013))
        rdp            = @(, @('Microsoft-Windows-TerminalServices-LocalSessionManager/Operational', 21, 24, 25))
        log_cleared    = @(@($sec, 1102), @('System', 104))
    }
    $label = @{ 1 = 'ProcessCreate'; 3 = 'NetworkConnect'; 8 = 'CreateRemoteThread'; 10 = 'ProcessAccess'; 11 = 'FileCreate'; 12 = 'RegistryEvent'; 13 = 'RegistryValueSet'
        14 = 'RegistryRename'; 15 = 'FileCreateStreamHash'; 19 = 'WmiFilter'; 20 = 'WmiConsumer'; 21 = 'WmiBinding'; 22 = 'DnsQuery'; 23 = 'FileDelete'; 26 = 'FileDelete' }
    # the fields worth a model's time, in the order they are printed
    $keep = 'Image', 'SourceImage', 'TargetImage', 'GrantedAccess', 'NewProcessName', 'CommandLine', 'ProcessCommandLine', 'ParentImage', 'ParentProcessName', 'ParentCommandLine',
        'User', 'TargetUserName', 'TargetDomainName', 'MemberName', 'MemberSid', 'SubjectUserName', 'LogonType', 'IpAddress', 'WorkstationName', 'Workstation', 'AuthenticationPackageName', 'Status', 'SubStatus',
        'DestinationIp', 'DestinationPort', 'DestinationHostname', 'Initiated', 'QueryName', 'QueryResults', 'TargetFilename', 'TargetObject', 'Details', 'Hashes',
        'ServiceName', 'ImagePath', 'ServiceFileName', 'StartType', 'AccountName', 'TaskName', 'UserContext', 'TaskContent', 'ScriptBlockText', 'Path', 'HostApplication',
        'Threat Name', 'Process Name', 'Detection User', 'Action Name', 'Old Value', 'New Value', 'Operation', 'Consumer', 'Query', 'Destination', 'PossibleCause', 'Address', 'SessionID', 'Channel'
    $kind = $p.A; $hours = [int]$p.B; $want = $p.C; $limit = [int]$p.D
    if (-not $kinds.ContainsKey($kind)) { throw "unknown kind '$kind'. Kinds: $(($kinds.Keys | Sort-Object) -join ', ')" }
    $since = (Get-Date).AddHours(-$hours)
    # With nothing to look for, the newest few are read and no more: a busy Security log holds hundreds of thousands
    $sift = $want -ne 'any' -or $kind -in 'logon', 'privilege'
    $scan = $limit + 1; if ($sift) { $scan = 10000 } elseif ($kind -eq 'powershell') { $scan = $limit + 500 }
    $raw = [Security.SecurityElement]::Escape($want)
    $found = @(); $said = @()
    foreach ($src in $kinds[$kind]) {
        $log = $src[0]; $ids = [int[]]$src[1..($src.Count - 1)]
        try { $events = @(Get-WinEvent -FilterHashtable @{ LogName = $log; Id = $ids; StartTime = $since } -MaxEvents $scan) }
        catch {
            $id = "$($_.FullyQualifiedErrorId)"
            if ($log -eq $sec -and (Not-Elevated)) { $said += "source ${log}: COULD NOT READ: this prompt is not elevated, and Windows then reports the Security log as empty or absent" }
            elseif ($id -like 'NoMatchingEventsFound*') { $said += "source ${log}: readable, no event $($ids -join '/') in the last $hours h (also what you see if this kind is not being logged)" }
            elseif ($id -like 'NoMatchingLogsFound*' -or $_.Exception.GetType().Name -eq 'EventLogNotFoundException') { $said += "source ${log}: MISSING, this log does not exist on $Me" }
            else { $said += "source ${log}: COULD NOT READ: $(Clean $_.Exception.Message)" }
            continue
        }
        if ($sift -and $events.Count -ge $scan) { $said += "source ${log}: only the newest $scan events were searched; ask for fewer hours" }
        $n = 0; $mine = 0
        foreach ($e in $events) {
            if ($n -gt $limit) { break }
            $data = @{}
            $text = $e.ToXml()                   # looked through as text first: parsing each one is what takes the time
            if ($want -ne 'any' -and -not (Has-Text $text $raw) -and -not (Has-Text $text $want)) { continue }
            if ($kind -eq 'logon' -and $text -match "Name=['""]LogonType['""]>[045]<") { continue }
            $xml = [xml]$text
            foreach ($d in @($xml.Event.EventData.Data)) {
                if ($null -eq $d) { continue }
                if ($d -is [string]) { if ($d -match 'HostApplication=(.*)') { $data['HostApplication'] = $Matches[1] }; continue }
                $data[$d.GetAttribute('Name')] = $d.InnerText
            }
            foreach ($node in @($xml.SelectNodes('//*[local-name()="UserData"]/*/*'))) { $data[$node.LocalName] = $node.InnerText }
            # Windows' own accounts log on all the time; only people and services with a name are news
            $who = $data['TargetUserName']; if ($kind -eq 'privilege') { $who = $data['SubjectUserName'] }
            if ($kind -in 'logon', 'privilege' -and ($data['LogonType'] -in '0', '4', '5' -or $who -match '\$$|^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|DWM-\d+|UMFD-\d+|ANONYMOUS LOGON)$')) { continue }
            # Windows logs this very script too. Only an exact piece of it is left out, so nothing can hide by resembling it
            $code = "$($data['ScriptBlockText'])" -replace '\r', ''
            if (($code.Length -gt 60 -and $p.Own.Contains($code)) -or ($p.OwnCommand -and "$($data['HostApplication'])".StartsWith($p.OwnCommand, [StringComparison]::OrdinalIgnoreCase))) { $mine++; continue }
            $fields = [ordered]@{}
            foreach ($k in $keep) {
                if (-not $data.ContainsKey($k)) { continue }
                $as = $k; if ($k -eq 'ScriptBlockText') { $as = 'ScriptBlock' }; if ($k -eq 'NewProcessName') { $as = 'Image' }
                $fields[$as -replace ' ', ''] = $data[$k]
            }
            $source = 'Security'
            if ($log -eq $sys) { $source = 'Sysmon' } elseif ($log -match 'PowerShell') { $source = 'PowerShell' } elseif ($log -ne $sec) { $source = ($log -replace '^Microsoft-Windows-|/.*$', '') -replace ' ', '' }
            $head = "$(Stamp $e.TimeCreated) $Me $source EventID=$($e.Id)"
            if ($log -eq $sys -and $label[[int]$e.Id]) { $head += " $($label[[int]$e.Id])" }
            # the text is looked for in the whole event, not in the shortened line
            if ($want -ne 'any' -and -not (Has-Text (($data.Values | ForEach-Object { "$_" }) -join "`n") $want)) { continue }
            $n++
            if ($n -le $limit) { $found += [pscustomobject]@{ When = $e.TimeCreated; Text = (Row $head $fields) } }
        }
        if ($mine) { $said += "source ${log}: $mine entries are Fletch's own script, word for word, and are left out" }
        if ($n -gt $limit) { $said += "source ${log}: more than $limit matching events in the last $hours h, the newest $limit shown" }
        else { $said += "source ${log}: $n matching events in the last $hours h" }
    }
    $found | Sort-Object When | ForEach-Object { $_.Text }
    $said
}

# persistence HOST TEXT|any
$Actions['persistence'] = {
    $want = $p.A
    $odd = '(?i)\b(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|msbuild|bitsadmin|certutil|curl|python|node)(\.exe)?\b|\\(Temp|AppData|Users|ProgramData|Public|Perflogs)\\|https?:'
    $out = @()
    $out += Try-Section 'run keys' {
        $roots = @('HKLM:\Software', 'HKLM:\Software\Wow6432Node')
        $roots += @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)\Software" })
        foreach ($r in $roots) { foreach ($k in 'Run', 'RunOnce', 'Policies\Explorer\Run') {
            $item = Get-Item -LiteralPath "$r\Microsoft\Windows\CurrentVersion\$k" -ErrorAction SilentlyContinue
            if ($item) { foreach ($v in $item.GetValueNames()) { Row "$Me runkey" ([ordered]@{ Key = $item.Name; Value = $v; CommandLine = $item.GetValue($v) }) } }
        } }
    }
    $out += Try-Section 'winlogon, image hijacks and AppInit' {
        $w = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'
        if ($w.Shell -ne 'explorer.exe') { Row "$Me winlogon" ([ordered]@{ Value = 'Shell'; CommandLine = $w.Shell }) }
        if ("$($w.Userinit)".TrimEnd(',') -notmatch '^[A-Za-z]:\\Windows\\system32\\userinit\.exe$') { Row "$Me winlogon" ([ordered]@{ Value = 'Userinit'; CommandLine = $w.Userinit }) }
        Get-ChildItem 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' | ForEach-Object {
            if ($_.GetValue('Debugger')) { Row "$Me image-hijack" ([ordered]@{ Key = $_.PSChildName; CommandLine = $_.GetValue('Debugger') }) } }
        $a = (Get-ItemProperty 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Windows').AppInit_DLLs
        if ($a) { Row "$Me appinit" ([ordered]@{ CommandLine = $a }) }
    }
    $out += Try-Section 'startup folders' {
        $dirs = @(Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Microsoft\Windows\Start Menu\Programs\StartUp')
        $dirs += @(Get-CimInstance Win32_UserProfile | Where-Object { -not $_.Special } | ForEach-Object { "$($_.LocalPath)\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" })
        foreach ($d in $dirs) { Get-ChildItem -LiteralPath $d -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object {
            Row "$(Stamp $_.LastWriteTimeUtc) $Me startup" ([ordered]@{ Path = $_.FullName; Size = $_.Length }) } }
    }
    # Microsoft's own tasks and services are listed only when what they run looks out of place
    $out += Try-Section 'scheduled tasks' {
        Get-ScheduledTask | ForEach-Object {
            $t = $_
            foreach ($act in @($t.Actions)) {
                $run = "$($act.Execute) $($act.Arguments)".Trim()
                if (-not $run) { continue }
                if ($t.TaskPath -like '\Microsoft\*' -and $run -notmatch $odd) { continue }
                Row "$Me task" ([ordered]@{ Task = "$($t.TaskPath)$($t.TaskName)"; State = $t.State; User = $t.Principal.UserId; Created = $t.Date; CommandLine = $run })
            }
        }
    }
    $out += Try-Section 'services outside Windows and Program Files' {
        Get-CimInstance Win32_Service | Where-Object { $_.PathName -and ($_.PathName -notmatch '^"?[A-Za-z]:\\(Windows|Program Files( \(x86\))?)\\' -or $_.PathName -match $odd) -and $_.PathName -notmatch '\\ProgramData\\Microsoft\\Windows Defender\\' } | ForEach-Object {
            Row "$Me service" ([ordered]@{ Service = $_.Name; State = $_.State; Start = $_.StartMode; User = $_.StartName; CommandLine = $_.PathName }) }
    }
    $out += Try-Section 'WMI subscriptions' {
        Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer | ForEach-Object {
            Row "$Me wmi-consumer" ([ordered]@{ Name = $_.Name; Type = $_.CimClass.CimClassName; CommandLine = "$($_.CommandLineTemplate)$($_.ExecutablePath) $($_.ScriptText)" }) }
    }
    if ($want -eq 'any') { $out } else {
        $hits = @($out | Where-Object { $_ -match 'COULD NOT READ' -or (Has-Text $_ $want) })
        $hits; "$($hits.Count) of $($out.Count) persistence lines match '$(Clean $want)'"
    }
}

# file HOST PATH
$Actions['file'] = {
    if (-not (Test-Path -LiteralPath $p.A)) { "no such file or folder on ${Me}: $(Clean $p.A)"; return }
    $f = Get-Item -LiteralPath $p.A -Force
    if ($f.PSIsContainer) {
        $kids = @(Get-ChildItem -LiteralPath $f.FullName -Force | Sort-Object LastWriteTimeUtc -Descending)
        $kids | Select-Object -First 60 | ForEach-Object { Row "$(Stamp $_.LastWriteTimeUtc) $Me entry" ([ordered]@{ Path = $_.FullName; Size = $_.Length; Attributes = $_.Attributes }) }
        "$($kids.Count) entries in $(Clean $f.FullName), newest first" + $(if ($kids.Count -gt 60) { '; 60 are shown' }); return
    }
    $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName
    $signer = 'unsigned'; if ($sig.SignerCertificate) { $signer = $sig.SignerCertificate.Subject }
    $web = ''; try { $web = (Get-Content -LiteralPath $f.FullName -Stream Zone.Identifier) -join ' ' } catch { }
    $own = ''; try { $own = (Get-Acl -LiteralPath $f.FullName).Owner } catch { }
    Row "$(Stamp $f.CreationTimeUtc) $Me file" ([ordered]@{ Path = $f.FullName; Size = $f.Length; Modified = (Stamp $f.LastWriteTimeUtc)
        SHA256 = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash; Signature = $sig.Status; Signer = $signer
        OriginalName = $f.VersionInfo.OriginalFilename; Product = $f.VersionInfo.ProductName; Owner = $own; Attributes = $f.Attributes; DownloadedFrom = $web })
}

# audit-connections HOST SECONDS: watch for a while, then say what stands out. The findings are rules in code.
$Actions['audit-connections'] = {
    $seconds = [int]$p.A
    function Outside([string]$Ip) {
        $a = $null
        if (-not [Net.IPAddress]::TryParse(($Ip -replace '%.*$', '' -replace '^::ffff:', ''), [ref]$a)) { return $false }
        "$a" -notmatch '^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|22[4-9]\.|23\d\.|::1?$|f[cdf]|fe[89ab])'
    }
    $script = '(?i)\\(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|msbuild|installutil|bitsadmin|certutil|python\w*|node|ncat|nc)\.exe$'
    $open = '(?i)\\(Temp|Tmp|Downloads|Public|Perflogs|\$Recycle\.Bin)\\|\\ProgramData\\[^\\]+\.exe$|\\AppData\\(Local|Roaming)\\[^\\]+\.exe$'
    $procs = @{}; $seen = @{}; $listen = @{}; $signed = @{}; $rounds = 0
    $until = (Get-Date).AddSeconds($seconds)
    do {
        $rounds++
        Get-CimInstance Win32_Process | ForEach-Object { $procs[[int]$_.ProcessId] = $_ }
        foreach ($c in Get-NetTCPConnection) {
            $x = $procs[[int]$c.OwningProcess]
            $image = 'no visible owner'; if ($x) { $image = $x.ExecutablePath; if (-not $image) { $image = $x.Name } }
            if ("$($c.State)" -eq 'Listen') { $listen["$image|$($c.LocalAddress)|$($c.LocalPort)"] = @{ Image = $image; Id = $c.OwningProcess; Ip = $c.LocalAddress; Port = $c.LocalPort }; continue }
            if ("$($c.State)" -eq 'Bound' -or [int]$c.OwningProcess -eq 0 -or $c.RemoteAddress -in '127.0.0.1', '::1', '0.0.0.0', '::') { continue }
            $key = "$image|$($c.RemoteAddress)|$($c.RemotePort)"
            if (-not $seen[$key]) { $seen[$key] = @{ Image = $image; Id = $c.OwningProcess; Ip = $c.RemoteAddress; Port = $c.RemotePort; Local = $c.LocalPort; Rounds = @{}; First = @{}; New = @{}; Cmd = $(if ($x) { $x.CommandLine }) } }
            $e = $seen[$key]; $e.Rounds[$rounds] = 1
            if ($rounds -eq 1) { $e.First[[int]$c.LocalPort] = 1 } elseif (-not $e.First[[int]$c.LocalPort]) { $e.New[[int]$c.LocalPort] = 1 }
        }
        $left = ($until - (Get-Date)).TotalSeconds
        if ($left -gt 0) { Start-Sleep -Milliseconds ([int](1000 * [Math]::Min(2, $left))) }
    } while ($left -gt 0)
    function Program-Findings([string]$Image) {
        if ($Image -match $open) { 'it runs from a folder where programs do not belong' }
        if ($Image -match '^[A-Za-z]:\\') {
            if (-not $signed.ContainsKey($Image)) {
                $signed[$Image] = ''
                if (-not (Test-Path -LiteralPath $Image)) { $signed[$Image] = 'its program file is gone from disk' }
                else { try { $st = "$((Get-AuthenticodeSignature -LiteralPath $Image).Status)"; if ($st -ne 'Valid') { $signed[$Image] = "its program has no valid signature ($st)" } } catch { } }
            }
            if ($signed[$Image]) { $signed[$Image] }
        }
    }
    $ports = @($listen.Values | ForEach-Object { [int]$_.Port }); $flagged = 0; $now = Stamp (Get-Date)
    foreach ($e in ($seen.Values | Sort-Object { $_.Image }, { $_.Ip })) {
        $in = [int]$e.Local -in $ports
        $why = @(Program-Findings $e.Image)
        if ($e.Image -match $script -and (Outside $e.Ip)) { $why += 'a shell or script host talking to the internet' }
        if (-not $in -and $e.New.Count -ge 3) { $why += "opened $($e.New.Count) new connections to it in $seconds s" }
        $head = 'connection'; if ($why.Count) { $head = 'FINDING'; $flagged++ }
        Row "$now $Me $head" ([ordered]@{ Image = $e.Image; pid = $e.Id; Direction = $(if ($in) { 'in' } else { 'out' }); DestinationIp = $e.Ip; DestinationPort = $(if (-not $in) { $e.Port })
            LocalPort = $(if ($in) { $e.Local }); Seen = "$($e.Rounds.Count) of $rounds looks"; CommandLine = $(if ($why.Count) { $e.Cmd }); Why = ($why -join '; ') })
    }
    foreach ($l in ($listen.Values | Sort-Object { [int]$_.Port })) {
        $all = $l.Ip -in '0.0.0.0', '::'
        $why = @(Program-Findings $l.Image)
        if ($all -and $l.Image -match $script) { $why += 'a shell or script host accepting connections from any address' }
        $head = 'listener'; if ($why.Count) { $head = 'FINDING'; $flagged++ }
        Row "$now $Me $head" ([ordered]@{ Image = $l.Image; pid = $l.Id; Local = "$($l.Ip) port $($l.Port)"; Reach = $(if ($all) { 'any address' } else { 'local or one address' }); Why = ($why -join '; ') })
    }
    "watched $seconds s, $rounds looks: $($seen.Count) remote peers, $($listen.Count) listeners, $flagged with a finding. A connection shorter than 2 s can be missed"
}

# iam HOST: who may do what on this machine
$Actions['iam'] = {
    $admins = @{}
    $list = Try-Section 'administrators' { Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { $admins["$($_.SID)"] = 1; Row "$Me administrator" ([ordered]@{ User = $_.Name; Type = $_.ObjectClass; Source = $_.PrincipalSource }) } }
    $list
    Try-Section 'other groups with power' {
        $power = [ordered]@{ 'S-1-5-32-555' = 'may log in over Remote Desktop'; 'S-1-5-32-580' = 'may run commands over WinRM'; 'S-1-5-32-551' = 'may read every file (backup right)'; 'S-1-5-32-578' = 'controls every virtual machine' }
        foreach ($sid in $power.Keys) { try { Get-LocalGroupMember -SID $sid | ForEach-Object { Row "$Me member" ([ordered]@{ User = $_.Name; Can = $power[$sid] }) } } catch { } } }
    Try-Section 'local accounts' { Get-LocalUser | ForEach-Object {
        $u = $_; $boss = [bool]$admins["$($u.SID)"]
        Row "$Me account" ([ordered]@{ User = $u.Name; Enabled = $u.Enabled; Admin = $(if ($boss) { 'yes' }); LastLogon = (Stamp $u.LastLogon); PasswordSet = (Stamp $u.PasswordLastSet); SID = $u.SID })
        if (-not $u.Enabled) { return }
        $why = @()
        if (-not $u.PasswordRequired) { $why += 'it is allowed to have no password' }
        if ("$($u.SID)" -like '*-501') { $why += 'the Guest account is on' }
        if ("$($u.SID)" -like '*-500') { $why += 'the built-in Administrator is on: it cannot be locked out by guessing' }
        if ($boss -and $u.PasswordLastSet -and -not $u.PasswordExpires -and $u.PasswordLastSet -lt (Get-Date).AddDays(-365)) { $why += 'an administrator whose password is over a year old and never expires' }
        if ($boss -and $u.LastLogon -and $u.LastLogon -lt (Get-Date).AddDays(-90)) { $why += 'an administrator nobody has used for 90 days' }
        foreach ($w in $why) { Row "$Me FINDING" ([ordered]@{ User = $u.Name; Why = $w }) } } }
    Try-Section 'logged-on users' { Get-CimInstance Win32_LogonSession | Where-Object { $_.LogonType -in 2, 3, 7, 9, 10, 11 } | ForEach-Object {
        $s = $_; Get-CimAssociatedInstance -InputObject $s -ResultClassName Win32_Account -ErrorAction SilentlyContinue | ForEach-Object {
            Row "$(Stamp $s.StartTime) $Me session" ([ordered]@{ User = $_.Caption; LogonType = $s.LogonType; Auth = $s.AuthenticationPackage }) } } }
    Try-Section 'file-share sessions' { Get-SmbSession | ForEach-Object { Row "$Me smb-session" ([ordered]@{ User = $_.ClientUserName; From = $_.ClientComputerName; Open = $_.NumOpens }) } }
}

# directory HOST: weak spots in the Active Directory domain this host belongs to (reads only, any domain account may)
$Actions['directory'] = {
    if (-not (Get-CimInstance Win32_ComputerSystem).PartOfDomain) { "source Active Directory: MISSING, $Me is not joined to a domain"; return }
    $base = [ADSI]''
    $dn = "$($base.distinguishedName)"
    $sid = (New-Object Security.Principal.SecurityIdentifier ([byte[]]$base.objectSid.Value), 0).Value
    function Find([string]$Filter) {
        $q = New-Object DirectoryServices.DirectorySearcher $base, $Filter, ([string[]]('samAccountName', 'pwdLastSet', 'lastLogonTimestamp', 'servicePrincipalName', 'distinguishedName'))
        $q.PageSize = 500; $q.SizeLimit = 5000; $q.FindAll()
    }
    function When($v) { if ($v -and [int64]$v[0] -gt 0) { Stamp ([datetime]::FromFileTimeUtc([int64]$v[0])) } }
    function Group-Dn([string]$Rid) { $g = @(Find "(objectSid=$sid-$Rid)"); if ($g.Count) { "$($g[0].Properties['distinguishedname'][0])" } }
    $user = '(samAccountType=805306368)(!(userAccountControl:1.2.840.113556.1.4.803:=2))'
    $checks = [ordered]@{
        'any domain user can request a ticket for it and guess its password offline (Kerberoasting)' = "(&$user(servicePrincipalName=*)(!(samAccountName=krbtgt)))"
        'anyone can get a hash of its password without logging in (no pre-authentication)' = "(&$user(userAccountControl:1.2.840.113556.1.4.803:=4194304))"
        'it is allowed to have no password' = "(&$user(userAccountControl:1.2.840.113556.1.4.803:=32))"
        'it keeps the credentials of everyone who connects to it (unconstrained delegation)' = '(&(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(primaryGroupID=516))(!(primaryGroupID=521)))'
        'a privileged account whose password never expires' = "(&$user(adminCount=1)(userAccountControl:1.2.840.113556.1.4.803:=65536))"
        'a privileged account nobody has used for 90 days' = "(&$user(adminCount=1)(lastLogonTimestamp<=$((Get-Date).AddDays(-90).ToFileTimeUtc())))"
    }
    foreach ($why in $checks.Keys) { Try-Section $why {
        $hits = @(Find $checks[$why])
        $hits | Select-Object -First 40 | ForEach-Object { Row "$dn FINDING" ([ordered]@{ User = $_.Properties['samaccountname'][0]; PasswordSet = (When $_.Properties['pwdlastset']); LastLogon = (When $_.Properties['lastlogontimestamp']); Why = $why }) }
        if ($hits.Count -gt 40) { "$($hits.Count) accounts, 40 are shown: $why" } } }
    foreach ($g in ([ordered]@{ '512' = 'Domain Admins'; '519' = 'Enterprise Admins'; '518' = 'Schema Admins' }).GetEnumerator()) { Try-Section $g.Value {
        $of = Group-Dn $g.Key; if (-not $of) { return }
        $of = $of -replace '\\', '\5c' -replace '\(', '\28' -replace '\)', '\29' -replace '\*', '\2a'
        Find "(memberOf:1.2.840.113556.1.4.1941:=$of)" | ForEach-Object { Row "$dn member" ([ordered]@{ Group = $g.Value; User = $_.Properties['samaccountname'][0]; LastLogon = (When $_.Properties['lastlogontimestamp']) }) } } }
    Try-Section 'krbtgt' { $k = @(Find '(samAccountName=krbtgt)')[0]; Row "$dn account" ([ordered]@{ User = 'krbtgt'; PasswordSet = (When $k.Properties['pwdlastset']); Note = 'a stolen key for it stays good until its password has been changed twice' }) }
}

# protection HOST: is anything watching, and has someone turned it off?
$Actions['protection'] = {
    Try-Section 'defender' {
        $s = Get-MpComputerStatus
        Row "$Me defender" ([ordered]@{ Antivirus = $s.AntivirusEnabled; RealTime = $s.RealTimeProtectionEnabled; TamperProtection = $s.IsTamperProtected; Mode = $s.AMRunningMode; SignaturesUpdated = (Stamp $s.AntivirusSignatureLastUpdated) }) }
    Try-Section 'defender exclusions' {
        $m = Get-MpPreference
        foreach ($k in 'ExclusionPath', 'ExclusionProcess', 'ExclusionExtension', 'ExclusionIpAddress') { foreach ($v in @($m.$k)) { if ($v) { Row "$Me exclusion" ([ordered]@{ Kind = $k; Value = $v }) } } } }
    Try-Section 'defender detections' {
        $names = @{}; Get-MpThreat | ForEach-Object { $names["$($_.ThreatID)"] = $_.ThreatName }
        Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending | Select-Object -First 20 | ForEach-Object {
            Row "$(Stamp $_.InitialDetectionTime) $Me detection" ([ordered]@{ Threat = $names["$($_.ThreatID)"]; Fixed = $_.ActionSuccess; User = $_.DomainUser; Process = $_.ProcessName; Path = ($_.Resources -join ' ') }) } }
    Try-Section 'firewall' { $fw = Firewall; foreach ($t in @{ N = 1; Name = 'Domain' }, @{ N = 2; Name = 'Private' }, @{ N = 4; Name = 'Public' }) { Row "$Me firewall" ([ordered]@{ Profile = $t.Name; Enabled = $fw.FirewallEnabled($t.N); InUse = [bool]($fw.CurrentProfileTypes -band $t.N); Inbound = $(if ($fw.DefaultInboundAction($t.N) -eq 0) { 'blocked unless allowed' } else { 'allowed' }) }) } }
    Try-Section 'logging' {
        $sysmon = @(Get-Service | Where-Object { $_.Name -like 'Sysmon*' })
        $sb = Get-ItemProperty 'HKLM:\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -ErrorAction SilentlyContinue
        $cl = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -ErrorAction SilentlyContinue
        $sm = 'not installed'; if ($sysmon.Count) { $sm = $sysmon[0].Status }
        Row "$Me logging" ([ordered]@{ Sysmon = $sm; ScriptBlockLogging = [bool]($sb -and $sb.EnableScriptBlockLogging -eq 1); CommandLineIn4688 = [bool]($cl -and $cl.ProcessCreationIncludeCmdLine_Enabled -eq 1) }) }
}

# -- response -------------------------------------------------------------------------------------------------------
# block | block-in | unblock | unblock-in HOST ADDRESS
$BlockBody = {
    $dir = 'Outbound'; $tag = 'out'; if ($p.Action -like '*-in') { $dir = 'Inbound'; $tag = 'in' }
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($p.A, [ref]$ip) -or "$ip" -ne $p.A) { throw "not a plain IP address: $(Clean $p.A)" }
    $name = "fletch-block-$tag-$ip"
    $fw = Firewall
    if ($p.Action -like 'unblock*') {
        while (Firewall-Rule $fw $name) { $fw.Rules.Remove($name) }
        "removed firewall rule $name on $Me"; return
    }
    if ([Net.IPAddress]::IsLoopback($ip) -or "$ip" -in '0.0.0.0', '255.255.255.255') { throw "refused: $ip is not a remote host" }
    foreach ($nic in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        $has = $nic.GetIPProperties()
        if (@($has.UnicastAddresses | ForEach-Object { "$($_.Address)" }) -contains "$ip") { throw "refused: $ip is $Me itself" }
        if (@($has.DnsAddresses | ForEach-Object { "$_" }) -contains "$ip") { throw "refused: $ip is a DNS server $Me depends on" }
        if (@($has.GatewayAddresses | ForEach-Object { "$($_.Address)" }) -contains "$ip") { throw "refused: $ip is the gateway of $Me" }
    }
    if ($p.Remote -and @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in 5985, 5986 } | ForEach-Object { $_.RemoteAddress -replace '^::ffff:', '' }) -contains "$ip") { throw "refused: $ip is managing $Me over WinRM right now" }
    $off = Firewall-Off $fw
    if ($off) { throw "refused: a rule would not be enforced on ${Me}: $off" }
    while (Firewall-Rule $fw $name) { $fw.Rules.Remove($name) }
    $rule = New-Object -ComObject HNetCfg.FWRule
    $rule.Name = $name; $rule.Description = 'Added by Fletch'; $rule.Grouping = 'Fletch'
    $rule.Direction = $(if ($tag -eq 'in') { 1 } else { 2 }); $rule.Action = 0; $rule.Profiles = 0x7fffffff
    $rule.RemoteAddresses = "$ip"; $rule.Enabled = $true
    $fw.Rules.Add($rule)
    "added firewall rule $name on $Me ($dir, all ports)"
}
foreach ($n in 'block', 'block-in', 'unblock', 'unblock-in') { $Actions[$n] = $BlockBody }

# check-blocked HOST ADDRESS out|in
$Actions['check-blocked'] = {
    $name = "fletch-block-$($p.B)-$($p.A)"
    $fw = Firewall
    $off = Firewall-Off $fw
    if ($off) { "state: open ($off)"; return }
    $r = Firewall-Rule $fw $name
    if ($r -and $r.Enabled -and $r.Action -eq 0 -and "$($r.RemoteAddresses)" -match "^$([regex]::Escape($p.A))(/|$)") { 'state: blocked' } else { 'state: open' }
}

# stop-process HOST PID NAME
$Actions['stop-process'] = {
    $id = [int]$p.A; $name = $p.B -replace '(?i)\.exe$', ''
    $x = Get-CimInstance Win32_Process -Filter "ProcessId=$id"
    if (-not $x) { "process $id is not running on $Me"; return }
    if (($x.Name -replace '(?i)\.exe$', '') -ne $name) { throw "refused: process $id is $($x.Name), not $name. Process ids are reused: look again" }
    # Protected by name, unless it runs from a folder the real ones never use: malware likes to be called svchost.exe
    $planted = $x.ExecutablePath -match '(?i)^[a-z]:\\(Users|ProgramData(?!\\Microsoft\\Windows Defender))\\|\\(Temp|Tasks|Tracing|Perflogs|\$Recycle\.Bin)\\'
    if ($id -le 4 -or (-not $planted -and $name -match '^(System|Registry|Secure System|Memory Compression|smss|csrss|wininit|winlogon|services|lsass|lsaiso|svchost|MsMpEng|NisSrv|MsSense|SenseIR|Sysmon(64)?|wsmprovhost)$')) { throw "refused: $name is part of Windows or its security" }
    if ($p.Remote -eq $false) {                  # never stop the harness, or the shell it was started from
        $up = $PID; for ($i = 0; $i -lt 32 -and $up; $i++) {
            if ($up -eq $id) { throw "refused: process $id is running Fletch" }
            $up = [int](Get-CimInstance Win32_Process -Filter "ProcessId=$up").ParentProcessId }
    }
    Row "stopping" ([ordered]@{ pid = $id; Image = $x.ExecutablePath; CommandLine = $x.CommandLine })
    Get-CimInstance Win32_Process -Filter "ParentProcessId=$id" | ForEach-Object { Row 'note: its child keeps running' ([ordered]@{ pid = $_.ProcessId; Image = $_.Name; CommandLine = $_.CommandLine }) }
    Stop-Process -Id $id -Force
    for ($i = 0; $i -lt 20 -and (Get-Process -Id $id -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 250 }
    if (Get-Process -Id $id -ErrorAction SilentlyContinue) { throw "process $id is still running" }
    "stopped process $id ($name) on $Me"
}

# quarantine | restore HOST PATH: the file is moved, never deleted
$Actions['quarantine'] = {
    $f = Get-Item -LiteralPath $p.A -Force
    if ($f.PSIsContainer) { throw 'refused: that is a folder; name one file' }
    if ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'refused: that is a link, not the file itself' }
    $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName
    if ("$($sig.Status)" -eq 'Valid' -and $sig.IsOSBinary) { throw "refused: $($f.FullName) is a signed part of Windows. If it was misused, stop the process and look at its command line" }
    $dir = Private-Store 'quarantine'
    $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
    $id = "$($hash.Substring(0, 16))-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
    $held = Join-Path $dir "$id.quarantined"
    $record = Join-Path $dir "$id.json"          # written first: a crash in between leaves a record, not a lost file
    [ordered]@{ path = $f.FullName; sha256 = $hash; held = $held; when = (Stamp (Get-Date)) } | ConvertTo-Json | Set-Content -LiteralPath $record -Encoding UTF8
    try { Move-Item -LiteralPath $f.FullName -Destination $held -Force }
    catch { Remove-Item -LiteralPath $record; throw "could not move it (is it running? stop the process first): $($_.Exception.Message)" }
    Row "quarantined on $Me" ([ordered]@{ Path = $f.FullName; SHA256 = $hash; Held = $held })
}
$Actions['restore'] = {
    $r = Quarantine-Record $p.A
    if (-not $r) { throw "nothing in quarantine came from $(Clean $p.A)" }
    if (Test-Path -LiteralPath $r.path) { throw "refused: a new file is at $($r.path); look at it first" }
    if ((Get-FileHash -LiteralPath $r.held -Algorithm SHA256).Hash -ne $r.sha256) { throw 'refused: the held copy no longer matches its hash' }
    Move-Item -LiteralPath $r.held -Destination $r.path
    Remove-Item -LiteralPath $r.record
    "restored $($r.path) on $Me"
}

# disable-task | enable-task HOST \PATH\NAME
$Actions['disable-task'] = {
    $t = Get-Task $p.A
    if ("$($t.State)" -eq 'Disabled') { throw 'refused: it was already disabled, so there is nothing to undo later' }
    Disable-ScheduledTask -TaskPath $t.TaskPath -TaskName $t.TaskName | Out-Null
    "disabled scheduled task $($p.A) on $Me" + $(if ("$($t.State)" -eq 'Running') { '. It is running now and keeps running: stop its process' })
}
$Actions['enable-task'] = {
    $t = Get-Task $p.A
    Enable-ScheduledTask -TaskPath $t.TaskPath -TaskName $t.TaskName | Out-Null
    "enabled scheduled task $($p.A) on $Me"
}

# disable-service | enable-service HOST NAME
$Actions['disable-service'] = {
    if (Protected-Service $p.A) { throw "refused: $($p.A) is part of Windows or its security" }
    $s = Get-CimInstance Win32_Service | Where-Object { $_.Name -eq $p.A }
    if (-not $s) { throw "no service named $(Clean $p.A) on $Me" }
    if ($s.StartMode -eq 'Disabled') { throw 'refused: it was already disabled, so there is nothing to undo later' }
    $deps = @((Get-Service -Name $s.Name).DependentServices | Where-Object { "$($_.Status)" -eq 'Running' })
    if ($deps.Count) { throw "refused: running services depend on it: $(($deps | ForEach-Object { $_.Name }) -join ', ')" }
    $dir = Private-Store 'services'
    [ordered]@{ name = $s.Name; start = $s.StartMode; running = ($s.State -eq 'Running') } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $dir "$($s.Name).json") -Encoding UTF8
    try { Set-Service -Name $s.Name -StartupType Disabled } catch { Remove-Item -LiteralPath (Join-Path $dir "$($s.Name).json"); throw }   # nothing done, nothing to undo
    Stop-Service -Name $s.Name -Force
    Row "stopped and disabled service on $Me" ([ordered]@{ Service = $s.Name; WasStart = $s.StartMode; CommandLine = $s.PathName })
}
$Actions['enable-service'] = {
    $file = Join-Path (Private-Store 'services') "$($p.A).json"
    if (-not (Test-Path -LiteralPath $file)) { throw "Fletch did not disable $(Clean $p.A) on $Me, so it does not know how it was set" }
    $r = Get-Content -LiteralPath $file -Raw | ConvertFrom-Json
    $start = @{ Auto = 'Automatic'; Manual = 'Manual' }[$r.start]
    if (-not $start) { throw "cannot restore start type $($r.start)" }
    Set-Service -Name $r.name -StartupType $start
    if ($r.running) { Start-Service -Name $r.name }
    Remove-Item -LiteralPath $file
    "service $($r.name) on $Me is $start again" + $(if ($r.running) { ' and running' })
}

# disable-account | enable-account HOST NAME: local accounts only
$Actions['disable-account'] = {
    $u = Get-LocalUser -Name $p.A
    $mine = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if ("$($u.SID)" -eq $mine) { throw "refused: $($u.Name) is the account Fletch runs as" }
    if (-not $u.Enabled) { throw 'refused: it was already disabled, so there is nothing to undo later' }
    $bosses = @(Get-LocalGroupMember -SID 'S-1-5-32-544')
    if (@($bosses | Where-Object { "$($_.SID)" -eq "$($u.SID)" }).Count) {
        $left = @($bosses | Where-Object { "$($_.SID)" -ne "$($u.SID)" } | Where-Object { "$($_.PrincipalSource)" -ne 'Local' -or (Get-LocalUser -SID $_.SID -ErrorAction SilentlyContinue).Enabled })
        if (-not $left.Count) { throw "refused: $($u.Name) is the last administrator of $Me" }
    }
    [ordered]@{ name = $u.Name; sid = "$($u.SID)"; when = (Stamp (Get-Date)) } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path (Private-Store 'accounts') "$($u.SID).json") -Encoding UTF8
    try { Disable-LocalUser -SID $u.SID } catch { Remove-Item -LiteralPath (Join-Path (Private-Store 'accounts') "$($u.SID).json"); throw }
    "disabled local account $($u.Name) on ${Me}: no new logins"
    Get-Process -IncludeUserName | Where-Object { $_.UserName -eq "$Me\$($u.Name)" } | Select-Object -First 20 | ForEach-Object { Row 'note: still running as this account' ([ordered]@{ pid = $_.Id; Image = $_.Path }) }
}
$Actions['enable-account'] = {
    $u = Get-LocalUser -Name $p.A
    $file = Join-Path (Private-Store 'accounts') "$($u.SID).json"
    if (-not (Test-Path -LiteralPath $file)) { throw "refused: Fletch did not disable $($u.Name) on $Me" }
    Enable-LocalUser -SID $u.SID
    Remove-Item -LiteralPath $file
    "local account $($u.Name) on $Me is enabled again"
}

# check HOST file|task|service|account ITEM: did a response take, and does it still hold?
$Actions['check'] = {
    switch ($p.A) {
        'file' { $r = Quarantine-Record $p.B
            if (Test-Path -LiteralPath $p.B) { 'state: present (a file is at that path)' }
            elseif ($r -and (Test-Path -LiteralPath $r.held)) { 'state: contained (in quarantine)' } else { 'state: gone (not at that path, not in quarantine)' } }
        'task' { $t = Get-Task $p.B; if ("$($t.State)" -eq 'Disabled') { 'state: contained (disabled)' } else { "state: active ($($t.State))" } }
        'service' { $s = Get-CimInstance Win32_Service | Where-Object { $_.Name -eq $p.B }
            if (-not $s) { 'state: gone (no such service)' } elseif ($s.StartMode -eq 'Disabled' -and $s.State -eq 'Stopped') { 'state: contained (stopped and disabled)' } else { "state: active ($($s.State), $($s.StartMode))" } }
        'account' { if ((Get-LocalUser -Name $p.B).Enabled) { 'state: active' } else { 'state: contained (disabled)' } }
        default { throw "check takes file, task, service or account, not $(Clean $p.A)" }
    }
}

# -- run it here, or on the host over WinRM ---------------------------------------------------------------------------
$me = [Environment]::MachineName
$local = $Target -in $me, 'localhost', '127.0.0.1' -or $Target -like "$me.*"
# Named here and loaded by name: a cmdlet whose module is not loaded makes PowerShell search every module (12 s and more)
$cim = 'CimCmdlets'; $users = 'Microsoft.PowerShell.LocalAccounts'; $sign = 'Microsoft.PowerShell.Security'
$needs = @{
    'processes' = @($cim); 'connections' = $cim, 'NetTCPIP', 'DnsClient'; 'audit-connections' = $cim, 'NetTCPIP', $sign
    'events' = @('Microsoft.PowerShell.Diagnostics'); 'persistence' = $cim, 'ScheduledTasks'; 'file' = @($sign)
    'iam' = $cim, $users, 'SmbShare'; 'protection' = @('Defender'); 'directory' = @($cim)
    'block' = @('NetTCPIP'); 'block-in' = @('NetTCPIP'); 'stop-process' = @($cim); 'quarantine' = @($sign); 'restore' = @($sign)
    'disable-task' = @('ScheduledTasks'); 'enable-task' = @('ScheduledTasks'); 'disable-service' = $cim, $sign; 'enable-service' = @($sign)
    'disable-account' = $users, $sign; 'enable-account' = $users, $sign; 'check' = $cim, $users, $sign, 'ScheduledTasks'
}
$call = @{ Needs = @(); Own = ''; OwnCommand = ''; Action = $Action; A = $A; B = $B; C = $C; D = $D; Remote = (-not $local) }
try {
    $steps = @($Action)
    if ($Action -eq 'triage') { $steps = 'protection', 'iam', 'processes', 'connections', 'persistence' }
    foreach ($step in $steps) {
        if (-not $Actions.ContainsKey($step)) { throw "unknown action '$step'. Actions: triage, $(($Actions.Keys | Sort-Object) -join ', ')" }
        if ($Action -eq 'triage') { "== $step" }
        $body = [scriptblock]::Create("param(`$p)`n$Common`nif (`$p.Needs) { Import-Module `$p.Needs -ErrorAction SilentlyContinue }`n$($Actions[$step])")
        $call.Needs = @($needs[$step] | Where-Object { $_ })
        if ($step -eq 'events' -and $A -eq 'powershell') { $call.Own = "$(Get-Content -LiteralPath $PSCommandPath -Raw)`n$body" -replace '\r', ''; $call.OwnCommand = "$PSHOME\powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $PSCommandPath " }
        try { if ($local) { & $body $call } else { Invoke-Command -ComputerName $Target -ScriptBlock $body -ArgumentList $call } }
        catch { if ($Action -ne 'triage') { throw }; "COULD NOT READ: $($_.Exception.Message)" }
    }
} catch {
    $why = ("$($_.Exception.Message)" -replace '\s+', ' ').Trim()
    if ($why -like 'refused:*') { }
    elseif ($why -match 'denied|unauthorized|elevat|administrator') { $why += ' (run Fletch from an elevated prompt, as an administrator of that host)' }
    elseif ($_.Exception -is [System.Management.Automation.Remoting.PSRemotingTransportException]) { $why += " (WinRM must be on at ${Target}: Enable-PSRemoting)" }
    "error: $why"
    exit 1
}
