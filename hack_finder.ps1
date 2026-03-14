<#
.SYNOPSIS
    Hack Finder - Lightweight Threat Scanner & Remover
.DESCRIPTION
    Scans common malware hiding spots, suspicious processes, startup entries,
    scheduled tasks, and known-bad file signatures. Can quarantine or delete threats.
.NOTES
    Run as Administrator for full scanning capability.
.EXAMPLE
    .\hack_finder.ps1              # Scan and offer to remove threats
    .\hack_finder.ps1 -ScanOnly   # Scan only, no changes
#>

param(
    [switch]$ScanOnly,
    [string]$QuarantinePath = (Join-Path $env:USERPROFILE 'HackFinder_Quarantine')
)

# ── Colours & Banner ────────────────────────────────────────────────
function Write-Banner {
    Write-Host ''
    Write-Host '  ============================================' -ForegroundColor Cyan
    Write-Host '  =         H A C K   F I N D E R            =' -ForegroundColor Cyan
    Write-Host '  =     Lightweight Threat Scanner v1.0       =' -ForegroundColor Cyan
    Write-Host '  ============================================' -ForegroundColor Cyan
    Write-Host ''
}

function Write-Section([string]$title) {
    Write-Host ''
    Write-Host "  [$title]" -ForegroundColor Yellow
    $line = '-' * ($title.Length + 2)
    Write-Host "  $line" -ForegroundColor DarkYellow
}

function Write-Threat([string]$message) {
    Write-Host "  [!] $message" -ForegroundColor Red
}

function Write-Safe([string]$message) {
    Write-Host "  [OK] $message" -ForegroundColor Green
}

function Write-Info([string]$message) {
    Write-Host "  [i] $message" -ForegroundColor Gray
}

# ── Threat Database ─────────────────────────────────────────────────
$SuspiciousProcessNames = @(
    'xmrig', 'minerd', 'cpuminer', 'cgminer', 'bfgminer'
    'nc', 'ncat', 'netcat'
    'mimikatz', 'procdump64', 'lazagne'
    'cobaltstrike', 'beacon'
    'darkcomet', 'njrat', 'quasar', 'asyncrat', 'remcos'
    'payload', 'meterpreter', 'reverse_tcp'
    'keylogger', 'hooklogger'
)

$DangerousExtensions = @('.scr', '.pif', '.com', '.bat', '.cmd', '.vbs', '.vbe',
                         '.js', '.jse', '.wsf', '.wsh', '.hta')

$ScanPaths = @(
    $env:TEMP
    $env:APPDATA
    $env:LOCALAPPDATA
    (Join-Path $env:LOCALAPPDATA 'Temp')
    $env:PUBLIC
    (Join-Path $env:USERPROFILE 'Downloads')
    'C:\ProgramData'
)

$C2Ports = @(4444, 5555, 6666, 7777, 8888, 9999, 1234, 1337, 31337, 12345, 54321)

# ── Threat Collection ───────────────────────────────────────────────
$script:Threats = [System.Collections.ArrayList]::new()

function Add-Threat {
    param(
        [string]$Category,
        [string]$Description,
        [string]$Path,
        [string]$Action
    )
    [void]$script:Threats.Add([PSCustomObject]@{
        Category    = $Category
        Description = $Description
        Path        = $Path
        Action      = $Action
    })
}

# ── 1. Suspicious Processes ─────────────────────────────────────────
function Scan-Processes {
    Write-Section 'Scanning Running Processes'
    $found = $false

    foreach ($proc in Get-Process -ErrorAction SilentlyContinue) {
        $name = $proc.ProcessName.ToLower()
        if ($SuspiciousProcessNames -contains $name) {
            Write-Threat "Suspicious process: $($proc.ProcessName) (PID $($proc.Id))"
            $exePath = 'Unknown'
            try { $exePath = $proc.MainModule.FileName } catch { }
            Add-Threat -Category 'Process' -Description "Suspicious process: $($proc.ProcessName)" `
                       -Path $exePath -Action 'Kill'
            $found = $true
        }
    }

    # Check for processes whose executable no longer exists on disk
    foreach ($proc in Get-Process -ErrorAction SilentlyContinue) {
        try {
            $exePath = $proc.MainModule.FileName
            if ($exePath -and -not (Test-Path $exePath)) {
                Write-Threat "Process with missing executable: $($proc.ProcessName) -> $exePath"
                Add-Threat -Category 'Process' -Description "Missing-exe process: $($proc.ProcessName)" `
                           -Path $exePath -Action 'Kill'
                $found = $true
            }
        }
        catch { }
    }

    if (-not $found) { Write-Safe 'No suspicious processes detected' }
}

# ── 2. Startup Entries ──────────────────────────────────────────────
function Scan-Startup {
    Write-Section 'Scanning Startup Locations'
    $found = $false

    $startupRegKeys = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
    )

    foreach ($key in $startupRegKeys) {
        if (-not (Test-Path $key)) { continue }
        $entries = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
        if ($null -eq $entries) { continue }
        foreach ($prop in $entries.PSObject.Properties) {
            if ($prop.Name -like 'PS*') { continue }
            $val = $prop.Value
            if ($val -match '(?i)(temp|appdata|encodedcommand|hidden|bypass|downloadstring|iex|invoke-expression)') {
                Write-Threat "Suspicious startup entry: $($prop.Name) = $val"
                Add-Threat -Category 'Startup' -Description "Suspicious startup: $($prop.Name)" `
                           -Path "$key\$($prop.Name)" -Action 'Disable'
                $found = $true
            }
        }
    }

    # Startup folders
    $startupFolders = @(
        (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup')
        'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup'
    )

    foreach ($folder in $startupFolders) {
        if (-not (Test-Path $folder)) { continue }
        $items = Get-ChildItem -Path $folder -File -ErrorAction SilentlyContinue
        foreach ($item in $items) {
            $ext = $item.Extension.ToLower()
            if ($DangerousExtensions -contains $ext) {
                Write-Threat "Suspicious startup file: $($item.FullName)"
                Add-Threat -Category 'Startup' -Description "Dangerous file in startup: $($item.Name)" `
                           -Path $item.FullName -Action 'Delete'
                $found = $true
            }
        }
    }

    if (-not $found) { Write-Safe 'Startup locations look clean' }
}

# ── 3. Scheduled Tasks ─────────────────────────────────────────────
function Scan-ScheduledTasks {
    Write-Section 'Scanning Scheduled Tasks'
    $found = $false

    $tasks = Get-ScheduledTask -ErrorAction SilentlyContinue |
        Where-Object { $_.State -ne 'Disabled' }

    foreach ($task in $tasks) {
        foreach ($act in $task.Actions) {
            $exe = $act.Execute
            if ($exe -match '(?i)(powershell|cmd|wscript|cscript|mshta|rundll32)') {
                $taskArgs = $act.Arguments
                if ($taskArgs -match '(?i)(encodedcommand|hidden|bypass|downloadstring|iex|invoke-expression|http|base64)') {
                    Write-Threat "Suspicious task: $($task.TaskName) -> $exe $taskArgs"
                    Add-Threat -Category 'Task' -Description "Suspicious scheduled task: $($task.TaskName)" `
                               -Path $task.TaskPath -Action 'Disable'
                    $found = $true
                }
            }
        }
    }

    if (-not $found) { Write-Safe 'Scheduled tasks look clean' }
}

# ── 4. File System Scan ────────────────────────────────────────────
function Scan-FileSystem {
    Write-Section 'Scanning File System (common malware paths)'
    $found = $false

    foreach ($dir in $ScanPaths) {
        if (-not (Test-Path $dir)) { continue }
        Write-Info "Scanning $dir ..."

        $cutoff = (Get-Date).AddDays(-7)
        $recent = Get-ChildItem -Path $dir -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object {
                $_.CreationTime -gt $cutoff -and
                $_.Extension -match '\.(exe|dll|scr|pif|bat|cmd|vbs|ps1|hta)$'
            } | Select-Object -First 50

        foreach ($file in $recent) {
            # Double-extension trick (e.g. invoice.pdf.exe)
            if ($file.Name -match '\.\w{2,4}\.(exe|scr|pif|com|bat|cmd)$') {
                Write-Threat "Double-extension file: $($file.FullName)"
                Add-Threat -Category 'File' -Description "Double-extension: $($file.Name)" `
                           -Path $file.FullName -Action 'Delete'
                $found = $true
                continue
            }

            # Very small EXE/DLL in temp (common dropper pattern)
            if ($file.Length -lt 50KB -and $file.Extension -match '\.(exe|dll)$' -and $file.DirectoryName -match '(?i)temp') {
                $sizeKB = [math]::Round($file.Length / 1KB, 1)
                Write-Threat "Tiny executable in temp: $($file.FullName) ($sizeKB KB)"
                Add-Threat -Category 'File' -Description "Tiny temp exe: $($file.Name)" `
                           -Path $file.FullName -Action 'Delete'
                $found = $true
                continue
            }

            # Hidden + system attributes on a user-writable location
            $isHidden = $file.Attributes -band [System.IO.FileAttributes]::Hidden
            $isSystem = $file.Attributes -band [System.IO.FileAttributes]::System
            if ($isHidden -and $isSystem -and $file.Extension -match '\.(exe|dll|bat|cmd|vbs|ps1)$') {
                Write-Threat "Hidden+System executable: $($file.FullName)"
                Add-Threat -Category 'File' -Description "Hidden system file: $($file.Name)" `
                           -Path $file.FullName -Action 'Delete'
                $found = $true
            }
        }
    }

    if (-not $found) { Write-Safe 'No suspicious files found in common paths' }
}

# ── 5. Network Connections ──────────────────────────────────────────
function Scan-Network {
    Write-Section 'Scanning Active Network Connections'
    $found = $false

    $connections = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue

    foreach ($conn in $connections) {
        $remote = $conn.RemoteAddress
        $port   = $conn.RemotePort

        if ($remote -eq '127.0.0.1' -or $remote -eq '::1') { continue }

        if ($C2Ports -contains $port) {
            $procId = $conn.OwningProcess
            $procName = (Get-Process -Id $procId -ErrorAction SilentlyContinue).ProcessName
            Write-Threat "Suspicious outbound connection: $procName (PID $procId) -> ${remote}:${port}"
            Add-Threat -Category 'Network' -Description "C2-like connection: $procName -> ${remote}:${port}" `
                       -Path "PID:$procId" -Action 'Kill'
            $found = $true
        }
    }

    if (-not $found) { Write-Safe 'No suspicious network connections detected' }
}

# ── 6. Hosts File Tampering ─────────────────────────────────────────
function Scan-HostsFile {
    Write-Section 'Checking Hosts File'
    $hostsPath = 'C:\Windows\System32\drivers\etc\hosts'
    $found = $false

    if (Test-Path $hostsPath) {
        $lines = Get-Content $hostsPath -ErrorAction SilentlyContinue |
            Where-Object { $_ -notmatch '^\s*#' -and $_ -match '\S' }

        foreach ($line in $lines) {
            if ($line -match '(?i)(windowsupdate|microsoft|kaspersky|malwarebytes|norton|avast|avg|bitdefender|sophos|mcafee|symantec|virustotal)') {
                Write-Threat "Hosts file hijack: $line"
                Add-Threat -Category 'Hosts' -Description "Hosts hijack: $line" `
                           -Path $hostsPath -Action 'Info'
                $found = $true
            }
        }
    }

    if (-not $found) { Write-Safe 'Hosts file looks clean' }
}

# ── 7. Windows Defender Status ──────────────────────────────────────
function Scan-DefenderStatus {
    Write-Section 'Checking Windows Defender Status'

    try {
        $defender = Get-MpComputerStatus -ErrorAction Stop

        if (-not $defender.AntivirusEnabled) {
            Write-Threat 'Windows Defender is DISABLED'
            Add-Threat -Category 'Defender' -Description 'Defender antivirus disabled' `
                       -Path 'Defender' -Action 'Info'
        }
        else {
            Write-Safe 'Defender antivirus is enabled'
        }

        if (-not $defender.RealTimeProtectionEnabled) {
            Write-Threat 'Real-time protection is OFF'
            Add-Threat -Category 'Defender' -Description 'Real-time protection off' `
                       -Path 'Defender' -Action 'Info'
        }
        else {
            Write-Safe 'Real-time protection is on'
        }

        $lastUpdate = $defender.AntivirusSignatureLastUpdated
        $daysSince = ((Get-Date) - $lastUpdate).Days
        if ($daysSince -gt 7) {
            Write-Threat "Defender signatures are $daysSince days old"
            Add-Threat -Category 'Defender' -Description "Outdated Defender signatures ($daysSince days)" `
                       -Path 'Defender' -Action 'Info'
        }
        else {
            Write-Safe "Defender signatures updated $daysSince day(s) ago"
        }
    }
    catch {
        Write-Info 'Could not query Windows Defender (may not be installed)'
    }
}

# ── Remediation ─────────────────────────────────────────────────────
function Invoke-Remediation {
    if ($script:Threats.Count -eq 0) {
        Write-Host ''
        Write-Host '  [OK] No threats found. System looks clean!' -ForegroundColor Green
        return
    }

    Write-Section 'Threat Summary'
    Write-Host ''
    for ($i = 0; $i -lt $script:Threats.Count; $i++) {
        $t = $script:Threats[$i]
        $color = 'Gray'
        switch ($t.Action) {
            'Kill'    { $color = 'Red' }
            'Delete'  { $color = 'Red' }
            'Disable' { $color = 'Yellow' }
        }
        $num = $i + 1
        Write-Host "  $num. [$($t.Category)] $($t.Description)" -ForegroundColor $color
        Write-Host "         Path: $($t.Path)  |  Suggested: $($t.Action)" -ForegroundColor DarkGray
    }

    if ($ScanOnly) {
        Write-Host ''
        Write-Host '  Scan-only mode. No changes made.' -ForegroundColor Cyan
        return
    }

    Write-Host ''
    $choice = Read-Host '  Remove/neutralize all threats? (Y)es / (N)o / (P)ick individually'

    switch ($choice.ToUpper()) {
        'Y' { Remove-AllThreats }
        'P' { Remove-PickThreats }
        default { Write-Host '  No action taken.' -ForegroundColor Cyan }
    }
}

function Remove-AllThreats {
    foreach ($t in $script:Threats) {
        Remove-SingleThreat $t
    }
}

function Remove-PickThreats {
    for ($i = 0; $i -lt $script:Threats.Count; $i++) {
        $t = $script:Threats[$i]
        $num = $i + 1
        $ans = Read-Host "  Remove [$num] $($t.Description)? (Y/N)"
        if ($ans -match '^[Yy]') {
            Remove-SingleThreat $t
        }
        else {
            Write-Host '  Skipped.' -ForegroundColor DarkGray
        }
    }
}

function Remove-SingleThreat($threat) {
    try {
        switch ($threat.Action) {
            'Kill' {
                if ($threat.Path -match '^PID:(\d+)$') {
                    Stop-Process -Id $Matches[1] -Force -ErrorAction Stop
                    Write-Host "  Killed PID $($Matches[1])" -ForegroundColor Green
                }
                else {
                    $procs = Get-Process | Where-Object {
                        try { $_.MainModule.FileName -eq $threat.Path } catch { $false }
                    }
                    foreach ($p in $procs) {
                        Stop-Process -Id $p.Id -Force -ErrorAction Stop
                        Write-Host "  Killed $($p.ProcessName) (PID $($p.Id))" -ForegroundColor Green
                    }
                    if (Test-Path $threat.Path) {
                        Quarantine-File $threat.Path
                    }
                }
            }
            'Delete' {
                if (Test-Path $threat.Path) {
                    Quarantine-File $threat.Path
                }
            }
            'Disable' {
                if ($threat.Category -eq 'Startup' -and $threat.Path -match '^(HK.+)\\(.+)$') {
                    Remove-ItemProperty -Path $Matches[1] -Name $Matches[2] -ErrorAction Stop
                    Write-Host "  Removed startup entry: $($Matches[2])" -ForegroundColor Green
                }
                elseif ($threat.Category -eq 'Task') {
                    Disable-ScheduledTask -TaskPath $threat.Path -ErrorAction Stop
                    Write-Host "  Disabled task: $($threat.Path)" -ForegroundColor Green
                }
            }
            'Info' {
                Write-Host "  [Info] Manual review recommended: $($threat.Description)" -ForegroundColor Yellow
            }
        }
    }
    catch {
        Write-Host "  Failed to remediate: $($_.Exception.Message)" -ForegroundColor DarkRed
    }
}

function Quarantine-File([string]$filePath) {
    if (-not (Test-Path $QuarantinePath)) {
        New-Item -ItemType Directory -Path $QuarantinePath -Force | Out-Null
    }
    $destName = (Split-Path $filePath -Leaf) + '.quarantined'
    $destPath = Join-Path $QuarantinePath $destName
    Move-Item -Path $filePath -Destination $destPath -Force
    Write-Host "  Quarantined: $filePath -> $destPath" -ForegroundColor Green
}

# ── Main Execution ──────────────────────────────────────────────────
$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

Write-Banner

$modeLabel = 'Scan & Remove'
if ($ScanOnly) { $modeLabel = 'Scan Only' }
Write-Host "  Mode: $modeLabel" -ForegroundColor Cyan
Write-Host "  Quarantine: $QuarantinePath" -ForegroundColor Cyan
$timeStr = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
Write-Host "  Time: $timeStr" -ForegroundColor Cyan

Scan-Processes
Scan-Startup
Scan-ScheduledTasks
Scan-FileSystem
Scan-Network
Scan-HostsFile
Scan-DefenderStatus

$stopwatch.Stop()
$elapsed = [math]::Round($stopwatch.Elapsed.TotalSeconds, 1)
$threatCount = $script:Threats.Count
Write-Host ''
Write-Host "  Scan completed in ${elapsed}s -- $threatCount threat(s) found." -ForegroundColor Cyan

Invoke-Remediation

# ── Export Report ───────────────────────────────────────────────────
if ($script:Threats.Count -gt 0) {
    $timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $reportPath = Join-Path $env:USERPROFILE "HackFinder_Report_${timestamp}.csv"
    $script:Threats | Export-Csv -Path $reportPath -NoTypeInformation -Encoding UTF8
    Write-Host ''
    Write-Host "  Report saved: $reportPath" -ForegroundColor Cyan
}

Write-Host ''
