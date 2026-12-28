# Port Analyzer server: set up, or take away. Run it through SetupServer.bat (in this folder), as administrator, on the server VM.
#
#   SetupServer.bat           Set up. Safe to re-run: it keeps the logs, the settings and the switch list, and re-creates
#                             the scheduled tasks (that is how a changed weekly day reaches Task Scheduler).
#   SetupServer.bat /remove   Take away the scheduled tasks, the website and its app pool, the share and installed.json.
#                             Keeps the log folder (log_root in the settings) and everything else in data\server.
#
# The service account's password is typed once, hidden. It becomes plain text only in memory, for the scheduled tasks
# (Register-ScheduledTask, in this process) and the website's app pool, and is cleared right after. It is never shown,
# logged, saved or put on any program's command line by this script.

$ErrorActionPreference = 'Stop'

$App = Split-Path -Parent $PSScriptRoot
$DataDir = Join-Path $App 'data'
$DataServer = Join-Path $DataDir 'server'
$SettingsFile = Join-Path $DataServer 'settings.json'
$InstalledFile = Join-Path $DataServer 'installed.json'
$SiteDir = Join-Path $DataServer 'site'                     # holds only the website's web.config
$WebLogs = Join-Path $DataServer 'web-logs'                 # the website's own messages (HttpPlatformHandler)
$Py = Join-Path $App '.venv\Scripts\python.exe'
$SiteName = 'Port Analyzer server'
$PoolName = 'Port Analyzer server'                          # update.bat recycles the app pool by this name
$ShareName = 'PortAnalyzerLogs'
$DefaultLogRoot = 'D:\PortAnalyzerLogs'
$TaskPrefix = 'Port Analyzer server - '                     # as in server\tasks.py
$Collections = @('status', 'macs', 'nightly', 'inactive', 'config')
$HandlerLink = 'https://www.iis.net/downloads/microsoft/httpplatformhandler'
$Inetsrv = Join-Path $env:windir 'System32\inetsrv'
$Schtasks = Join-Path $env:windir 'System32\schtasks.exe'
$Icacls = Join-Path $env:windir 'System32\icacls.exe'

# The scheduled tasks and the website use data\ in the app folder, so setup does too.
$env:PA_DATA_DIR = $null
Set-Location -LiteralPath $App


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
function Write-Step([string]$text) {
    Write-Host ''
    Write-Host "== $text" -ForegroundColor Cyan
}

function Write-Note([string]$text) {
    Write-Host "   $text"
}

function Write-Warn([string]$text) {
    Write-Host "   $text" -ForegroundColor Yellow
}

function Stop-Setup([string]$text) {
    Write-Host ''
    Write-Host "   $text" -ForegroundColor Red
    Write-Host '   Nothing is lost: fix that, then run SetupServer.bat again.'
    exit 1
}

function Read-Answer([string]$question, [string]$default) {
    $prompt = if ($default) { "   $question [$default]" } else { "   $question" }
    $answer = "$(Read-Host $prompt)".Trim()
    if ($answer) { return $answer }
    return $default
}

function Read-YesNo([string]$question, [bool]$default) {
    $hint = if ($default) { 'Y/n' } else { 'y/N' }
    $answer = "$(Read-Host "   $question ($hint)")".Trim().ToLower()
    if (-not $answer) { return $default }
    return $answer.StartsWith('y')
}

function ConvertTo-Arg([string]$value) {
    # One argument, quoted the way Windows programs read their command line.
    if ($value.Length -gt 0 -and $value -notmatch '[\s"]') { return $value }
    $quoted = [regex]::Replace($value, '(\\*)"',
        [System.Text.RegularExpressions.MatchEvaluator] { param($m) ($m.Groups[1].Value * 2) + '\"' })
    $quoted = [regex]::Replace($quoted, '(\\+)$', '$1$1')
    return '"' + $quoted + '"'
}

function Invoke-Exe([string]$exe, [string[]]$argList) {
    # Runs a program and returns @{Code; Output}. It prints nothing and never shows its arguments. PowerShell 5.1
    # mangles arguments with quotes in them (schtasks /TR "...\ServerTask.bat" status), so this quotes them itself.
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = (@($argList | ForEach-Object { ConvertTo-Arg $_ }) -join ' ')
    $psi.WorkingDirectory = $App
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $psi.Arguments = ''
    $p.StandardInput.Close()                                # a program that asks a question gets no answer
    $err = $p.StandardError.ReadToEndAsync()
    $out = $p.StandardOutput.ReadToEnd()
    $p.WaitForExit()
    return New-Object psobject -Property @{ Code = $p.ExitCode; Output = ($out + $err.Result).Trim() }
}

function Invoke-Python([string[]]$pyArgs, [string]$what) {
    # The app's Python, its output shown as it goes.
    & $Py @pyArgs
    if ($LASTEXITCODE -ne 0) { Stop-Setup "$what didn't work (see the messages above)." }
}

function Read-JsonFile([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    try {
        return [IO.File]::ReadAllText($path, [Text.Encoding]::UTF8) | ConvertFrom-Json
    } catch {
        return $null
    }
}

function Write-TextFile([string]$path, [string]$text) {
    [IO.File]::WriteAllText($path, $text, (New-Object System.Text.UTF8Encoding $false))
}

function Test-Account([string]$name) {
    try {
        $who = New-Object System.Security.Principal.NTAccount($name)
        [void]$who.Translate([System.Security.Principal.SecurityIdentifier])
        return $true
    } catch {
        return $false
    }
}

function Read-DomainName([string]$question, [string]$default) {
    while ($true) {
        $name = Read-Answer $question $default
        if ($name -notmatch '^[^\\]+\\[^\\]+$') {
            Write-Warn 'Type it as DOMAIN\name.'
        } elseif (-not (Test-Account $name)) {
            Write-Warn "Windows can't find $name. Check the spelling."
        } else {
            return $name
        }
    }
}

function Find-Python {
    # Python 3.9 or newer, like RunAnalyzer.bat: py -3 first, then python.
    $test = 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)'
    foreach ($candidate in @(@('py', '-3'), @('python'))) {
        $cmd = Get-Command $candidate[0] -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $cmd) { continue }
        $extra = @($candidate | Select-Object -Skip 1)
        $r = Invoke-Exe $cmd.Path ($extra + @('-c', $test))
        if ($r.Code -eq 0) { return @{ Exe = $cmd.Path; Args = $extra } }
    }
    return $null
}

function Grant-Folder([string]$path, [string[]]$grants) {
    $argList = @($path)
    foreach ($g in $grants) { $argList += @('/grant', $g) }
    $r = Invoke-Exe $Icacls $argList
    if ($r.Code -ne 0) { Stop-Setup "Couldn't set the rights on ${path}: $($r.Output)" }
    Write-Note "$path : $($grants -join ', ')"
}

function Open-Iis {
    Add-Type -Path (Join-Path $Inetsrv 'Microsoft.Web.Administration.dll')
    return New-Object Microsoft.Web.Administration.ServerManager
}

function Test-HttpPlatformHandler {
    $sm = Open-Iis
    foreach ($m in $sm.GetApplicationHostConfiguration().GetSection('system.webServer/globalModules').GetCollection()) {
        if ($m['name'] -eq 'httpPlatformHandler') { return $true }
    }
    return $false
}

$WeekDays = @{ MON = 'Monday'; TUE = 'Tuesday'; WED = 'Wednesday'; THU = 'Thursday'; FRI = 'Friday';
               SAT = 'Saturday'; SUN = 'Sunday' }

function New-ServerTaskDefinition([string]$name, [string[]]$taskArgs) {
    # One task from its `python -m server tasks definitions` entry (the schtasks /Create arguments), built in this
    # process so it can be registered with Register-ScheduledTask: the password never goes on a command line.
    $opt = @{}
    for ($i = 0; $i -lt $taskArgs.Count; $i++) {
        if ($taskArgs[$i] -match '^/(SC|MO|ST|D|TR|RU)$' -and $i + 1 -lt $taskArgs.Count) {
            $opt[$Matches[1]] = $taskArgs[$i + 1]
            $i++
        }
    }
    if (-not $opt['RU']) { Stop-Setup "The settings have no run_as account, so '$name' can't be made." }
    if ($opt['TR'] -notmatch '^"([^"]+)"\s*(.*)$') { Stop-Setup "Unexpected command for '$name': $($opt['TR'])" }
    $action = New-ScheduledTaskAction -Execute $Matches[1] -Argument $Matches[2] -WorkingDirectory $App
    # Every task is weekly: once on each business day (MON,TUE,WED,THU,FRI) or, for inactive, on its one day.
    # One run a day, weekdays, inside business hours; the server refuses any other run too.
    if ($opt['SC'] -ne 'WEEKLY') { Stop-Setup "Unexpected schedule for '$name': $($opt['SC'])" }
    $start = Get-Date $opt['ST']
    $days = @()
    foreach ($d in ($opt['D'] -split ',')) {
        $day = $WeekDays[$d.Trim()]
        if (-not $day) { Stop-Setup "Unexpected weekday for '$name': $d" }
        $days += $day
    }
    $trigger = New-ScheduledTaskTrigger -Weekly -WeeksInterval 1 -DaysOfWeek $days -At $start
    # Local time with no zone (as schtasks does), so the task keeps its clock time across daylight saving.
    $trigger.StartBoundary = $start.ToString('yyyy-MM-ddTHH:mm:ss')
    # Parallel: a run that starts while the last one is still going exits at once and records "skipped: previous
    # run still going" (the run lock), which is what the Collections page counts (otherwise Task Scheduler drops it unseen).
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances Parallel -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    return @{ User = $opt['RU']; Task = (New-ScheduledTask -Action $action -Trigger $trigger -Settings $settings) }
}

function Grant-TaskAccess([string]$taskName, [string]$account) {
    # The website's app pool runs as the service account and turns collections on and off with schtasks /Change.
    # Task Scheduler's default rights let a task's own account only read and run it, so give it full access.
    try {
        $sid = (New-Object System.Security.Principal.NTAccount($account)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    } catch {
        Stop-Setup "Couldn't find the account ${account}: $($_.Exception.Message)"
    }
    $ace = "(A;;FA;;;$sid)"
    try {
        $service = New-Object -ComObject Schedule.Service
        $service.Connect()
        $task = $service.GetFolder('\').GetTask($taskName)
        # DACL only (4): reading the SACL needs SeSecurityPrivilege, which an elevated PowerShell doesn't turn on.
        $sd = $task.GetSecurityDescriptor(4)
        if ($sd.Contains($ace)) { return }
        $sd = $sd + $ace                                    # the new entry goes at the end of the DACL
        $task.SetSecurityDescriptor($sd, 0)                 # 0: not TASK_DONT_ADD_PRINCIPAL_ACE (0x10)
    } catch {
        Write-Warn "Couldn't let $account change '$taskName': $($_.Exception.Message)"
        Write-Warn 'The Collections page will say Task Scheduler refused when it turns that collection on or off.'
    }
}


# ---------------------------------------------------------------------------
# Removing
# ---------------------------------------------------------------------------
function Remove-Server {
    Write-Step 'Taking away the Port Analyzer server'
    foreach ($c in $Collections) {
        $r = Invoke-Exe $Schtasks @('/Delete', '/TN', ($TaskPrefix + $c), '/F')
        if ($r.Code -eq 0) { Write-Note "Scheduled task removed: $TaskPrefix$c" }
        else { Write-Note "Scheduled task $TaskPrefix${c}: $($r.Output)" }
    }
    if (Test-Path -LiteralPath (Join-Path $Inetsrv 'Microsoft.Web.Administration.dll')) {
        $sm = Open-Iis
        $site = $sm.Sites[$SiteName]
        if ($site) { $sm.Sites.Remove($site); Write-Note "Website removed: $SiteName" }
        $pool = $sm.ApplicationPools[$PoolName]
        if ($pool) { $sm.ApplicationPools.Remove($pool); Write-Note "App pool removed: $PoolName" }
        $sm.CommitChanges()
    }
    if (Get-SmbShare -Name $ShareName -ErrorAction SilentlyContinue) {
        Remove-SmbShare -Name $ShareName -Force
        Write-Note "Share removed: $ShareName"
    }
    if (Test-Path -LiteralPath $InstalledFile) { Remove-Item -LiteralPath $InstalledFile -Force }
    $settings = Read-JsonFile $SettingsFile
    $logs = if ($settings -and $settings.log_root) { $settings.log_root } else { $DefaultLogRoot }
    Write-Host ''
    Write-Note "Kept: the logs in $logs, and the settings, switch list and website folder in $DataServer."
    Write-Note "The switch logins stay in the service account's Credential Manager."
    Write-Note 'To set the server up again, run server\SetupServer.bat.'
}


# ---------------------------------------------------------------------------
# Start
# ---------------------------------------------------------------------------
$me = New-Object System.Security.Principal.WindowsPrincipal ([System.Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Stop-Setup 'Run SetupServer.bat as administrator (right-click it, Run as administrator).'
}

$unknown = @($args | Where-Object { $_ -notmatch '^[/-]remove$' })
if ($unknown.Count -gt 0) { Stop-Setup "Unknown option: $($unknown -join ' '). Use SetupServer.bat, or SetupServer.bat /remove." }
if (@($args).Count -gt 0) {
    Remove-Server
    exit 0
}

Write-Host ''
Write-Host 'Port Analyzer server setup' -ForegroundColor Cyan
Write-Note 'Safe to re-run: it keeps the logs, the settings and the switch list, and re-creates the scheduled'
Write-Note 'tasks from the settings (that is how a changed weekly day reaches Task Scheduler).'

$installed = Read-JsonFile $InstalledFile
$settings = Read-JsonFile $SettingsFile

Write-Step 'Questions'
$defaultAccount = if ($installed -and $installed.account) { $installed.account } elseif ($settings -and $settings.run_as) { $settings.run_as } else { '' }
$defaultGroup = if ($installed -and $installed.group) { $installed.group } else { '' }
$defaultLogRoot = if ($settings -and $settings.log_root) { $settings.log_root } else { $DefaultLogRoot }
$Account = Read-DomainName 'Service account the collections and the website run as (DOMAIN\name)' $defaultAccount
$Group = Read-DomainName 'Domain group allowed to open the website and the share (DOMAIN\group)' $defaultGroup
$LogRoot = Read-Answer 'Folder for the logs' $defaultLogRoot
# Absolute, so the tasks (which start in the app folder) and the website (which may not) read the same folder.
try {
    $LogRoot = [IO.Path]::GetFullPath([IO.Path]::Combine($App, $LogRoot))
} catch {
    Stop-Setup "'$LogRoot' isn't a folder path: $($_.Exception.Message)"
}
$logDrive = [IO.Path]::GetPathRoot($LogRoot)
if (-not $logDrive -or -not (Test-Path -LiteralPath $logDrive)) {
    Stop-Setup "The drive $logDrive for the logs doesn't exist on this server. Run SetupServer.bat again and pick a folder on a drive it has."
}
if ($LogRoot.Length -gt 3) { $LogRoot = $LogRoot.TrimEnd('\') }
do {
    $securePassword = Read-Host -AsSecureString "   Password for $Account (hidden; for the scheduled tasks and the website; not saved by setup)"
} while ($securePassword.Length -eq 0)


Write-Step 'Python and the libraries (.venv)'
if (-not (Test-Path -LiteralPath $Py)) {
    $python = Find-Python
    if (-not $python) {
        Stop-Setup 'Python 3.9 or newer is not installed. Install it for all users from https://www.python.org/downloads/'
    }
    Write-Note 'Making .venv. This takes a minute...'
    & $python.Exe @($python.Args + @('-m', 'venv', '.venv'))
    if ($LASTEXITCODE -ne 0) { Stop-Setup "Couldn't make .venv (see the messages above)." }
}
$base = "$(& $Py -c 'import sys; print(sys.base_prefix)')".Trim()
if ($base -like "$env:SystemDrive\Users\*") {
    Stop-Setup ("Python is installed for one user only ($base), so $Account can't run it. Install Python " +
                'for all users, delete the .venv folder, then run SetupServer.bat again.')
}
Invoke-Python @('-m', 'pip', 'install', '--disable-pip-version-check', '-r', 'requirements.txt', 'pywin32') 'Installing the libraries'
Copy-Item -LiteralPath 'requirements.txt' -Destination '.venv\requirements.installed' -Force


Write-Step 'Settings and folders'
foreach ($dir in @($DataServer, $SiteDir, $WebLogs, $LogRoot)) {
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
}
# run_as: the scheduled tasks run as the service account (tasks definitions then include /RU).
$env:PA_SETUP_RUN_AS = $Account
$env:PA_SETUP_LOG_ROOT = $LogRoot
Invoke-Python @('-c', ("import os; from server.store import Store; s = Store('data'); x = s.settings(); " +
                       "x['run_as'] = os.environ['PA_SETUP_RUN_AS']; x['log_root'] = os.environ['PA_SETUP_LOG_ROOT']; " +
                       "s.save_settings(x)")) 'Saving the settings'
$env:PA_SETUP_RUN_AS = $null
$env:PA_SETUP_LOG_ROOT = $null
Write-Note "Saved in ${SettingsFile}: runs as $Account, logs in $LogRoot"

$countOut = & $Py -c "from server.store import Store; print(len(Store('data').switches()))"
if ($LASTEXITCODE -ne 0) { Stop-Setup "Couldn't read the server's switch list (see the messages above)." }
$count = "$countOut".Trim()
if ($count -eq '0') {
    $pcList = Join-Path $DataDir 'switches.csv'
    if (Test-Path -LiteralPath $pcList) {
        & $Py -m server import-switches $pcList
        if ($LASTEXITCODE -ne 0) { Write-Warn "The switch list wasn't imported (see above). Add the switches on the website's Server settings page." }
    } else {
        Write-Note "No data\switches.csv to start from. Add the switches on the website's Server settings page."
    }
} else {
    Write-Note "The server's switch list has $count switches; left as it is."
}

Write-Note 'Folder rights:'
Grant-Folder $App @("${Account}:(OI)(CI)RX")
Grant-Folder $DataServer @("${Account}:(OI)(CI)M")
Grant-Folder $LogRoot @("${Account}:(OI)(CI)M", "${Group}:(OI)(CI)RX")
Grant-Folder $SiteDir @("${Group}:(OI)(CI)RX")


Write-Step 'IIS'
if (-not (Get-Command Install-WindowsFeature -ErrorAction SilentlyContinue)) {
    Stop-Setup 'Install-WindowsFeature is missing: the server setup needs Windows Server.'
}
Write-Note 'Web-Server, Web-Windows-Auth, Web-Url-Auth (this can take a few minutes the first time)...'
$features = Install-WindowsFeature -Name Web-Server, Web-Windows-Auth, Web-Url-Auth, Web-Mgmt-Console
if (-not $features.Success) { Stop-Setup "Windows couldn't install the IIS features." }
if ("$($features.RestartNeeded)" -eq 'Yes') { Write-Warn 'Windows wants a restart for IIS. Restart, then run SetupServer.bat again.' }

$siteOk = $true
while (-not (Test-HttpPlatformHandler)) {
    Write-Warn "IIS's HttpPlatformHandler isn't installed. It starts the website's Python. Download and install it from:"
    Write-Warn "  $HandlerLink"
    $answer = Read-Answer 'Install it, then press Enter to check again. Or type S to skip the website for now' ''
    if ($answer -match '^[sS]') {
        $siteOk = $false
        Write-Warn 'Skipping the website. Run SetupServer.bat again after installing HttpPlatformHandler.'
        break
    }
}

$stopSites = @()
if ($siteOk) {
    $sm = Open-Iis
    foreach ($other in @($sm.Sites)) {
        if ($other.Name -eq $SiteName) { continue }
        $on80 = @($other.Bindings | Where-Object { $_.Protocol -eq 'http' -and $_.BindingInformation -match '^\*:80:$' })
        $state = 'Unknown'
        try { $state = "$($other.State)" } catch { }
        if ($on80.Count -eq 0 -or $state -eq 'Stopped') { continue }
        if (Read-YesNo "The site '$($other.Name)' uses port 80. Stop it so the Port Analyzer website can have it?" $true) {
            $stopSites += $other.Name
        } else {
            $siteOk = $false
            Write-Warn "Skipping the website: port 80 is taken by '$($other.Name)'."
        }
    }
}


# The password, as plain text, only from here to the end of the try block below.
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePassword)
try {
    $plainPassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
}
try {
    Write-Step 'Scheduled tasks'
    Write-Note 'Re-creating them from the settings (replacing any that exist), so a re-run always brings them up to date.'
    $json = (& $Py -m server tasks definitions) -join "`n"
    if ($LASTEXITCODE -ne 0) { Stop-Setup "Couldn't read the task definitions (see the messages above)." }
    $definitions = $json | ConvertFrom-Json
    foreach ($task in $definitions.PSObject.Properties) {
        $made = New-ServerTaskDefinition $task.Name @($task.Value)
        try {
            Register-ScheduledTask -TaskName $task.Name -TaskPath '\' -InputObject $made.Task -User $made.User -Password $plainPassword -Force | Out-Null
        } catch {
            Stop-Setup "Task Scheduler couldn't make '$($task.Name)': $($_.Exception.Message) (Is the password right?)"
        }
        Grant-TaskAccess $task.Name $Account
        Write-Note "Made: $($task.Name)"
    }
    Write-Note 'Turning each collection on or off as the settings say:'
    Invoke-Python @('-m', 'server', 'tasks', 'sync') 'Turning the collections on or off'

    if ($siteOk) {
        Write-Step 'Website'
        $template = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'web.config.template'), [Text.Encoding]::UTF8)
        $values = @{ '{{PYTHON}}' = $Py; '{{APP}}' = $App; '{{WEBLOGS}}' = $WebLogs; '{{GROUP}}' = $Group }
        foreach ($key in $values.Keys) { $template = $template.Replace($key, [Security.SecurityElement]::Escape($values[$key])) }
        Write-TextFile (Join-Path $SiteDir 'web.config') $template
        Write-Note "web.config written in $SiteDir"

        $sm = Open-Iis
        foreach ($name in $stopSites) { $sm.Sites[$name].ServerAutoStart = $false }
        $pool = $sm.ApplicationPools[$PoolName]
        if (-not $pool) { $pool = $sm.ApplicationPools.Add($PoolName) }
        $pool.ManagedRuntimeVersion = ''
        $pool.ProcessModel.IdentityType = [Microsoft.Web.Administration.ProcessModelIdentityType]::SpecificUser
        $pool.ProcessModel.UserName = $Account
        $pool.ProcessModel.Password = $plainPassword
        $pool.ProcessModel.LoadUserProfile = $true          # Credential Manager needs the account's profile
        try { $pool.ProcessModel.SetAttributeValue('setProfileEnvironment', $true) } catch { }
        $site = $sm.Sites[$SiteName]
        if (-not $site) {
            $site = $sm.Sites.Add($SiteName, 'http', '*:80:', $SiteDir)
        } else {
            $site.Applications['/'].VirtualDirectories['/'].PhysicalPath = $SiteDir
        }
        $site.Applications['/'].ApplicationPoolName = $PoolName
        $site.ServerAutoStart = $true
        # web.config sets the sign-in, the access rule and the handler; IIS locks those sections unless allowed here.
        $config = $sm.GetApplicationHostConfiguration()
        foreach ($section in @('system.webServer/handlers',
                               'system.webServer/security/authentication/anonymousAuthentication',
                               'system.webServer/security/authentication/windowsAuthentication',
                               'system.webServer/security/authorization')) {
            $config.GetSection($section, $SiteName).OverrideMode = 'Allow'
        }
        $sm.CommitChanges()
        Write-Note "Site '$SiteName' on port 80, app pool '$PoolName' running as $Account"
    }
} finally {
    $plainPassword = $null
    Remove-Variable -Name plainPassword -ErrorAction SilentlyContinue
    $securePassword.Dispose()
}

if ($siteOk) {
    $sm = Open-Iis
    foreach ($name in $stopSites) {
        try { [void]$sm.Sites[$name].Stop(); Write-Note "Stopped the site '$name'." } catch { Write-Warn "Couldn't stop '$name': $_" }
    }
    $pool = $sm.ApplicationPools[$PoolName]
    try {
        if ("$($pool.State)" -eq 'Started') { [void]$pool.Recycle() } else { [void]$pool.Start() }
        if ("$($sm.Sites[$SiteName].State)" -ne 'Started') { [void]$sm.Sites[$SiteName].Start() }
        Write-Note "Website: http://$env:COMPUTERNAME/"
    } catch {
        Write-Warn "The website didn't start: $_"
    }
}


Write-Step 'Share'
$share = Get-SmbShare -Name $ShareName -ErrorAction SilentlyContinue
if ($share -and $share.Path.TrimEnd('\') -ne $LogRoot.TrimEnd('\')) {
    Remove-SmbShare -Name $ShareName -Force                 # it pointed at an old log folder; the folder stays
    $share = $null
}
if (-not $share) {
    New-SmbShare -Name $ShareName -Path $LogRoot -ReadAccess $Group -Description 'Port Analyzer server logs (read-only)' | Out-Null
} else {
    Grant-SmbShareAccess -Name $ShareName -AccountName $Group -AccessRight Read -Force | Out-Null
}
Write-Note "\\$env:COMPUTERNAME\$ShareName (read-only for $Group)"


$marker = [ordered]@{
    installed = (Get-Date -Format 's')
    account = $Account
    group = $Group
    site = $(if ($siteOk) { $SiteName } else { '' })
}
Write-TextFile $InstalledFile ($marker | ConvertTo-Json)


Write-Step "Switch logins and the access check (as $Account)"
Write-Note "The switch logins are saved in $Account's Windows Credential Manager, so they are typed in a"
Write-Note "window that runs as that account. Windows (runas) asks for $Account's password once more, here;"
Write-Note 'then a new window opens. It asks for the SNMP login (Enter keeps a saved one), checks every switch'
Write-Note 'with it (check-access), and waits for a key. The scheduled tasks are already set up. Only the config'
Write-Note 'backup collection logs in (telnet/SSH): to type that login too, run set-logins --cli, or turn config'
Write-Note 'backup on first.'
$inner = "cmd /c title Port Analyzer server logins & cd /d \`"$App\`" && .venv\Scripts\python.exe -m server set-logins " +
         '& .venv\Scripts\python.exe -m server check-access & pause'
$runasArgs = "/user:$Account `"$inner`""
if (Read-YesNo 'Open that window now?' ($null -eq $installed)) {
    $p = Start-Process -FilePath (Join-Path $env:windir 'System32\runas.exe') -ArgumentList $runasArgs -NoNewWindow -Wait -PassThru
    if ($p.ExitCode -ne 0) { Write-Warn 'runas did not open the window (see its message above).' }
}
Write-Note 'To type the logins or check access again later, run this in a Command Prompt:'
Write-Note "  runas $runasArgs"


Write-Host ''
Write-Host 'Setup finished.' -ForegroundColor Green
if ($siteOk) { Write-Note "Website: http://$env:COMPUTERNAME/ (for $Group)" }
Write-Note "Logs: $LogRoot, shared as \\$env:COMPUTERNAME\$ShareName"
Write-Note 'The collections start off. Turn them on from the website (Collections page).'
Write-Note 'Re-run server\SetupServer.bat any time; server\SetupServer.bat /remove takes the server away and keeps the logs.'
exit 0
