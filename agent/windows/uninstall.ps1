<#
.SYNOPSIS
  Removes the Log Monitor agent from this PC. Usually started by uninstall.cmd:
    double-click uninstall.cmd, or Settings > Apps > the agent > Uninstall   lists what it removes and asks first
    uninstall.cmd /quiet                                                      GPO / SCCM (administrator or SYSTEM)
    uninstall.cmd /keepdata                                                   keeps C:\ProgramData\wlm-agent

.DESCRIPTION
  Always removed:
    - the agent service: knuh-agent, its name before 0.2.2 (wlm-agent), -ServiceName, and any service that runs the
      agent config C:\ProgramData\wlm-agent\fluent-bit.yaml
    - the Settings > Apps entry and C:\Program Files\knuh-agent (the uninstaller copy made by install.ps1). Last, and only
      when everything else asked for is gone, so that a failed run can be repeated from Settings > Apps.
  -RemoveFluentBit  also Fluent Bit, when the agent package unpacked it: its folder has the package's marker file, or
                    (packages without the marker) it is C:\Program Files\fluent-bit, without an uninstaller of its own, on
                    a PC that has the agent. Kept when another service, scheduled task or running program uses it, and
                    when it was installed with its own setup program or another installer (the list then says so, and names
                    the uninstaller in that folder, Uninstall.exe, when it is safe to run).
  -RemoveData       also C:\ProgramData\wlm-agent: the config with the ingest API key, the CA, read positions, unsent logs
                    (buffer) and fluent-bit.log.
  Never goes through a link (junction, symbolic link): a link is removed itself, not what it points to. A folder that
  accounts other than SYSTEM / Administrators can change is kept (users can create folders in C:\ProgramData).
  -Interactive      double-click mode: asks for administrator rights (Windows prompt) when needed, lists what it will
                    remove, asks before removing and waits for Enter at the end.
  Exit code: 0 = removed (or nothing was installed), 1 = something is left (see the messages), 1223 = cancelled.
  Run directly without switches it removes the service and the Settings > Apps entry only (data and Fluent Bit stay).
  (Messages are in English on purpose: Windows PowerShell 5.1 misreads non-ASCII in BOM-less scripts.)
#>
param(
    [switch] $RemoveData,
    [switch] $RemoveFluentBit,
    [switch] $Interactive,
    # Same as install.ps1 -ServiceName when a custom name was used
    [string] $ServiceName = "knuh-agent",
    # Set by this script when it starts itself again to get administrator rights (not for people)
    [switch] $Elevated
)

$ErrorActionPreference = "Stop"
# Tells uninstall.cmd that the script runs: see install.ps1 (same file name rule)
if ($env:WLM_AGENT_STARTED -and -not $Elevated -and ([System.IO.Path]::GetFileName($env:WLM_AGENT_STARTED) -like "wlm-agent-*.started")) {
    try { [System.IO.File]::Open($env:WLM_AGENT_STARTED, [System.IO.FileMode]::CreateNew).Close() } catch { }
}
$Self = $MyInvocation.MyCommand.Definition
# Same names as install.ps1
$DataDir = "C:\ProgramData\wlm-agent"
$AppDir = "C:\Program Files\knuh-agent"
$AppKey = "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\knuh-agent"
$FluentBitMarker = "installed-by-log-monitor-agent.txt"
# The marker file starts with this while the setup program of Fluent Bit installs into the folder
$MarkerSetup = "Fluent Bit is being installed here by its setup program"
$DefaultFluentBitDir = "C:\Program Files\fluent-bit"
# Every agent service runs this config, whatever its name
$AgentConfig = "$DataDir\fluent-bit.yaml".ToLower()
# No one to answer in a service session (GPO startup script, SCCM): never ask or wait there
$Interactive = $Interactive -and [Environment]::UserInteractive

function Wait-Close {
    if ($Interactive) {
        Write-Host ""
        try { [void](Read-Host "Press Enter to close") } catch { }
    }
}
# -Interactive: show the error and keep the window open. Otherwise the usual error record and exit code 1 (GPO / SCCM logs).
trap {
    if (-not $Interactive) { break }
    Write-Host ""
    Write-Host "ERROR: $_" -ForegroundColor Red
    Wait-Close
    exit 1
}

function Test-Admin {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
# Same parameters again, as one command line for powershell.exe -File
function Format-Arguments($bound) {
    $out = @()
    foreach ($p in $bound.GetEnumerator()) {
        if (@("Interactive", "Elevated") -contains $p.Key) { continue }
        if ($p.Value -is [System.Management.Automation.SwitchParameter]) {
            if ($p.Value.IsPresent) { $out += "-$($p.Key)" }
            continue
        }
        $value = [string]$p.Value
        if ($value.Contains('"')) { throw "-$($p.Key) must not contain a double quote." }
        # A trailing backslash would escape the closing quote
        if ($value.EndsWith('\')) { $value += '\' }
        $out += "-$($p.Key)", ('"' + $value + '"')
    }
    return $out
}
function Get-AgentServices {
    $names = @($ServiceName, "knuh-agent", "wlm-agent")
    return @(Get-CimInstance -ClassName Win32_Service | Where-Object {
        ($names -contains $_.Name) -or ($_.PathName -and $_.PathName.ToLower().Contains($AgentConfig))
    })
}
function Open-Hklm([Microsoft.Win32.RegistryView] $view) {
    return [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
}
function Test-AppEntry {
    $hklm = Open-Hklm ([Microsoft.Win32.RegistryView]::Registry64)
    try {
        $key = $hklm.OpenSubKey($AppKey)
        if ($key) { $key.Close(); return $true }
        return $false
    } finally { $hklm.Close() }
}
# Marked for deletion: Windows deletes the service once no program holds it open (services.msc, Event Viewer), or at
# restart. Measured: a delete that worked while a program held the service sets DeleteFlag = 1 in its key; a failed or
# hung sc.exe delete sets nothing, and the service starts again at the next boot. $true also when the key is gone.
function Test-DeleteMarked([string] $name) {
    $hklm = Open-Hklm ([Microsoft.Win32.RegistryView]::Registry64)
    try {
        $key = $hklm.OpenSubKey("SYSTEM\CurrentControlSet\Services\$name")
        if (-not $key) { return $true }
        try { return ([int]$key.GetValue("DeleteFlag", 0) -eq 1) } finally { $key.Close() }
    } finally { $hklm.Close() }
}
function Get-ExePath([string] $commandLine) {
    if ($commandLine -match '^\s*"([^"]+)"') { return $Matches[1] }
    if ($commandLine -match '^\s*(\S+)') { return $Matches[1] }
    return ""
}
# "C:\X\bin\fluent-bit.exe" -> "C:\X"
function Get-FluentBitDir([string] $exe) {
    if (-not $exe) { return "" }
    $bin = Split-Path -Parent $exe
    if (-not $bin -or (Split-Path -Leaf $bin) -ne "bin") { return "" }
    return (Split-Path -Parent $bin)
}
# Is anything at $path (a link is not followed)? Throws when that cannot be told.
function Test-There([string] $path) {
    try { [void][System.IO.File]::GetAttributes($path); return $true } catch {
        $e = $_.Exception
        if ($e.InnerException) { $e = $e.InnerException }
        if ($e -is [System.IO.FileNotFoundException] -or $e -is [System.IO.DirectoryNotFoundException]) { return $false }
        throw
    }
}
# What this run removes besides the services and the Settings > Apps entry, as far as it shows without administrator
# rights (only whether it is there, measured: the folders are locked): C:\Program Files\knuh-agent, the data with
# -RemoveData, and with -RemoveFluentBit the Fluent Bit folders it would remove (with the package's marker file, or the
# default folder without an uninstaller of its own).
function Get-Watched {
    $paths = @($AppDir)
    if ($RemoveData) { $paths += $DataDir }
    if ($RemoveFluentBit) {
        $dirs = @(@(Get-AgentServices | ForEach-Object { Get-FluentBitDir (Get-ExePath $_.PathName) }) + @($DefaultFluentBitDir) |
            Where-Object { $_ } | Sort-Object -Unique)
        foreach ($dir in $dirs) {
            if (Test-There (Join-Path $dir $FluentBitMarker)) { $paths += $dir }
            elseif ($dir -eq $DefaultFluentBitDir -and (Test-There (Join-Path $dir "bin\fluent-bit.exe")) -and
                -not (Test-There (Join-Path $dir "Uninstall.exe"))) { $paths += $dir }
        }
    }
    return @($paths | Where-Object { Test-There $_ })
}
# Double-click without administrator rights: run this script again as administrator (Windows prompt) in a new window
# and wait for it. Returns its exit code; 1223 when the prompt was refused.
function Invoke-Elevated([string] $script, [string[]] $arguments) {
    # A mapped network drive (Z:) does not exist in the elevated session: use its \\server\share path
    if ($script -match '^[A-Za-z]:\\') {
        $drive = Get-PSDrive -Name $script.Substring(0, 1) -PSProvider FileSystem -ErrorAction SilentlyContinue
        if ($drive -and $drive.DisplayRoot -like '\\*') { $script = $drive.DisplayRoot.TrimEnd('\') + $script.Substring(2) }
    }
    $line = (@("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ('"' + $script + '"')) + $arguments) -join " "
    Write-Host "Administrator rights are needed: approve the Windows prompt. The rest runs in a new window."
    # Process.Start, not Start-Process: in Windows PowerShell 5.1 Start-Process drops the Windows error code, and a "No"
    # at the prompt (1223) looked like any other failure
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = Join-Path $PSHOME "powershell.exe"
    $psi.Arguments = $line
    $psi.Verb = "runas"
    $psi.UseShellExecute = $true
    $psi.WorkingDirectory = $env:SystemRoot
    # Before: the Settings > Apps entry goes last, only when all asked for is removed. Without one (installed by a 0.9.1 or
    # older package, or its registration failed) what this run removes is noted instead ($null: could not be read).
    $hadEntry = $false
    $watched = $null
    try {
        $hadEntry = Test-AppEntry
        if (-not $hadEntry) { $watched = @(Get-Watched) }
    } catch { }
    try {
        $p = [System.Diagnostics.Process]::Start($psi)
    } catch {
        $e = $_.Exception
        while ($e -and -not ($e -is [System.ComponentModel.Win32Exception])) { $e = $e.InnerException }
        if ($e -and $e.NativeErrorCode -eq 1223) {
            Write-Host "Cancelled: administrator rights were not given. Nothing was changed."
            Wait-Close
            return 1223
        }
        Write-Host "Could not start as administrator: $($_.Exception.Message)"
        Write-Host "Right-click the file > Run as administrator."
        Wait-Close
        return 1
    }
    $p.WaitForExit()
    $code = $p.ExitCode
    # Closed with its X button (STATUS_CONTROL_C_EXIT, measured): at its question, while it ran, at an error, or after
    # "Done" at "Press Enter to close". Which one is told by what is left (see above).
    if ($code -eq -1073741510) {
        $done = $false
        try {
            $left = @(Get-AgentServices | Where-Object { -not (Test-DeleteMarked $_.Name) })
            if (-not $left.Count -and -not (Test-AppEntry)) {
                if ($hadEntry) { $done = $true }
                elseif ($null -ne $watched) { $done = -not @($watched | Where-Object { Test-There $_ }).Count }
            }
        } catch { }
        if ($done) {
            Write-Host "The administrator window was closed. The agent is removed."
            $code = 0
        } else {
            Write-Host "The administrator window was closed before the uninstall finished, or something was kept. Run uninstall.cmd again: it lists what is left."
            $code = 1
        }
        Wait-Close
        return $code
    }
    # 0, 1 and 1223 are this script's own: the new window showed what happened. Any other code: it did not run there.
    if (@(0, 1, 1223) -notcontains $code) {
        Write-Host "The administrator window closed without running the script (exit code $code). The administrator account"
        Write-Host "may not be able to read this folder (a network drive, another user's folder), or a policy blocks it:"
        Write-Host "run uninstall.cmd from a local folder, or use Settings > Apps."
        Wait-Close
    }
    return $code
}

if (-not (Test-Admin)) {
    if (-not $Interactive) {
        throw "Run as Administrator: double-click uninstall.cmd, or run 'uninstall.cmd /quiet' as administrator or SYSTEM."
    }
    # Started for administrator rights and still without them: Windows ran it without asking (User Account Control
    # turned off). Starting again would only open window after window.
    if ($Elevated) {
        throw "Could not get administrator rights (User Account Control is off on this PC?). Sign in with an administrator account and run the uninstall again."
    }
    exit (Invoke-Elevated $Self (@("-Interactive", "-Elevated") + (Format-Arguments $PSBoundParameters)))
}
# A folder that is the current directory of a process cannot be deleted (a console opened in C:\Program Files\knuh-agent)
[Environment]::CurrentDirectory = $env:SystemRoot

# Case-insensitive: does this command line / path point into the folder?
function Test-Inside([string] $text, [string] $dir) {
    return [bool]($text -and $text.ToLower().Replace('/', '\').Contains($dir.TrimEnd('\').ToLower() + '\'))
}
$UninstallKey = "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
# The entries in Settings > Apps (other than ours) for what is in $dir - a path in that folder - in either registry view,
# each with View, Name and Problem (Get-KeyChangeProblem): Settings > Apps runs an entry's UninstallString as
# administrator. Same as install.ps1.
function Get-SetupEntries([string] $dir) {
    $folder = $dir.TrimEnd('\').ToLower()
    $out = New-Object System.Collections.ArrayList
    foreach ($view in @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)) {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
        try {
            $root = $hklm.OpenSubKey($UninstallKey)
            if (-not $root) { continue }
            try {
                foreach ($name in $root.GetSubKeyNames()) {
                    if ($name -eq "knuh-agent") { continue }
                    # One that administrators may not read is not one of these: skipped, not a reason to stop
                    try { $key = $root.OpenSubKey($name) } catch { continue }
                    if (-not $key) { continue }
                    try {
                        $its = $false
                        $own = $false
                        foreach ($value in @("InstallLocation", "UninstallString", "DisplayIcon")) {
                            $text = ([string]$key.GetValue($value, "")).Trim('"', ' ').TrimEnd('\').ToLower().Replace('/', '\')
                            if ($text -eq $folder -or $text.Contains($folder + '\')) { $its = $true }
                            # Own: it runs the uninstaller the setup program of Fluent Bit leaves in the folder (not an MSI, another installer)
                            if ($value -eq "UninstallString" -and $text -eq ($folder + '\uninstall.exe')) { $own = $true }
                        }
                        if ($its) { [void]$out.Add((New-Object PSObject -Property @{ View = $view; Name = $name; Own = $own; Problem = (Get-KeyChangeProblem $key) })) }
                    } finally { $key.Close() }
                }
            } finally { $root.Close() }
        } finally { $hklm.Close() }
    }
    return , $out
}
# Installed with its own setup program: its uninstaller in the folder, or an entry in Settings > Apps for it
function Test-OwnSetup([string] $dir) {
    return (Test-Path -LiteralPath (Join-Path $dir "Uninstall.exe")) -or ((Get-SetupEntries $dir).Count -gt 0)
}
# The entries in Settings > Apps shown as Fluent Bit - named fluent-bit as those of its setup program are, or with a
# display name that starts so - which accounts other than SYSTEM / Administrators / TrustedInstaller could change,
# wherever they point: those accounts set where such an entry points, and an administrator picks it in Settings > Apps
# by its name. Each with View, Name and Problem. Same as install.ps1.
function Get-NamedSetupEntries {
    $out = New-Object System.Collections.ArrayList
    foreach ($view in @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)) {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
        try {
            $root = $hklm.OpenSubKey($UninstallKey)
            if (-not $root) { continue }
            try {
                foreach ($name in $root.GetSubKeyNames()) {
                    $named = $name -match '^fluent[ _-]?bit$'
                    try { $key = $root.OpenSubKey($name) } catch { $key = $null }
                    if (-not $key) {
                        # One that administrators may not read: by its name only
                        if ($named) { [void]$out.Add((New-Object PSObject -Property @{ View = $view; Name = $name; Problem = "its permissions cannot be read" })) }
                        continue
                    }
                    try {
                        if ($named -or (([string]$key.GetValue("DisplayName", "")).Trim() -match '^fluent[ _-]?bit')) {
                            $problem = Get-KeyChangeProblem $key
                            if ($problem) { [void]$out.Add((New-Object PSObject -Property @{ View = $view; Name = $name; Problem = $problem })) }
                        }
                    } finally { $key.Close() }
                }
            } finally { $root.Close() }
        } finally { $hklm.Close() }
    }
    return , $out
}
# What is wrong with the entries in Settings > Apps for the Fluent Bit in $dir, and with those shown as Fluent Bit
# wherever they point (Get-NamedSetupEntries). Same as install.ps1.
function Get-SetupEntryProblems([string] $dir) {
    $out = @()
    $seen = @{}
    foreach ($setupEntry in (Get-SetupEntries $dir)) {
        $seen["$($setupEntry.View)\$($setupEntry.Name)"] = $true
        if ($setupEntry.Problem) { $out += "its entry '$($setupEntry.Name)' in Settings > Apps $($setupEntry.Problem)" }
    }
    foreach ($namedEntry in (Get-NamedSetupEntries)) {
        if (-not $seen.ContainsKey("$($namedEntry.View)\$($namedEntry.Name)")) {
            $out += "the entry '$($namedEntry.Name)' in Settings > Apps shown as Fluent Bit $($namedEntry.Problem)"
        }
    }
    return , $out
}
# Why its own uninstaller is not to be run as it is: the folder, the uninstaller in it or an entry in Settings > Apps for
# it can be changed by accounts other than SYSTEM / Administrators / TrustedInstaller (an install by a 0.9.1 or older
# package under the "Object creator" owner policy) - Settings > Apps runs that as administrator
function Get-SetupProblems([string] $dir) {
    $out = @()
    # Its access before whether it is a link, as everywhere here
    $problem = Get-ChangeProblem $dir
    $attr = Get-Attributes $dir
    if ($null -ne $attr -and ($attr -band [System.IO.FileAttributes]::ReparsePoint)) { $out += "$dir is a link" } elseif ($problem) { $out += "$dir $problem" }
    $uninstaller = Join-Path $dir "Uninstall.exe"
    if ($null -ne (Get-Attributes $uninstaller)) {
        $problem = Get-ChangeProblem $uninstaller
        if ($problem) { $out += "$uninstaller $problem" }
    }
    $out += Get-SetupEntryProblems $dir
    return , $out
}
# Who else runs this Fluent Bit (asked after the agent services are gone; $skip = the services just removed)
function Get-OtherUsers([string] $dir, [string[]] $skip) {
    $users = @()
    foreach ($s in @(Get-CimInstance -ClassName Win32_Service)) {
        if ($skip -notcontains $s.Name -and (Test-Inside $s.PathName $dir)) { $users += "service '$($s.Name)'" }
    }
    foreach ($p in @(Get-CimInstance -ClassName Win32_Process)) {
        if (Test-Inside $p.ExecutablePath $dir) { $users += "running program $($p.Name) (PID $($p.ProcessId))" }
    }
    try {
        foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) {
            foreach ($a in @($t.Actions)) {
                if ($a.Execute -and (Test-Inside ([Environment]::ExpandEnvironmentVariables($a.Execute)) $dir)) {
                    $users += "scheduled task '$($t.TaskPath)$($t.TaskName)'"
                }
            }
        }
    } catch { }   # no ScheduledTasks module (Windows 7 / Server 2008 R2): services and processes only
    return , $users
}
# ---- Folders other accounts can change. Users can create folders in C:\ProgramData (and wherever -FluentBitExe put
# Fluent Bit), also links (junctions, symbolic links) to other folders. This runs as administrator or SYSTEM, so it never
# goes through a link (a link is removed itself), and never lists or empties a folder that an account other than
# SYSTEM / Administrators / TrustedInstaller can change: that account could swap what is in it for links meanwhile.
# Same checks as install.ps1.
$TrustedSids = @("S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
# Rights that let an account add, remove or replace what is in a folder, or give itself those rights: CreateFiles,
# CreateDirectories, WriteExtendedAttributes, DeleteSubdirectoriesAndFiles, WriteAttributes (enough to turn an empty
# folder into a junction), Delete, ChangePermissions, TakeOwnership, GENERIC_ALL, GENERIC_WRITE
$ChangeRights = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
# What is at $path itself (a link is not followed); $null when nothing is there, also when it vanished a moment ago -
# FileInfo.Attributes of a vanished file reads -1: every flag, link included.
function Get-Attributes([string] $path) {
    try { return [System.IO.File]::GetAttributes($path) } catch {
        $e = $_.Exception
        if ($e.InnerException) { $e = $e.InnerException }
        if ($e -is [System.IO.FileNotFoundException] -or $e -is [System.IO.DirectoryNotFoundException]) { return $null }
        throw
    }
}
function Test-Flag($attributes, [System.IO.FileAttributes] $flag) { return [bool]($attributes -band $flag) }
function Get-AccountName([string] $sid) {
    try { return (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { return $sid }
}
# Why accounts other than SYSTEM / Administrators / TrustedInstaller can change $path itself ("" when they cannot,
# $null when it vanished while being read: then nothing was checked). Get-Acl reads the object at the path, not what
# a link points to (measured).
function Get-ChangeProblem([string] $path) {
    try { $acl = Get-Acl -LiteralPath $path } catch {
        if ($null -eq (Get-Attributes $path)) { return $null }
        return "its permissions cannot be read"
    }
    $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($TrustedSids -notcontains $owner) { return "owned by $(Get-AccountName $owner)" }
    $who = @()
    foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
        if ($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
        if ($TrustedSids -contains $rule.IdentityReference.Value) { continue }
        if ([int]$rule.FileSystemRights -band $ChangeRights) { $who += Get-AccountName $rule.IdentityReference.Value }
    }
    if ($who.Count) { return "can be changed by $(@($who | Sort-Object -Unique) -join ', ')" }
    return ""
}
# Rights on a registry key that let an account change it or give itself that: SetValue, CreateSubKey, Delete,
# ChangePermissions, TakeOwnership, GENERIC_ALL, GENERIC_WRITE. Not CreateLink (entries made by MSI give it to Everyone):
# a key is made a link only when it is created, which takes CreateSubKey on the key above it.
$KeyChangeRights = 0x2 -bor 0x4 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
# TERMINAL SERVER USER (S-1-5-13): the Uninstall key passes it down to every entry with write access, but Windows puts it in a
# token only when Remote Desktop runs in the compatibility mode of Windows NT 4.0 (TSUserEnabled = 1, set by administrators).
# Counted when that cannot be read.
function Test-TsUserSid {
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SYSTEM\CurrentControlSet\Control\Terminal Server")
        if (-not $key) { return $false }
        try { return ([string]$key.GetValue("TSUserEnabled", "0") -ne "0") } finally { $key.Close() }
    } catch { return $true }
}
# As Get-ChangeProblem, for an open registry key. Same as install.ps1.
function Get-KeyChangeProblem($key) {
    try { $acl = $key.GetAccessControl() } catch { return "its permissions cannot be read" }
    $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($TrustedSids -notcontains $owner) { return "owned by $(Get-AccountName $owner)" }
    $who = @()
    foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
        if ($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
        if ($TrustedSids -contains $rule.IdentityReference.Value) { continue }
        if ($rule.IdentityReference.Value -eq "S-1-5-13" -and -not (Test-TsUserSid)) { continue }
        if ([int]$rule.RegistryRights -band $KeyChangeRights) { $who += Get-AccountName $rule.IdentityReference.Value }
    }
    if ($who.Count) { return "can be changed by $(@($who | Sort-Object -Unique) -join ', ')" }
    return ""
}
function Get-Entries([string] $path) {
    try { return [System.IO.Directory]::GetFileSystemEntries($path) } catch {
        if ($null -eq (Get-Attributes $path)) { return @() }
        throw
    }
}
# What is at $path: Exists, Directory, Link, and for what is not a link, Problem (see Get-ChangeProblem).
# A folder's access is read BEFORE it is tested for a link: once only trusted accounts can change it, no one can swap it
# in between. The top folders can be where users create folders (C:\ProgramData), and the account that made one there
# can delete and remake it between two reads: so a Problem stays when it is no longer a folder, and a folder that
# vanished while its access was read but is there again was not checked.
function Get-Entry([string] $path) {
    $attr = Get-Attributes $path
    $problem = ""
    if ($null -ne $attr -and (Test-Flag $attr Directory)) {
        $problem = Get-ChangeProblem $path
        $attr = Get-Attributes $path
        if ($null -eq $problem) { $problem = "changed while it was checked" }
    }
    if ($null -eq $attr) { return New-Object PSObject -Property @{ Path = $path; Exists = $false; Directory = $false; Link = $false; Problem = "" } }
    $link = Test-Flag $attr ReparsePoint
    # Only the link itself is removed: what it points to is never reached
    if ($link) { $problem = "" }
    return New-Object PSObject -Property @{ Path = $path; Exists = $true; Directory = (Test-Flag $attr Directory); Link = $link; Problem = $problem }
}
# Everything at and below $path. A link is listed, never entered; so is a folder with a Problem.
function Get-Tree([string] $path, $items) {
    $entry = Get-Entry $path
    if (-not $entry.Exists) { return }
    [void]$items.Add($entry)
    if ($entry.Directory -and -not $entry.Link -and -not $entry.Problem) {
        foreach ($child in (Get-Entries $path)) { Get-Tree $child $items }
    }
}
# Deletes $path without going through links: a link is removed itself (RemoveDirectory / DeleteFile on a link), never
# what it points to. A folder with a Problem is not entered: it is added to $left and stays, with what holds it.
# Own walk rather than Remove-Item -Recurse, whose handling of links has changed between PowerShell versions.
function Remove-Tree([string] $path, $left) {
    $entry = Get-Entry $path
    if (-not $entry.Exists) { return }
    if ($entry.Problem) { [void]$left.Add("$path ($($entry.Problem))"); return }
    if ($entry.Directory -and -not $entry.Link) {
        $before = $left.Count
        foreach ($child in (Get-Entries $path)) { Remove-Tree $child $left }
        if ($left.Count -gt $before) { return }
    }
    if ($entry.Directory) { [System.IO.Directory]::Delete($path, $false); return }
    $attr = Get-Attributes $path
    if ($null -eq $attr) { return }
    if (-not $entry.Link -and (Test-Flag $attr ReadOnly)) { [System.IO.File]::SetAttributes($path, $attr -bxor [System.IO.FileAttributes]::ReadOnly) }
    [System.IO.File]::Delete($path)
}
function Remove-Folder([string] $path) {
    $left = New-Object System.Collections.ArrayList
    # Files can stay locked for a moment after the agent process ends
    for ($i = 0; $i -lt 10; $i++) {
        if ($null -eq (Get-Attributes $path)) { return $true }
        $left.Clear()
        try { Remove-Tree $path $left } catch { Start-Sleep -Milliseconds 500; continue }
        if ($left.Count) {
            Write-Warning "Kept (accounts other than SYSTEM and Administrators can change it, so its contents could be swapped for links while deleting; check who made it): $($left -join '; ')"
            return $false
        }
    }
    return ($null -eq (Get-Attributes $path))
}
# sc.exe with a time limit: on a PC with endpoint security software it once hung for hours, and could not even be ended.
# Its exit code, or $null when it did not finish. (Same as install.ps1)
function Invoke-Sc([string] $arguments) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = Join-Path $env:SystemRoot "System32\sc.exe"
    $psi.Arguments = $arguments
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEndAsync()   # read while it runs: a full pipe would stop it
    if (-not $p.WaitForExit(60000)) { return $null }
    [void]$out.Wait(5000)
    return $p.ExitCode
}
function Remove-AgentService([string] $name) {
    $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
    if (-not $svc) { return $true }
    $procId = 0
    $cim = @(Get-CimInstance -ClassName Win32_Service | Where-Object { $_.Name -eq $name })
    if ($cim.Count) { $procId = [int]$cim[0].ProcessId }
    # From WMI, not Get-Process: a 32-bit PowerShell (SCCM can start one) gets no path for a 64-bit process
    $procPath = ""
    $procStart = $null
    if ($procId) {
        $first = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $procId"
        if ($first) { $procPath = [string]$first.ExecutablePath; $procStart = $first.CreationDate }
    }
    if ($svc.Status -ne "Stopped") {
        # Fluent Bit flushes for a few seconds on stop
        try { $svc.Stop() } catch { }
        try { $svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30)) } catch { }
    }
    # Deleted before a stuck process is ended: a service marked for deletion is not restarted by its recovery actions
    $scCode = Invoke-Sc "delete `"$name`""
    if ($null -eq $scCode) { Write-Warning "sc.exe delete '$name' did not finish within 60 seconds." }
    if ($procId) {
        # The process reports "stopped" just before it exits: wait for the process itself, end it when it is stuck
        $proc = Get-Process -Id $procId -ErrorAction SilentlyContinue
        if ($proc -and -not $proc.WaitForExit(10000) -and $procPath -like "*\fluent-bit.exe") {
            # Only the same program: the stop and sc.exe take up to 90 seconds, and an id that is free again can go to another
            $now = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $procId"
            if ($now -and $now.CreationDate -eq $procStart -and [string]$now.ExecutablePath -eq $procPath) {
                Write-Host "      Service '$name' did not stop: ending Fluent Bit (PID $procId)"
                Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
                [void]$proc.WaitForExit(5000)
            }
        }
    }
    for ($i = 0; $i -lt 30 -and (Get-Service -Name $name -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 500 }
    if (Get-Service -Name $name -ErrorAction SilentlyContinue) {
        $left = @(Get-CimInstance -ClassName Win32_Service | Where-Object { $_.Name -eq $name -and $_.ProcessId })
        if ($left.Count) { Write-Warning "Service '$name' is still running."; return $false }
        # Still listed and not marked for deletion: sc.exe failed or hung (security software), and it would start again
        # at the next boot. Not counted as removed: the run ends with 1 and keeps what is needed to run it again.
        if (-not (Test-DeleteMarked $name)) {
            if ($null -eq $scCode) { $why = "sc.exe delete did not finish within 60 seconds" } else { $why = "sc.exe delete returned $scCode" }
            Write-Warning "Service '$name' was not removed ($why; security software?): restart this PC and run the uninstall again."
            return $false
        }
        Write-Host "Removed service '$name' (Windows deletes it once services.msc / Event Viewer are closed, or at restart)."
    } else {
        Write-Host "Removed service '$name'."
    }
    return $true
}

# ---- What is here
# (@: a function returns a list of one as that one object, which has no Count in 5.1)
$services = @(Get-AgentServices)
$hasEntry = Test-AppEntry
# C:\ProgramData\wlm-agent as install.ps1 leaves it: a folder only SYSTEM and Administrators can change. Users can create
# folders in ProgramData: a link there (to another folder) is removed as a link; a folder others can change is kept.
$dataTree = New-Object System.Collections.ArrayList
Get-Tree $DataDir $dataTree
$hasData = $dataTree.Count -gt 0
$dataLink = $hasData -and $dataTree[0].Link
$dataForeign = ""
if ($hasData -and -not $dataLink) {
    if ($dataTree[0].Problem) { $dataForeign = $dataTree[0].Problem }
    elseif (-not $dataTree[0].Directory) { $dataForeign = "a file, not a folder" }
}
# Signs that the agent was installed here, only from what administrators control
$installed = [bool]($services.Count -or $hasEntry -or (Test-Path -LiteralPath $AppDir))
$agentWasHere = $installed -or ($hasData -and -not $dataLink -and -not $dataForeign)
# The agent was here, but its data folder is not as install.ps1 leaves it: kept, and counted as not removed (exit 1, the
# Settings > Apps entry stays), or the ingest API key in it would stay behind unnoticed after a GPO / SCCM uninstall
$dataKeptForeign = [bool]($RemoveData -and $dataForeign -and $installed)
# Never removed as "Fluent Bit", whatever a marker file says: a drive root and the folders of Windows itself
$SystemFolders = @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432, $env:ProgramData) |
    Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\').ToLower() }
if ($env:PUBLIC) { $SystemFolders += (Split-Path -Parent $env:PUBLIC).TrimEnd('\').ToLower() }
function Test-SystemFolder([string] $dir) {
    # (Empty: the folder of a -FluentBitExe right in a drive root, D:\fluent-bit.exe)
    return (-not $dir) -or (-not (Split-Path -Parent $dir)) -or ($SystemFolders -contains $dir.TrimEnd('\').ToLower())
}
$dirs = @(@($services | ForEach-Object { Get-FluentBitDir (Get-ExePath $_.PathName) }) + @($DefaultFluentBitDir) |
    Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique)
$fluentBit = @()
$orphans = @()
foreach ($dir in $dirs) {
    $hasExe = Test-Path -LiteralPath (Join-Path $dir "bin\fluent-bit.exe")
    $marked = Test-Path -LiteralPath (Join-Path $dir $FluentBitMarker)
    if (-not $hasExe -and -not $marked) { continue }   # not a Fluent Bit folder
    if (Test-SystemFolder $dir) {
        $item = @{ Dir = $dir; Remove = $false; Why = "a folder of Windows itself, never removed: check -FluentBitExe of the service" }
    } elseif (-not $hasExe) {
        $item = @{ Dir = $dir; Remove = $false; Why = "it has the package's marker file but no bin\fluent-bit.exe: check it" }
    } elseif (Test-OwnSetup $dir) {
        # Before the marker file: an install by the setup program that broke off has both, and removing the folder would
        # leave its entry in Settings > Apps behind. Its uninstaller is advised only when no one else could have changed it,
        # its folder or what its entry runs.
        $setupProblems = Get-SetupProblems $dir
        $setupMarked = $false
        if ($marked) {
            # (Unreadable: as one that broke off)
            try { $setupMarked = [System.IO.File]::ReadAllText((Join-Path $dir $FluentBitMarker)).StartsWith($MarkerSetup, [System.StringComparison]::Ordinal) } catch { $setupMarked = $true }
        }
        # Its uninstaller is advised as the file itself (only administrators can change it), not through Settings > Apps:
        # others may have made an entry there look like Fluent Bit
        $setupUninstaller = Join-Path $dir "Uninstall.exe"
        $hasUninstaller = Test-Path -LiteralPath $setupUninstaller
        $entries = Get-SetupEntries $dir
        $others = @($entries | Where-Object { -not $_.Own })
        $names = "$(@($entries | ForEach-Object { $_.Name }) -join ', ') under HKLM\$UninstallKey or its WOW6432Node"
        $item = @{ Dir = $dir; Remove = $false; Why = "" }
        if ($marked -and -not $setupMarked -and -not $hasUninstaller -and -not $others.Count -and $dir -eq $DefaultFluentBitDir) {
            # Only entries, left by an install with the setup program whose folder was deleted by hand: what is there now the
            # agent package unpacked since (its marker file). It goes as it would without them. The entries are named for an
            # administrator to delete, whatever becomes of the folder; whether others can change the folder is checked below.
            $note = ""
            if ($setupProblems.Count) { $note = " Others may have changed them, do not run them: $($setupProblems -join '; ')." }
            $orphans += ("Settings > Apps has entries for $dir left by an install with the setup program of Fluent Bit " +
                "whose uninstaller is gone ($names): delete them after checking them.$note")
            $item = @{ Dir = $dir; Remove = $true; Why = "unpacked by the agent package" }
        } elseif ($setupProblems.Count) {
            $item.Why = ("installed with its own setup program, but $($setupProblems -join '; '): check them, then delete the " +
                "folder and its entries in Settings > Apps yourself, not with its uninstaller (others may have changed it)")
        } elseif ($setupMarked) {
            $item.Why = ("installed with its own setup program by the agent package, which broke off: run install.cmd again, " +
                "then remove it with $setupUninstaller if no longer needed")
        } elseif ($hasUninstaller) {
            $item.Why = "installed with its own setup program: remove it with its uninstaller, $setupUninstaller, if no longer needed"
        } elseif ($others.Count) {
            # An MSI or another installer (it has no Uninstall.exe there): its entry is good, never say to delete it
            $item.Why = "Settings > Apps has entries for it of another installer ($names): remove it with that installer if no longer needed"
        } else {
            # No marker file (or not the default folder): unpacked by an older agent package, or installed by its setup
            # program and only Uninstall.exe lost - which of them cannot be told, so it is not deleted
            $item.Why = "Settings > Apps has entries for it ($names) but its uninstaller is gone: check what it is, then delete the folder and those entries yourself"
        }
    } elseif ($marked) {
        $item = @{ Dir = $dir; Remove = $true; Why = "unpacked by the agent package" }
    } elseif ($agentWasHere -and $dir -eq $DefaultFluentBitDir) {
        $item = @{ Dir = $dir; Remove = $true; Why = "unpacked by an older agent package (no uninstaller of its own)" }
    } else {
        $item = @{ Dir = $dir; Remove = $false; Why = "not installed by the agent package" }
    }
    if ($item.Remove -and -not $RemoveFluentBit) { $item.Remove = $false; $item.Why = "kept (without -RemoveFluentBit)" }
    if ($item.Remove) {
        # -FluentBitExe may have put it where users can change it (C:\ is such a place): never delete from there
        $top = Get-Entry $dir
        if ($top.Link) { $item.Remove = $false; $item.Why = "it is a link to another folder: check it" }
        elseif ($top.Problem) { $item.Remove = $false; $item.Why = "$($top.Problem): delete it yourself after checking it" }
    }
    $fluentBit += New-Object PSObject -Property $item
}
$chunks = @($dataTree | Where-Object { -not $_.Directory -and $_.Path -like "*.flb" }).Count
# The installer never makes links in it: someone else did. Removed as links only (what they point to stays).
$links = @($dataTree | Select-Object -Skip 1 | Where-Object { $_.Link } | ForEach-Object { $_.Path })
$foreign = @($dataTree | Select-Object -Skip 1 | Where-Object { $_.Problem } | ForEach-Object { "$($_.Path) ($($_.Problem))" })
$hasAppDir = Test-Path -LiteralPath $AppDir
$entryName = ""
if ($hasEntry) {
    $hklm = Open-Hklm ([Microsoft.Win32.RegistryView]::Registry64)
    try { $key = $hklm.OpenSubKey($AppKey); if ($key) { $entryName = [string]$key.GetValue("DisplayName", ""); $key.Close() } } finally { $hklm.Close() }
}

# (Not $removeData: PowerShell names ignore case, that would be the -RemoveData switch itself)
$dataToRemove = [bool]($RemoveData -and $hasData -and -not $dataForeign)
$work = $services.Count + @($fluentBit | Where-Object { $_.Remove }).Count + [int]($hasEntry -or $hasAppDir) + [int]$dataToRemove
Write-Host "Log Monitor agent: uninstall"
foreach ($s in $services) { Write-Host "  Service     $($s.Name) ($($s.State))  -> remove" }
foreach ($f in $fluentBit) {
    if ($f.Remove) { Write-Host "  Fluent Bit  $($f.Dir)  -> remove ($($f.Why))" } else { Write-Host "  Fluent Bit  $($f.Dir)  -> keep ($($f.Why))" }
}
foreach ($o in $orphans) { Write-Warning $o }
if ($dataLink) {
    $what = "a link to another folder, not made by the agent: only the link is removed, check who made it"
    if ($RemoveData) { Write-Host "  Data        $DataDir  -> remove ($what)" } else { Write-Host "  Data        $DataDir  -> keep ($what)" }
} elseif ($dataForeign) {
    Write-Host "  Data        $DataDir  -> keep (not made by the agent: $dataForeign. Check who made it)"
} elseif ($hasData) {
    $what = "config with the ingest API key, read positions, $chunks unsent log chunk(s)"
    if ($RemoveData) { Write-Host "  Data        $DataDir  -> remove ($what)" } else { Write-Host "  Data        $DataDir  -> keep ($what)" }
    if ($links.Count) { Write-Warning "Links in $DataDir (not made by the agent, check who made them; only the links are removed): $($links -join ', ')" }
    if ($foreign.Count) { Write-Warning "Folders in $DataDir that other accounts can change (not made by the agent, kept): $($foreign -join '; ')" }
}
if ($hasEntry -or $hasAppDir) { Write-Host "  App entry   Settings > Apps '$entryName', $AppDir  -> remove" }
if (-not $work) {
    Write-Host "Nothing to remove: the agent is not installed on this PC."
    Wait-Close
    exit 0
}
if ($Interactive) {
    $answer = Read-Host "Remove now? [Y/N]"
    if ($answer -notmatch '^\s*(y|yes)\s*$') {
        Write-Host "Cancelled. Nothing was changed."
        Wait-Close
        exit 1223
    }
}

# ---- Remove: services, Fluent Bit, data, and the Settings > Apps entry last
$failed = @()
$removed = @()
$servicesLeft = @()
foreach ($s in $services) {
    if (Remove-AgentService $s.Name) { $removed += $s.Name } else { $failed += "service $($s.Name)"; $servicesLeft += $s.Name }
}
foreach ($f in @($fluentBit | Where-Object { $_.Remove })) {
    $users = Get-OtherUsers $f.Dir $removed
    if ($users.Count) {
        Write-Host "Kept Fluent Bit $($f.Dir): used by $($users -join ', ')."
    } elseif (Remove-Folder $f.Dir) {
        Write-Host "Removed Fluent Bit: $($f.Dir)"
    } else {
        $failed += $f.Dir
    }
}
if ($dataToRemove -and $servicesLeft.Count) {
    # The service left runs the config in it as SYSTEM at its next start: without the folder (and its locked access) any
    # user could create C:\ProgramData\wlm-agent\fluent-bit.yaml for it to run
    Write-Host "Kept $DataDir`: the agent service is still there and runs the config in it."
} elseif ($dataToRemove) {
    if (-not (Remove-Folder $DataDir)) { $failed += $DataDir }
    elseif ($dataLink) { Write-Host "Removed the link $DataDir (what it pointed to is untouched)." }
    else { Write-Host "Removed $DataDir (config with the ingest API key, read positions, unsent logs)." }
} elseif ($hasData -and -not $dataLink -and -not $dataForeign) {
    Write-Host "Kept $DataDir. It holds the ingest API key: delete it when this PC no longer needs the agent."
}
if ($dataKeptForeign) {
    $failed += "$DataDir (not made by the agent: $dataForeign. It may hold the ingest API key: check who made it, delete it and run the uninstall again)"
}
if ($failed.Count) {
    Write-Warning "Not removed: $($failed -join ', '). The Settings > Apps entry stays, so the uninstall can be run again."
} else {
    if ($hasEntry) {
        $hklm = Open-Hklm ([Microsoft.Win32.RegistryView]::Registry64)
        try { $hklm.DeleteSubKeyTree($AppKey, $false) } finally { $hklm.Close() }
        Write-Host "Removed the Settings > Apps entry."
    }
    # May be the folder of this very script (Settings > Apps runs that copy): PowerShell has already read it
    if ($hasAppDir) {
        if (Remove-Folder $AppDir) { Write-Host "Removed $AppDir" } else { $failed += $AppDir }
    }
}

Write-Host ""
if ($failed.Count) {
    Write-Host "Finished, but not everything was removed (see above)."
    $code = 1
} else {
    Write-Host "Done."
    if ($services.Count) { Write-Host "Also delete this PC on the server's agents page, or it stays there as disconnected." }
    $code = 0
}
Wait-Close
exit $code
