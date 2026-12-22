<#
.SYNOPSIS
  Installs the Log Monitor agent (Fluent Bit as a Windows service). Works offline (air-gapped PCs).

.DESCRIPTION
  Offline package (downloaded from the Log Monitor server: Agents page > "Download agent package"):
    double-click install.cmd (asks for administrator rights)      (or: install.cmd /quiet  for GPO / SCCM)
    -> server address, port and API key are read from settings.json next to this script,
       Fluent Bit is installed from fluent-bit\*.zip (or its setup program *.exe) in the package if it is not installed yet.
    -> when the server has HTTPS on, settings.json also names ca.crt (in the package), the certificate
       name and the CA fingerprint: the agent then sends over TLS (port 6977) and verifies the server.
    -> the agent is listed in Settings > Apps. Its "Uninstall" runs C:\Program Files\knuh-agent\uninstall.cmd,
       a copy of uninstall.cmd / uninstall.ps1 made here (the package folder holds the API key: delete it after the rollout).

  Manual:
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -ServerHost 10.0.0.10 -ApiKey <key>   (plain HTTP, port 6976)
    HTTPS (TLS, port 6977):             add  -CaFile .\ca.crt [-TlsServerName logmon.corp.local]
    Web server (IIS access logs):       add  -Iis
    SQL Server (ERRORLOG, optional):    add  -MssqlErrorlog
    Check the rendered config only:     add  -RenderOnly .\out.yaml   (installs nothing, no admin needed)

  Command line parameters override settings.json. Re-running the script updates the config and restarts the service.
  (Messages are in English on purpose: Windows PowerShell 5.1 misreads non-ASCII in BOM-less scripts.)
#>
param(
    [string] $ServerHost = "",
    # Log Monitor ingest-only port. Default 6976 (WLM_INGEST_PORT, plain) or 6977 with -CaFile (WLM_INGEST_TLS_PORT)
    [int] $ServerPort = 0,
    [string] $ApiKey = "",
    [string] $Channels = "",
    [switch] $Iis,
    # Comma separated file patterns. Default: every site folder found under C:\inetpub\logs\LogFiles
    [string] $IisLogPath = "",
    [switch] $MssqlErrorlog,
    # Comma separated paths. Default: every ERRORLOG found under C:\Program Files\Microsoft SQL Server
    [string] $MssqlErrorlogPath = "",
    [string] $FluentBitExe = "C:\Program Files\fluent-bit\bin\fluent-bit.exe",
    # Settings file written by the server when the package is downloaded. Default: settings.json next to this script
    # (resolved below: Windows PowerShell 5.1 can leave $PSScriptRoot empty inside param() defaults)
    [string] $Settings = "",
    [string] $ServiceName = "knuh-agent",
    [string] $DisplayName = "",
    # HTTPS: CA certificate (PEM) of the server certificate. Turns TLS on.
    # In settings.json a relative path is relative to the settings.json folder (the package has "ca.crt").
    [string] $CaFile = "",
    # DNS name in the server certificate. Default: -ServerHost (required when -ServerHost is an IP address)
    [string] $TlsServerName = "",
    # Write the rendered config to this file and stop: no Fluent Bit check, no ProgramData, no ACL, no service (CI)
    [string] $RenderOnly = "",
    # Double-click mode (install.cmd without /quiet): ask for administrator rights when needed and wait for Enter at
    # the end, also after an error. GPO / SCCM (install.cmd /quiet) never ask or wait.
    [switch] $Interactive,
    # Set by this script when it starts itself again to get administrator rights (not for people)
    [switch] $Elevated,
    # Set by this script with -Elevated (not for people): written to the agent service's registry key once the install
    # has finished, so that the first window can tell whether the administrator window was closed before or after that
    [string] $RunId = ""
)

$ErrorActionPreference = "Stop"
# Tells install.cmd that the script runs (it then shows its own messages): when this new empty file is missing afterwards,
# PowerShell could not run it (execution policy set by Group Policy, AppLocker) and install.cmd keeps the window open.
# First thing, before anything can fail. Only a new file of that name (never an existing one), and not in the window
# started for administrator rights, whose environment comes from the user profile, not from install.cmd.
if ($env:WLM_AGENT_STARTED -and -not $Elevated -and ([System.IO.Path]::GetFileName($env:WLM_AGENT_STARTED) -like "wlm-agent-*.started")) {
    try { [System.IO.File]::Open($env:WLM_AGENT_STARTED, [System.IO.FileMode]::CreateNew).Close() } catch { }
}
$Self = $MyInvocation.MyCommand.Definition
$Here = $PSScriptRoot
if (-not $Here) { $Here = Split-Path -Parent $Self }
if (-not $Settings) { $Settings = Join-Path $Here "settings.json" }
# No one to answer in a service session (GPO startup script, SCCM): never wait there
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
        if (@("Interactive", "Elevated", "RunId") -contains $p.Key) { continue }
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
# Where an install that finished leaves its -RunId: the agent service's registry key, which users may read and which the
# install deletes and makes anew with the service (an id of an earlier install is not there any more)
$RunValue = "WlmInstallRun"
function Get-ServiceKey([bool] $write) {
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try { return $hklm.OpenSubKey("SYSTEM\CurrentControlSet\Services\$ServiceName", $write) } finally { $hklm.Close() }
}
function Get-InstallRun {
    $key = Get-ServiceKey $false
    if (-not $key) { return "" }
    try { return [string]$key.GetValue($RunValue, "") } finally { $key.Close() }
}
# Double-click without administrator rights: run this script again as administrator (Windows prompt) in a new window
# and wait for it. Returns its exit code; 1223 when the prompt was refused.
function Invoke-Elevated([string] $script, [string[]] $arguments) {
    # A mapped network drive (Z:) does not exist in the elevated session: use its \\server\share path
    if ($script -match '^[A-Za-z]:\\') {
        $drive = Get-PSDrive -Name $script.Substring(0, 1) -PSProvider FileSystem -ErrorAction SilentlyContinue
        if ($drive -and $drive.DisplayRoot -like '\\*') { $script = $drive.DisplayRoot.TrimEnd('\') + $script.Substring(2) }
    }
    # New for each start: an id an earlier install left tells nothing about this one
    $run = [guid]::NewGuid().ToString()
    $line = (@("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ('"' + $script + '"')) + $arguments + @("-RunId", $run)) -join " "
    Write-Host "Administrator rights are needed: approve the Windows prompt. The rest runs in a new window."
    # Process.Start, not Start-Process: in Windows PowerShell 5.1 Start-Process drops the Windows error code, and a "No"
    # at the prompt (1223) looked like any other failure
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = Join-Path $PSHOME "powershell.exe"
    $psi.Arguments = $line
    $psi.Verb = "runas"
    $psi.UseShellExecute = $true
    $psi.WorkingDirectory = $env:SystemRoot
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
    # Closed with its X button (STATUS_CONTROL_C_EXIT, measured): mostly after "Done" at "Press Enter to close", but it may
    # have been while it ran, or at an error. Told by the id it writes once it has finished. (Not by the service process:
    # Windows restarts a crashing service of an earlier install in a new process, also when this install failed.)
    if ($code -eq -1073741510) {
        $now = ""
        try { $now = Get-InstallRun } catch { }
        if ($now -eq $run) {
            Write-Host "The administrator window was closed. The install had finished."
            $code = 0
        } else {
            Write-Host "The administrator window was closed before the install finished, or after it failed. Run install.cmd again."
            $code = 1
        }
        Wait-Close
        return $code
    }
    # 0, 1 and 1223 are this script's own: the new window showed what happened. Any other code: it did not run there.
    if (@(0, 1, 1223) -notcontains $code) {
        Write-Host "The administrator window closed without running the script (exit code $code). The administrator account"
        Write-Host "may not be able to read this folder (a network drive, another user's folder), or a policy blocks it:"
        Write-Host "copy the package folder to a local folder of this PC and run it from there."
        Wait-Close
    }
    return $code
}

# Not "#Requires -RunAsAdministrator": -RenderOnly must work without admin rights (CI, preview)
if (-not $RenderOnly -and -not (Test-Admin)) {
    if (-not $Interactive) {
        throw "Run as Administrator: double-click install.cmd, or run 'install.cmd /quiet' as administrator or SYSTEM."
    }
    # Started for administrator rights and still without them: Windows ran it without asking (User Account Control
    # turned off). Starting again would only open window after window.
    if ($Elevated) {
        throw "Could not get administrator rights (User Account Control is off on this PC?). Sign in with an administrator account and run install.cmd again."
    }
    exit (Invoke-Elevated $Self (@("-Interactive", "-Elevated") + (Format-Arguments $PSBoundParameters)))
}
if (-not $DisplayName) {
    # Default display name is Korean ('knuh <Windows monitoring>'). Built from UTF-8 bytes because
    # PS 5.1 reads BOM-less scripts in the ANSI code page, so this file must stay ASCII only.
    $DisplayName = [System.Text.Encoding]::UTF8.GetString([byte[]]@(0x6b, 0x6e, 0x75, 0x68, 0x20, 0xec, 0x9c, 0x88, 0xeb, 0x8f, 0x84, 0xec, 0x9a, 0xb0, 0x20, 0xeb, 0xaa, 0xa8, 0xeb, 0x8b, 0x88, 0xed, 0x84, 0xb0, 0xeb, 0xa7, 0x81))
}
$DataDir = "C:\ProgramData\wlm-agent"
# Plain strings, not Join-Path: Join-Path fails where drive C: does not exist (-RenderOnly in pwsh on Linux / macOS)
$ConfigPath = "$DataDir\fluent-bit.yaml"
$CaTarget = "$DataDir\ca.crt"
# Settings > Apps entry and the uninstaller copy it runs. Same names in uninstall.ps1.
$AppDir = "C:\Program Files\knuh-agent"
$AppKey = "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\knuh-agent"
$FluentBitMarker = "installed-by-log-monitor-agent.txt"

$DefaultChannels = "System,Application,Security,Microsoft-Windows-PowerShell/Operational,Microsoft-Windows-Windows Defender/Operational,Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"

# ---- settings.json (from the server's package download). Command line values win.
$CaSha256 = ""
$cfgPort = 0
$cfgTls = $false
# -LiteralPath throughout: a package folder such as "D:\[rollout]\..." is not a wildcard
if (Test-Path -LiteralPath $Settings) {
    Write-Host "Reading settings: $Settings"
    $cfg = Get-Content -Raw -Encoding UTF8 -LiteralPath $Settings | ConvertFrom-Json
    if (-not $ServerHost -and $cfg.ServerHost) { $ServerHost = [string]$cfg.ServerHost }
    if ($cfg.ServerPort) { $cfgPort = [int]$cfg.ServerPort }
    $cfgTls = [bool]$cfg.CaFile
    if (-not $ApiKey -and $cfg.ApiKey) { $ApiKey = [string]$cfg.ApiKey }
    if (-not $Channels -and $cfg.Channels) { $Channels = [string]$cfg.Channels }
    if (-not $Iis -and $cfg.Iis) { $Iis = $true }
    if (-not $MssqlErrorlog -and $cfg.MssqlErrorlog) { $MssqlErrorlog = $true }
    if (-not $CaFile -and $cfg.CaFile) {
        # The package says "ca.crt": relative to the package folder, not to the current directory (GPO / SCCM run elsewhere)
        $CaFile = [string]$cfg.CaFile
        if (-not [System.IO.Path]::IsPathRooted($CaFile)) {
            $CaFile = Join-Path (Split-Path -Parent (Resolve-Path -LiteralPath $Settings).ProviderPath) $CaFile
        }
    }
    if (-not $TlsServerName -and $cfg.TlsServerName) { $TlsServerName = [string]$cfg.TlsServerName }
    if ($cfg.CaSha256) { $CaSha256 = ([string]$cfg.CaSha256).Trim().ToLower() }
}
$Tls = [bool]$CaFile
# The package port belongs to the package mode: a plain package says 6976, which does not speak TLS.
# Use it only when this run sends the same way (e.g. -CaFile given here on top of an old plain package -> 6977).
if (-not $ServerPort -and $cfgPort -and ($cfgTls -eq $Tls)) { $ServerPort = $cfgPort }
if (-not $ServerPort) {
    if ($Tls) { $ServerPort = 6977 } else { $ServerPort = 6976 }
}
if (-not $Channels) { $Channels = $DefaultChannels }
if (-not $ServerHost -or -not $ApiKey) {
    throw "Server address and API key are required: use the package from the server (settings.json) or pass -ServerHost and -ApiKey."
}

# ---- TLS: check the name and the CA before touching this PC.
# A wrong name or CA would only show up later as a service that restarts forever (Fluent Bit exits on a bad ca_file).
if ($Tls) {
    if (-not $TlsServerName) {
        $ip = $null
        if ([System.Net.IPAddress]::TryParse($ServerHost, [ref]$ip)) {
            throw "IP host needs -TlsServerName (a DNS name in the server certificate)"
        }
        $TlsServerName = $ServerHost
    }
    # DNS name only (at least one letter): the value goes into the YAML config as is
    if ($TlsServerName -notmatch '^(?=.{1,253}\z)(?=.*[A-Za-z])[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\z') {
        throw "Invalid -TlsServerName '$TlsServerName': use a DNS name from the server certificate (letters, digits, '-', '.')."
    }
    if (-not (Test-Path -LiteralPath $CaFile -PathType Leaf)) { throw "CA file not found: $CaFile" }
    $CaFile = (Resolve-Path -LiteralPath $CaFile).ProviderPath
    # Read the PEM ourselves and open the DER bytes (PS 5.1 / .NET Framework has no PEM loader).
    # Get-Content also decodes UTF-16 (what PS 5.1 '>' and Out-File write); OpenSSL cannot read that,
    # so the CA is written again below as plain ASCII PEM with the certificates only (no key, no text).
    $blocks = [regex]::Matches((Get-Content -Raw -LiteralPath $CaFile), '-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----')
    if ($blocks.Count -eq 0) { throw "CA file is not a PEM certificate: $CaFile" }
    $CaPem = ""
    foreach ($block in $blocks) {
        $b64 = $block.Groups[1].Value -replace '\s', ''
        try { [void][Convert]::FromBase64String($b64) } catch { throw "CA file has a broken certificate (base64): $CaFile" }
        $lines = for ($i = 0; $i -lt $b64.Length; $i += 64) { $b64.Substring($i, [Math]::Min(64, $b64.Length - $i)) }
        $CaPem += "-----BEGIN CERTIFICATE-----`n" + ($lines -join "`n") + "`n-----END CERTIFICATE-----`n"
    }
    # The first certificate is the one the server names (CaSha256) and the one checked here
    $der = [Convert]::FromBase64String(($blocks[0].Groups[1].Value -replace '\s', ''))
    $ca = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (,$der)
    $sha = ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($der))).Replace('-', '').ToLower()
    Write-Host "CA certificate: $($ca.Subject)  valid until $($ca.NotAfter.ToString('yyyy-MM-dd'))  SHA-256 $sha"
    if ($ca.NotAfter -lt (Get-Date)) { throw "CA certificate expired on $($ca.NotAfter.ToString('yyyy-MM-dd')): $CaFile" }
    if ($ca.NotBefore -gt (Get-Date)) { Write-Warning "CA certificate is valid only from $($ca.NotBefore.ToString('yyyy-MM-dd')): check the clock of this PC." }
    $bc = $ca.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension] }
    if (-not $bc -or -not $bc.CertificateAuthority) { throw "Not a CA certificate (server.crt instead of ca.crt?): $CaFile" }
    if ($CaSha256 -and $CaSha256 -ne $sha) {
        throw "CA file differs from the one packaged by the server (SHA-256 $sha, settings.json CaSha256 $CaSha256): $CaFile"
    }
} elseif ($TlsServerName) {
    Write-Warning "-TlsServerName is ignored without -CaFile: sending over plain HTTP."
}

# ---- C:\ProgramData\wlm-agent. Users can create folders in ProgramData, so one can be there before the first install,
# also as a link (junction) to another folder. The service runs as SYSTEM with the config from it: whoever can change
# that folder could make SYSTEM run anything. So it must be a folder that only SYSTEM and Administrators can change,
# with no link in it. Checked here before this PC is changed, and again in [1/4] right before it is used.
# Same checks as uninstall.ps1. (Not icacls /T on it: icacls /T goes through links - measured.)
$TrustedSids = @("S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
# Rights that let an account add, remove or replace what is in a folder, or give itself those rights: CreateFiles,
# CreateDirectories, WriteExtendedAttributes, DeleteSubdirectoriesAndFiles, WriteAttributes (enough to turn an empty
# folder into a junction), Delete, ChangePermissions, TakeOwnership, GENERIC_ALL, GENERIC_WRITE
$ChangeRights = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
# What is at $path itself (a link is not followed); $null when nothing is there, also when it vanished a moment ago -
# the agent deletes files while it runs, and FileInfo.Attributes of a vanished file reads -1: every flag, link included.
function Get-Attributes([string] $path) {
    try { return [System.IO.File]::GetAttributes($path) } catch {
        $e = $_.Exception
        if ($e.InnerException) { $e = $e.InnerException }
        if ($e -is [System.IO.FileNotFoundException] -or $e -is [System.IO.DirectoryNotFoundException]) { return $null }
        throw
    }
}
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
# Links and folders others can change, in and below $path. A folder's access is read BEFORE it is tested for a link
# and listed: once only trusted accounts can change it, no one can swap it or add to it in between. So below a folder
# that passed, what vanishes meanwhile was removed by a trusted account (the running agent deletes files) and is skipped.
# The top folder ($Top) is in C:\ProgramData, where the account that made a folder can delete and remake it between two
# reads: there it must be a folder whose access was read and passed, and anything else is refused.
function Find-Problems([string] $path, $found, [switch] $Top) {
    $attr = Get-Attributes $path
    $problem = ""
    if ($null -ne $attr -and ($attr -band [System.IO.FileAttributes]::Directory)) {
        $problem = Get-ChangeProblem $path
        $attr = Get-Attributes $path
        # Vanished while its access was read, but something is there now: not checked
        if ($null -eq $problem -and $null -ne $attr) { $problem = "changed while it was checked" }
    }
    if ($null -eq $attr) {
        if ($Top) { [void]$found.Add("$path vanished while it was checked") }
        return
    }
    if ($attr -band [System.IO.FileAttributes]::ReparsePoint) { [void]$found.Add("$path is a link"); return }
    # Also when it is no longer a folder: what was there could be changed by others
    if ($problem) { [void]$found.Add("$path $problem"); return }
    if (-not ($attr -band [System.IO.FileAttributes]::Directory)) {
        if ($Top) { [void]$found.Add("$path is a file, not a folder") }
        return
    }
    try { $children = [System.IO.Directory]::GetFileSystemEntries($path) } catch {
        if ($null -eq (Get-Attributes $path)) { return }
        throw
    }
    foreach ($child in $children) { Find-Problems $child $found }
}
function Assert-DataDir {
    $found = New-Object System.Collections.ArrayList
    Find-Problems $DataDir $found -Top
    if ($found.Count) {
        throw ("Not using ${DataDir}: $($found -join '; '). This installer makes it for SYSTEM and Administrators only, " +
            "without links (users can create folders in C:\ProgramData). Check who made it, delete it and run again.")
    }
}
# Access for SYSTEM and Administrators only (-UsersRead: Users may read and run), protected: nothing inherited.
# A CREATOR OWNER entry inherited from Program Files would give the account that runs this full control of what it makes,
# and where the "Object creator" owner policy is set that is the admin account itself, not Administrators: uninstall.ps1
# would then see folders it may not delete.
# OWNER RIGHTS, read permissions only: under that policy what this makes in the folder (unpacked files, the config) is
# owned by the admin account, and an owner may change the access of what it owns - so could the programs that account
# runs without administrator rights (measured). This entry, inherited from the moment a file is made, replaces those
# owner rights. Windows drops it from an object whose owner is set alone (measured): see Set-AdminOwner.
function New-LockedSecurity([switch] $UsersRead) {
    $sec = New-Object System.Security.AccessControl.DirectorySecurity
    $sec.SetAccessRuleProtection($true, $false)
    $rights = @{ "S-1-5-18" = "FullControl"; "S-1-5-32-544" = "FullControl"; "S-1-3-4" = "ReadPermissions" }
    if ($UsersRead) { $rights["S-1-5-32-545"] = "ReadAndExecute" }
    foreach ($sid in $rights.Keys) {
        $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier($sid)),
            [System.Security.AccessControl.FileSystemRights]$rights[$sid],
            [System.Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit",
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow)))
    }
    return $sec
}
# A folder owned by Administrators with New-LockedSecurity from the start: no moment when others could add to it.
# $true when it made the folder (missing folders above it are made the same way).
function New-LockedFolder([string] $path, [switch] $UsersRead) {
    if ($null -ne (Get-Attributes $path)) { return $false }
    $sec = New-LockedSecurity -UsersRead:$UsersRead
    $sec.SetOwner((New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")))
    # Returns the existing folder unchanged when someone made one in the meantime: the checks after it refuse that one
    [void][System.IO.Directory]::CreateDirectory($path, $sec)
    return $true
}
# A file this wrote into a locked folder: owner Administrators, and only what the folder gives (inherited entries, OWNER
# RIGHTS included). In one call: setting the owner alone would make Windows drop the inherited OWNER RIGHTS entry and keep
# the rest as fixed entries of the file (measured).
function Set-AdminOwner([string] $path) {
    $sec = New-Object System.Security.AccessControl.FileSecurity
    $sec.SetOwner((New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")))
    $sec.SetAccessRuleProtection($false, $false)
    [System.IO.File]::SetAccessControl($path, $sec)
}
if (-not $RenderOnly -and $null -ne (Get-Attributes $DataDir)) { Assert-DataDir }

# ---- Fluent Bit. The service runs fluent-bit.exe as SYSTEM: whoever can change it, the folders it is in, or a folder
# above them (rename that away and rebuild the path) could make SYSTEM run their own program. C:\Program Files is safe;
# a folder an administrator makes under C:\ inherits "Authenticated Users: Modify" and is not.
$FluentBitDir = ""
# (Not with -RenderOnly: pwsh on Linux / macOS has no drive C:)
if (-not $RenderOnly) { $FluentBitDir = Split-Path (Split-Path $FluentBitExe -Parent) -Parent }
$DefaultDir = [string]::Equals($FluentBitDir, "C:\Program Files\fluent-bit", [System.StringComparison]::OrdinalIgnoreCase)
# What the package installs it with: its zip, unpacked by this script, or else the setup program of Fluent Bit
$pkgDir = Join-Path $Here "fluent-bit"
$zip = Get-ChildItem -LiteralPath $pkgDir -Filter "fluent-bit-*-win64.zip" -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -Last 1
$exe = Get-ChildItem -LiteralPath $pkgDir -Filter "fluent-bit-*-win64.exe" -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -Last 1
# A drive root and the folders of Windows itself, as in uninstall.ps1: never the folder of Fluent Bit (a -FluentBitExe
# without its bin folder, C:\bin\fluent-bit.exe, makes it C:\), so never made, locked, unpacked into or walked through
$SystemFolders = @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432, $env:ProgramData) |
    Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\').ToLower() }
if ($env:PUBLIC) { $SystemFolders += (Split-Path -Parent $env:PUBLIC).TrimEnd('\').ToLower() }
function Test-SystemFolder([string] $dir) {
    # (Empty: the folder of a -FluentBitExe right in a drive root, D:\fluent-bit.exe)
    return (-not $dir) -or (-not (Split-Path -Parent $dir)) -or ($SystemFolders -contains $dir.TrimEnd('\').ToLower())
}
# Folders above $path, nearest first, down to (not including) the drive root
function Get-Parents([string] $path) {
    $out = @()
    $parent = Split-Path -Parent $path
    while ($parent -and (Split-Path -Parent $parent)) { $out += $parent; $parent = Split-Path -Parent $parent }
    return $out
}
# What is wrong with where Fluent Bit is or goes. A missing folder above it is fine before it is made ($Made: all must be
# there now). Each folder's access is read before it is tested for a link, as in Find-Problems.
function Get-FluentBitProblems([switch] $Made) {
    $found = New-Object System.Collections.ArrayList
    foreach ($dir in (Get-Parents $FluentBitDir)) {
        if (-not $Made -and $null -eq (Get-Attributes $dir)) { continue }
        $problem = Get-ChangeProblem $dir
        $attr = Get-Attributes $dir
        if ($null -eq $problem -or $null -eq $attr) { [void]$found.Add("$dir changed while it was checked") }
        elseif ($problem) { [void]$found.Add("$dir $problem") }
        elseif ($attr -band [System.IO.FileAttributes]::ReparsePoint) { [void]$found.Add("$dir is a link") }
    }
    if ($Made -or $null -ne (Get-Attributes $FluentBitDir)) { Find-Problems $FluentBitDir $found -Top }
    return , $found
}
# The package's marker file in the Fluent Bit folder, written before anything is put there: uninstall.ps1 removes Fluent
# Bit only where it is, and the next install puts Fluent Bit again only into such a folder. It starts with $MarkerDone once
# all of it is in place; until then the next install does it again (an unpack that broke off after fluent-bit.exe was
# copied would otherwise be used as it is). Removed once the setup program of Fluent Bit has installed it: that one has its
# own uninstaller.
$MarkerDone = "Fluent Bit unpacked here by the Log Monitor agent package"
# It starts with this while the setup program of Fluent Bit installs into the folder. Same as uninstall.ps1.
$MarkerSetup = "Fluent Bit is being installed here by its setup program"
function Write-Marker([string] $text) {
    [System.IO.File]::WriteAllText((Join-Path $FluentBitDir $FluentBitMarker),
        "$text`r`nUninstalling the agent (Settings > Apps, or uninstall.cmd) removes this folder.`r`n", (New-Object System.Text.ASCIIEncoding))
}
# Access of an entry in Settings > Apps: SYSTEM and Administrators, Users and app packages may only read it, owner
# Administrators, nothing inherited. Inherited, the Uninstall key's CREATOR OWNER entry would give the account running this
# full control of the entry where the "Object creator" owner policy is set, and so its programs without administrator
# rights - while Settings > Apps runs its UninstallString as administrator.
function New-EntrySecurity {
    $sec = New-Object System.Security.AccessControl.RegistrySecurity
    $sec.SetAccessRuleProtection($true, $false)
    $rights = @{ "S-1-5-18" = "FullControl"; "S-1-5-32-544" = "FullControl"; "S-1-5-32-545" = "ReadKey"; "S-1-15-2-1" = "ReadKey" }
    foreach ($sid in $rights.Keys) {
        $sec.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier($sid)),
            [System.Security.AccessControl.RegistryRights]$rights[$sid],
            [System.Security.AccessControl.InheritanceFlags]::ContainerInherit,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow)))
    }
    $sec.SetOwner((New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")))
    return $sec
}
$UninstallKey = "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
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
# As Get-ChangeProblem, for an open registry key. Same as uninstall.ps1.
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
# The entries in Settings > Apps (other than ours) for what is in $dir - a path in that folder - in either registry view,
# each with View, Name and Problem (Get-KeyChangeProblem): Settings > Apps runs an entry's UninstallString as
# administrator. Same as uninstall.ps1.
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
# by its name. Each with View, Name and Problem. Same as uninstall.ps1.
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
# wherever they point (Get-NamedSetupEntries). Same as uninstall.ps1.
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
# Why its own uninstaller is not to be run as it is: the folder, the uninstaller in it or an entry in Settings > Apps for it
# can be changed by accounts other than SYSTEM / Administrators / TrustedInstaller - Settings > Apps runs that as
# administrator. Same as uninstall.ps1.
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
# For advice to delete a folder by hand: its entries in Settings > Apps go too, by hand as well - not with the uninstaller of
# Fluent Bit, which others may have changed (or what its entry runs). "" when it has none.
function Get-EntryAdvice([string] $dir) {
    $names = @((Get-SetupEntries $dir) | ForEach-Object { $_.Name })
    if (-not $names.Count) { return "" }
    return (" and its entries in Settings > Apps ($($names -join ', ') under HKLM\$UninstallKey or its WOW6432Node) after " +
        "checking them, not with the uninstaller of Fluent Bit (others may have changed it)")
}
# Who else could change each entry in Settings > Apps now, by "<view>\<name>" (Get-KeyChangeProblem; one administrators may
# not read counts as one others could change), for Protect-SetupEntries
function Get-EntryProblems {
    $out = @{}
    foreach ($view in @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)) {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
        try {
            $root = $hklm.OpenSubKey($UninstallKey)
            if (-not $root) { continue }
            try {
                foreach ($name in $root.GetSubKeyNames()) {
                    try { $key = $root.OpenSubKey($name) } catch { $out["$view\$name"] = "its permissions cannot be read"; continue }
                    if (-not $key) { continue }
                    try { $out["$view\$name"] = Get-KeyChangeProblem $key } finally { $key.Close() }
                }
            } finally { $root.Close() }
        } finally { $hklm.Close() }
    }
    return $out
}
# The entries the setup program of Fluent Bit made for what it put in $dir get that access as well. Not one that others could
# change before it ran ($before, from Get-EntryProblems) or can change now (made by one of them meanwhile): setting its
# access does not take back what a program of theirs has open, nor what they put in it (the setup program writes into a
# key of its name that is there already, and others may have pointed one of theirs to the folder). Those are returned,
# to be deleted.
function Protect-SetupEntries([string] $dir, $before) {
    $rights = [System.Security.AccessControl.RegistryRights]"ReadKey, ChangePermissions, TakeOwnership"
    $left = @()
    foreach ($setupEntry in (Get-SetupEntries $dir)) {
        $was = $before["$($setupEntry.View)\$($setupEntry.Name)"]
        if ($was) {
            $left += "its entry '$($setupEntry.Name)' in Settings > Apps $was before the setup program ran"
            continue
        }
        # Made while it ran, when its own are owned by Administrators: one that others can change was made by one of them
        # (first, for the setup program to write into) and may be open in a program of theirs
        if ($setupEntry.Problem) {
            $left += "its entry '$($setupEntry.Name)' in Settings > Apps $($setupEntry.Problem)"
            continue
        }
        $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $setupEntry.View)
        try {
            $key = $hklm.OpenSubKey("$UninstallKey\$($setupEntry.Name)", [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, $rights)
            if (-not $key) { continue }
            try { $key.SetAccessControl((New-EntrySecurity)) } finally { $key.Close() }
            Write-Host "      Its entry in Settings > Apps ($($setupEntry.Name)): only SYSTEM and Administrators can change it"
        } catch {
            Write-Warning ("Could not set the access of the entry '$($setupEntry.Name)' in Settings > Apps that the setup program " +
                "of Fluent Bit made ($($_.Exception.Message)): it keeps what the Uninstall key passes down.")
        } finally { $hklm.Close() }
    }
    return , $left
}
# The owner given to what this process makes from now on, and to what the programs it starts make (they get a copy of
# this when they start). Through the Windows API, declared in memory: Add-Type would compile it in the TEMP folder of the
# account running this, where that account's programs without administrator rights could swap the code before it loads.
function Set-DefaultOwner([System.Security.Principal.SecurityIdentifier] $sid) {
    if (-not $script:TokenApi) {
        $asm = [System.Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly(
            (New-Object System.Reflection.AssemblyName("WlmTokenApi")), [System.Reflection.Emit.AssemblyBuilderAccess]::Run)
        $type = $asm.DefineDynamicModule("WlmTokenApi").DefineType("WlmTokenApi", "Public, Class, Abstract, Sealed")
        $import = [System.Runtime.InteropServices.DllImportAttribute]
        $method = $type.DefineMethod("SetTokenInformation", "Public, Static, PinvokeImpl", [bool], [Type[]]@([IntPtr], [int], [IntPtr], [int]))
        $method.SetCustomAttribute((New-Object System.Reflection.Emit.CustomAttributeBuilder(
            $import.GetConstructor([Type[]]@([string])), [object[]]@("advapi32.dll"),
            [System.Reflection.FieldInfo[]]@($import.GetField("SetLastError")), [object[]]@($true))))
        $script:TokenApi = $type.CreateType()
    }
    $bytes = New-Object byte[] $sid.BinaryLength
    $sid.GetBinaryForm($bytes, 0)
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $buffer = [System.Runtime.InteropServices.Marshal]::AllocHGlobal([IntPtr]::Size + $bytes.Length)
    try {
        # TokenOwner (4) takes a TOKEN_OWNER: one pointer, here to the SID right after it
        $at = [IntPtr]($buffer.ToInt64() + [IntPtr]::Size)
        [System.Runtime.InteropServices.Marshal]::Copy($bytes, 0, $at, $bytes.Length)
        [System.Runtime.InteropServices.Marshal]::WriteIntPtr($buffer, $at)
        if (-not $script:TokenApi::SetTokenInformation($identity.Token, 4, $buffer, [IntPtr]::Size + $bytes.Length)) {
            throw (New-Object System.ComponentModel.Win32Exception([System.Runtime.InteropServices.Marshal]::GetLastWin32Error()))
        }
    } finally {
        [System.Runtime.InteropServices.Marshal]::FreeHGlobal($buffer)
        $identity.Dispose()
    }
}
$haveExe = (-not $RenderOnly) -and (Test-Path -LiteralPath $FluentBitExe)
$brokeOff = $false
if ($haveExe -and -not (Test-SystemFolder $FluentBitDir)) {
    $marker = Join-Path $FluentBitDir $FluentBitMarker
    if ($null -ne (Get-Attributes $marker)) {
        # (Unreadable: not as the package leaves it, the checks of the install below decide)
        try { $brokeOff = -not [System.IO.File]::ReadAllText($marker).StartsWith($MarkerDone, [System.StringComparison]::Ordinal) } catch { $brokeOff = $true }
    }
}
if ($haveExe -and -not $brokeOff) {
    # Installed before (by an administrator, by its own setup program, by this package or -FluentBitExe): used as it is,
    # the choice was theirs. Said when others can change it, with what to do about it.
    $fix = "Fix the owner and permissions."
    try {
        $found = New-Object System.Collections.ArrayList
        if (Test-SystemFolder $FluentBitDir) {
            # Not in a folder of its own: only its bin folder is Fluent Bit's (all of C:\Program Files is not walked
            # through) - of a drive root (D:\fluent-bit.exe) only the root itself, not the whole drive
            $exeDir = Split-Path -Parent $FluentBitExe
            if (Split-Path -Parent $exeDir) { Find-Problems $exeDir $found -Top }
            else {
                $rootProblem = Get-ChangeProblem $exeDir
                if ($rootProblem) { [void]$found.Add("$exeDir $rootProblem") }
            }
        } else {
            $found = Get-FluentBitProblems
        }
        $exeProblem = Get-ChangeProblem $FluentBitExe
        if ($exeProblem) { [void]$found.Add("$FluentBitExe $exeProblem") }
        # The folder itself or what is in it ("<path> <what>"), or a folder above it
        $atDir = @($found | Where-Object {
            $_.StartsWith($FluentBitDir + '\', [System.StringComparison]::OrdinalIgnoreCase) -or
            $_.StartsWith($FluentBitDir + ' ', [System.StringComparison]::OrdinalIgnoreCase) })
        $above = $atDir.Count -lt $found.Count
        # Its entries in Settings > Apps, where its setup program installed it: 0.9.1 and before ran that as it came, which
        # under the "Object creator" owner policy left them owned by the account that ran it - and Settings > Apps runs
        # them as administrator
        $entryProblem = $false
        if (-not (Test-SystemFolder $FluentBitDir)) {
            foreach ($setupEntry in (Get-SetupEntries $FluentBitDir)) {
                if ($setupEntry.Problem) {
                    [void]$found.Add("its entry '$($setupEntry.Name)' in Settings > Apps $($setupEntry.Problem)")
                    $entryProblem = $true
                }
            }
        }
        if ($DefaultDir -and $above) {
            # Installing again would be refused for the same reason
            $fix = "Only administrators may change C:\Program Files: give it back the access Windows gives it."
        } elseif ($DefaultDir -and ($zip -or $exe)) {
            # Where an older agent package installed it (0.9.1 and before: what Program Files gives, which under the "Object
            # creator" owner policy is the account that ran it). uninstall.ps1 keeps such a folder (others can change it).
            # Not with the uninstaller of Fluent Bit: others may have changed it, or what its entry runs.
            $fix = ("Fix the owner and permissions, or remove the agent with uninstall.cmd of this package, then delete what is " +
                "left of C:\Program Files\fluent-bit and its entries in Settings > Apps (under HKLM\$UninstallKey or its " +
                "WOW6432Node) after checking them, not with the uninstaller of Fluent Bit (others may have changed it), and run " +
                "install.cmd again: this package installs Fluent Bit so that only SYSTEM and Administrators can change it.")
        } elseif ($zip -or $exe) {
            $fix = "Fix the owner and permissions, or use the Fluent Bit of the package (default -FluentBitExe)."
        }
        if ($entryProblem) {
            # Another owner and access do not take back what a program of those accounts has open, or put in it
            $fix += (" Its entries in Settings > Apps that others can change are to be deleted after checking them (under " +
                "HKLM\$UninstallKey or its WOW6432Node), not given another owner and permissions.")
        }
    } catch {
        $found = @("its permissions could not be checked ($($_.Exception.Message))")
        $fix = "Check its owner and permissions."
    }
    if ($found.Count) {
        Write-Warning ("The agent service runs $FluentBitExe as SYSTEM, but other accounts can change it: $($found -join '; '). " +
            "They could take over this PC. $fix")
    }
}

# ---- Fluent Bit: installed from the package when missing, or again when its install by the package broke off (no
# internet needed). -RenderOnly does not need it.
if (-not $RenderOnly -and (-not $haveExe -or $brokeOff)) {
    $target = $FluentBitDir
    if (Test-SystemFolder $target) {
        $where = $target
        if (-not $where) { $where = Split-Path -Parent $FluentBitExe }
        throw ("Not installing Fluent Bit to ${where}, a drive root or a folder of Windows itself: -FluentBitExe must be " +
            "<folder>\bin\fluent-bit.exe in a new folder of its own whose parents only administrators can change, or left out " +
            "(C:\Program Files\fluent-bit\bin\fluent-bit.exe).")
    }
    if (-not ($zip -or $exe)) {
        if ($brokeOff) {
            throw ("An earlier install of Fluent Bit to $target by an agent package broke off, and this package has no Fluent Bit " +
                "to install it again. Delete the folder $target$(Get-EntryAdvice $target), put fluent-bit-<version>-win64.zip in the 'fluent-bit' folder " +
                "of this package and run install.cmd again.")
        }
        throw ("Fluent Bit not found at '$FluentBitExe'. Put fluent-bit-<version>-win64.zip in the 'fluent-bit' folder of this " +
            "package, install it manually, or pass -FluentBitExe.")
    }
    # The setup program of Fluent Bit, only when the package has no zip. It installs to a folder of its own choosing.
    $setup = -not $zip
    $not = "Not unpacking Fluent Bit to ${target}"
    if ($setup) {
        $not = "Not installing Fluent Bit to ${target}"
        if (-not $DefaultDir) {
            throw ("${not}: the package has only the setup program of Fluent Bit ($($exe.Name)), which installs it to " +
                "C:\Program Files\fluent-bit. Put fluent-bit-<version>-win64.zip in the 'fluent-bit' folder of this package, or " +
                "leave out -FluentBitExe.")
        }
        # Users signed in through Remote Desktop in the compatibility mode of Windows NT 4.0 get TERMINAL SERVER USER, which
        # the Uninstall key passes down with write access: they could open the entry the setup program makes before it
        # is locked, and keep it open
        if (Test-TsUserSid) {
            throw ("${not}: Remote Desktop runs in the compatibility mode of Windows NT 4.0 here (TSUserEnabled), and its " +
                "users could change the entry its setup program makes in Settings > Apps before it is locked. Put " +
                "fluent-bit-<version>-win64.zip in the 'fluent-bit' folder of this package.")
        }
    }
    # Before this PC is changed: a folder above it that others can change or rename, or the folder itself when it is
    # there already (users may create folders under C:\) and is a link or others can change it, is not used
    $found = Get-FluentBitProblems
    if ($found.Count) {
        # Only in a folder with the package's marker file: an earlier unpack or install into it broke off. Where the
        # "Object creator" owner policy is set, what it put there is owned by the account that ran it, which its programs
        # without administrator rights could change: not taken over, the folder is made anew.
        $inside = @($found | Where-Object { $_.StartsWith($target + '\', [System.StringComparison]::OrdinalIgnoreCase) })
        if ($inside.Count -eq $found.Count -and (Test-Path -LiteralPath (Join-Path $target $FluentBitMarker))) {
            throw ("${not}: $($found -join '; '). An earlier unpack or install into it broke off, or it was changed since: " +
                "delete the folder $target$(Get-EntryAdvice $target). Then run install.cmd again.")
        }
        # What to do depends on where: the folder itself or what is in it ("<path> <what>"), or a folder above it
        $atDir = @($found | Where-Object {
            $_.StartsWith($target + '\', [System.StringComparison]::OrdinalIgnoreCase) -or
            $_.StartsWith($target + ' ', [System.StringComparison]::OrdinalIgnoreCase) })
        if ($atDir.Count -eq $found.Count) {
            $fix = "Check what the folder $target is and delete it$(Get-EntryAdvice $target). Then run install.cmd again."
            if (-not $DefaultDir) { $fix += " Or pass -FluentBitExe in a new folder whose parents only administrators can change." }
        } elseif ($DefaultDir) {
            $fix = "Only administrators may change C:\Program Files: give it back the access Windows gives it, then run install.cmd again."
        } else {
            $fix = "Use the default -FluentBitExe (C:\Program Files\fluent-bit), or a new folder whose parents only administrators can change."
        }
        throw ("${not}: $($found -join '; '). The agent service runs it as SYSTEM, so only SYSTEM and Administrators may be " +
            "able to change it and the folders above it. $fix")
    }
    # A folder there already is used only when the package made it (its marker file): an unpack that broke off, or a
    # fluent-bit.exe that security software took away. Any other one may hold what is not ours (uninstall would remove
    # it with Fluent Bit, or keep it all), and access entries in it that apply only to what is created in it
    # (inherit-only: the checks above do not count them) would give other accounts the fluent-bit.exe copied there.
    $ours = $false
    if ($null -ne (Get-Attributes $target)) {
        $marker = Join-Path $target $FluentBitMarker
        $marked = Test-Path -LiteralPath $marker
        $setupMarked = $false
        if ($marked) {
            try { $setupMarked = [System.IO.File]::ReadAllText($marker).StartsWith($MarkerSetup, [System.StringComparison]::Ordinal) } catch { }
        }
        # Installed there by the setup program of Fluent Bit (its uninstaller, or an entry in Settings > Apps for it): that
        # uninstaller and entry belong to what it installed, and deleting the folder (or unpacking the zip over it) would leave
        # the entry behind. Only an install by this package's setup program path that broke off is run again.
        if ((Test-OwnSetup $target) -and -not ($setup -and $setupMarked)) {
            $uninstaller = Test-Path -LiteralPath (Join-Path $target "Uninstall.exe")
            $entries = Get-SetupEntries $target
            $others = @($entries | Where-Object { -not $_.Own })
            $names = "$(@($entries | ForEach-Object { $_.Name }) -join ', ') under HKLM\$UninstallKey or its WOW6432Node"
            if ($setupMarked) { $what = "an install of Fluent Bit there by its setup program broke off" }
            elseif ($uninstaller) { $what = "the setup program of Fluent Bit installed it there (its uninstaller is there)" }
            elseif ($others.Count) { $what = "Settings > Apps has entries for it of another installer" }
            else { $what = "Settings > Apps has entries for it, left by an install with the setup program of Fluent Bit whose uninstaller is gone" }
            # Its uninstaller is advised only when no one else could have changed it, the folder or an entry for it or shown
            # as Fluent Bit (the checks above looked at the folders only) - as the file itself, not through Settings > Apps,
            # which runs what an entry says as administrator
            $setupProblems = Get-SetupProblems $target
            if ($setupProblems.Count) {
                $how = "$($setupProblems -join '; '): check them, then delete the folder $target$(Get-EntryAdvice $target)."
            } elseif ($uninstaller) {
                $how = "Remove Fluent Bit with its uninstaller, $target\Uninstall.exe."
            } elseif ($others.Count) {
                $how = "Repair or remove Fluent Bit with that installer ($names)."
            } elseif ($marked) {
                # Unpacked by this package: only those entries go
                $how = "Delete those entries ($names) after checking them."
            } else {
                $how = "Check what the folder is and delete it$(Get-EntryAdvice $target)."
            }
            throw "${not}: $what. $how Then run install.cmd again."
        }
        if (-not $marked) {
            throw ("${not}: the folder is there already without the marker file of this agent package (unpacked by a 0.9.1 " +
                "or older package, or made by someone else). Check what it is and delete it, or pass -FluentBitExe with the " +
                "fluent-bit.exe to use.")
        }
        $ours = $true
    }
    # The setup program of Fluent Bit writes into its entry in Settings > Apps (named fluent-bit), and may first run the
    # uninstaller that entry names, as administrator (CPack NSIS built with its uninstall-before-install switch): not run
    # while accounts other than SYSTEM / Administrators / TrustedInstaller could change an entry for this folder or one
    # shown as Fluent Bit. One that comes to point here while it runs is checked once it ran (Protect-SetupEntries).
    if ($setup) {
        $risky = Get-SetupEntryProblems $target
        if ($risky.Count) {
            throw ("Not running the setup program of Fluent Bit ($($exe.Name)): $($risky -join '; '). It writes into its " +
                "entry and may run what an entry of its name says, as administrator - as Settings > Apps does: delete those " +
                "entries after checking them (under HKLM\$UninstallKey or its WOW6432Node), not with the uninstaller of " +
                "Fluent Bit. Then run install.cmd again.")
        }
    }
    if ($setup) { Write-Host "Installing Fluent Bit with $($exe.Name) (silent) to $target" }
    else { Write-Host "Installing Fluent Bit from $($zip.Name) to $target" }
    # Locked like the data folder (also outside Program Files), the same for any administrator to uninstall. The setup
    # program installs into it as it is: what it makes there inherits this access, not what Program Files passes down -
    # under the "Object creator" owner policy, full control for the account running this and for the programs it runs
    # without administrator rights (CREATOR OWNER).
    $made = New-LockedFolder $target -UsersRead
    if (-not $made) {
        if (-not $ours) { throw "${not}: the folder was made by someone else while this ran." }
        # Checked again right before its access is set anew, which makes the owner Administrators and would hide who made
        # it: it may have been away during the check above and made again by someone else, marker file included. Once
        # this passes, only SYSTEM and Administrators can change, rename or delete it.
        $pre = New-Object System.Collections.ArrayList
        Find-Problems $target $pre -Top
        if (-not $pre.Count -and -not (Test-Path -LiteralPath (Join-Path $target $FluentBitMarker))) { [void]$pre.Add("$target has no marker file") }
        if ($pre.Count) { throw "${not}: $($pre -join '; ')." }
        # Made by the package before: its access set again (owner Administrators, nothing inherited, nothing else)
        $sec = New-LockedSecurity -UsersRead
        $sec.SetOwner((New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")))
        [System.IO.Directory]::SetAccessControl($target, $sec)
    }
    # Again with everything there: a folder made by someone else in the meantime, or a link above or in it
    $found = Get-FluentBitProblems -Made
    if ($found.Count) { throw "${not}: $($found -join '; ')." }
    if ($brokeOff) {
        # What the install that broke off put there may be running (the service of an install before it, which [3/4]
        # registers again): its files could not be replaced
        $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne "Stopped") { Stop-Service -Name $ServiceName -Force }
    }
    $since = Get-Date -Format "yyyy-MM-dd HH:mm"
    if ($setup) {
        Write-Marker ("$MarkerSetup ($($exe.Name)), run by the Log Monitor agent package on $since. Removed once that is " +
            "done: if this file stays, it broke off and the next install.cmd runs it again.")
        # Under the "Object creator" owner policy what the setup program makes is owned by the account running this - its
        # entry in Settings > Apps too, and the Uninstall key's CREATOR OWNER entry gives that owner full control of it from
        # the moment it is made: a program of that account without administrator rights could open it then and keep it open
        # (setting its owner and access afterwards does not take back what is open). So while it runs, what this process
        # and the programs it starts make is owned by Administrators - the setup program keeps that when this window is
        # closed meanwhile.
        $setupOwner = [System.Security.Principal.WindowsIdentity]::GetCurrent().Owner
        $setupOwnerSet = $TrustedSids -notcontains $setupOwner.Value
        $entriesBefore = Get-EntryProblems
        $leftEntries = @()
        if ($setupOwnerSet) {
            try { Set-DefaultOwner (New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")) } catch {
                throw "${not}: could not make Administrators the owner of what its setup program makes ($($_.Exception.Message))."
            }
        }
        try {
            $run = Start-Process -FilePath $exe.FullName -ArgumentList "/S" -Wait -PassThru
        } finally {
            if ($setupOwnerSet) {
                try { Set-DefaultOwner $setupOwner } catch { Write-Warning "Could not set the owner of new objects back ($($_.Exception.Message))." }
            }
            # Also when it failed: the entries it made are locked all the same
            $leftEntries = Protect-SetupEntries $target $entriesBefore
        }
        if ($leftEntries.Count) {
            throw ("Not using the Fluent Bit installed to ${target}: $($leftEntries -join '; '). A program of those accounts may " +
                "still change it, and Settings > Apps runs it as administrator: delete it after checking it (under " +
                "HKLM\$UninstallKey or its WOW6432Node), then run install.cmd again. If it stops here again, that key itself " +
                "lets those accounts change every entry in it: delete the folder $target too and put " +
                "fluent-bit-<version>-win64.zip in the 'fluent-bit' folder of this package.")
        }
        if ($run.ExitCode -ne 0) { throw "The setup program of Fluent Bit ($($exe.Name)) ended with exit code $($run.ExitCode)." }
    } else {
        Write-Marker ("Fluent Bit is being unpacked here from $($zip.Name) by the Log Monitor agent package since $since. If this " +
            "stays, the unpack broke off and the next install.cmd unpacks it again.")
        # Unpacked in the folder itself, which only SYSTEM and Administrators can change: not in the TEMP folder of the
        # account running this, where the programs that account runs without administrator rights could add or swap files
        # between the unpack and the copy
        $stage = Join-Path $target "wlm-unpack"
        try {
            # Left by an unpack that broke off (checked above with the rest of the folder)
            if ($null -ne (Get-Attributes $stage)) { Remove-Item -LiteralPath $stage -Recurse -Force }
            Expand-Archive -LiteralPath $zip.FullName -DestinationPath $stage -Force
            $inner = Get-ChildItem -LiteralPath $stage -Directory | Select-Object -First 1
            $source = if ($inner -and (Test-Path -LiteralPath (Join-Path $inner.FullName "bin"))) { $inner.FullName } else { $stage }
            Copy-Item -Path (Join-Path $source "*") -Destination $target -Recurse -Force
        } finally {
            if ($null -ne (Get-Attributes $stage)) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }
        }
    }
    # What was unpacked or installed is owned by the account running this where the "Object creator" owner policy is set
    # (the folder's OWNER RIGHTS entry keeps that account's programs without administrator rights from changing it), and
    # in a folder kept from before what was in it keeps its own access entries. Everything below the folder: owner
    # Administrators, then only what the folder gives. In this order: setting the owner drops the inherited OWNER RIGHTS
    # entry, /reset brings it back (measured). The folder itself keeps its own (its owner and access were set above).
    # icacls /T goes through links: only here, where the check above found none and only administrators can add one.
    & icacls (Join-Path $target "*") /setowner "*S-1-5-32-544" /T /C /Q | Out-Null
    $owned = $LASTEXITCODE
    & icacls (Join-Path $target "*") /reset /T /C /Q | Out-Null
    if ($owned -ne 0 -or $LASTEXITCODE -ne 0) {
        throw ("Could not give what was put in $target the owner and access of the folder (icacls). Delete the folder " +
            "$target$(Get-EntryAdvice $target). Then run install.cmd again.")
    }
    # Again with all of it there: the setup program may have made the folder anew, with what Program Files passes down
    $found = Get-FluentBitProblems -Made
    if (Test-Path -LiteralPath $FluentBitExe) {
        $exeProblem = Get-ChangeProblem $FluentBitExe
        if ($exeProblem) { [void]$found.Add("$FluentBitExe $exeProblem") }
    }
    if ($found.Count) {
        $how = "Delete the folder $target and run install.cmd again."
        if ($setup) {
            $how = ("Delete the folder $target$(Get-EntryAdvice $target). Then put fluent-bit-<version>-win64.zip in the " +
                "'fluent-bit' folder of this package and run install.cmd again.")
        }
        throw ("Not using the Fluent Bit installed to ${target}: $($found -join '; '). The agent service runs it as SYSTEM, so " +
            "only SYSTEM and Administrators may be able to change it. $how")
    }
    if (-not (Test-Path -LiteralPath $FluentBitExe)) {
        if ($setup) { throw "Fluent Bit not found at '$FluentBitExe' after its setup program ($($exe.Name)) ran: it installed it elsewhere, or not at all." }
        throw "Fluent Bit not found at '$FluentBitExe' after unpacking $($zip.Name): it has no bin\fluent-bit.exe."
    }
    if ($setup) { [System.IO.File]::Delete((Join-Path $target $FluentBitMarker)) }
    else { Write-Marker "$MarkerDone ($($zip.Name)) on $since." }
}
if (-not $RenderOnly) { & $FluentBitExe --version | Select-Object -First 1 }
if ($Tls) { $transport = "TLS, certificate name $TlsServerName" } else { $transport = "plain HTTP" }
Write-Host "Server: ${ServerHost}:$ServerPort ($transport)"

# Uncomment the lines between "# @@NAME_BEGIN" and "# @@NAME_END" (the markers themselves stay comments)
function Enable-Block([string] $text, [string] $name) {
    $inside = $false
    $lines = foreach ($line in ($text -split "`n")) {
        if ($line -match "# @@${name}_BEGIN") { $inside = $true; $line; continue }
        if ($line -match "# @@${name}_END") { $inside = $false; $line; continue }
        if ($inside -and $line -match '^(\s*)# (- |  )') { $line -replace '^(\s*)# ', '$1' } else { $line }
    }
    return ($lines -join "`n")
}

if (-not $RenderOnly) {
    Write-Host "[1/4] Preparing $DataDir"
    [void](New-LockedFolder $DataDir)
    # Again: it may have been there already (a reinstall), or made by someone else since the check above.
    # Taking over a folder someone else made (icacls /setowner /T, /reset /T as before) is not safe: they could swap
    # its contents for links while icacls works, and /reset opens the folder to Users for a moment.
    Assert-DataDir
    # Only SYSTEM (the service) and Administrators, also on a folder kept from an older install: its whole access list is
    # replaced (icacls /grant:r keeps other entries, and the new config would inherit a Users entry, read or inherit-only).
    # What is in it inherits this; that propagation does not go through links (measured), and Assert-DataDir found none.
    [System.IO.Directory]::SetAccessControl($DataDir, (New-LockedSecurity))
    [void](New-LockedFolder (Join-Path $DataDir "buffer"))
}

Write-Host "[2/4] Writing config"
$template = Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $Here "fluent-bit.yaml")
$config = $template.Replace("@SERVER_HOST@", $ServerHost).Replace("@SERVER_PORT@", "$ServerPort").Replace("@API_KEY@", $ApiKey).Replace("@CHANNELS@", $Channels)
# Empty without TLS: the placeholder then stays only in the commented-out TLS block
if ($Tls) { $config = (Enable-Block $config "TLS").Replace("@TLS_SERVER_NAME@", $TlsServerName) } else { $config = $config.Replace("@TLS_SERVER_NAME@", "") }

if ($Iis) {
    if (-not $IisLogPath) {
        $sites = Get-ChildItem "C:\inetpub\logs\LogFiles" -Directory -Filter "W3SVC*" -ErrorAction SilentlyContinue
        if (-not $sites) { throw "No IIS log folder found under C:\inetpub\logs\LogFiles. Pass -IisLogPath." }
        $IisLogPath = ($sites | ForEach-Object { Join-Path $_.FullName "*.log" }) -join ","
    }
    Write-Host "      IIS logs: $IisLogPath"
    $config = (Enable-Block $config "IIS").Replace("@IIS_PATH@", $IisLogPath)
}
if ($MssqlErrorlog) {
    if (-not $MssqlErrorlogPath) {
        $logs = Get-ChildItem "C:\Program Files\Microsoft SQL Server" -Recurse -Filter "ERRORLOG" -File -ErrorAction SilentlyContinue |
            Where-Object { $_.DirectoryName -like "*\MSSQL\Log" }
        if (-not $logs) { throw "No SQL Server ERRORLOG found. Pass -MssqlErrorlogPath." }
        $MssqlErrorlogPath = ($logs | ForEach-Object { $_.FullName }) -join ","
    }
    Write-Host "      SQL Server ERRORLOG: $MssqlErrorlogPath"
    $config = (Enable-Block $config "MSSQL").Replace("@MSSQL_PATH@", $MssqlErrorlogPath)
}
if ($RenderOnly) {
    # Resolve against the PowerShell location (.NET would use the process directory)
    $out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($RenderOnly)
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $out) | Out-Null
    [System.IO.File]::WriteAllText($out, $config, (New-Object System.Text.UTF8Encoding $false))
    # The CA exactly as it would be installed (CI checks it with OpenSSL)
    if ($Tls) { [System.IO.File]::WriteAllText("$out.ca.crt", $CaPem, (New-Object System.Text.ASCIIEncoding)) }
    Write-Host "Rendered config only (nothing installed): $out"
    exit 0
}
# Each file is deleted and written anew, so it is ours and has only the folder's access (SYSTEM and Administrators):
# writing into a file kept from before would keep its owner and permissions. Then owner Administrators (Set-AdminOwner).
if ($Tls) {
    # Before the config: never a config pointing at a missing CA. Written from memory, so -CaFile may be the installed file itself.
    [System.IO.File]::Delete($CaTarget)
    [System.IO.File]::WriteAllText($CaTarget, $CaPem, (New-Object System.Text.ASCIIEncoding))
    Set-AdminOwner $CaTarget
}
# The config contains the API key: only SYSTEM and Administrators can read it (folder access above)
[System.IO.File]::Delete($ConfigPath)
[System.IO.File]::WriteAllText($ConfigPath, $config, (New-Object System.Text.UTF8Encoding $false))
Set-AdminOwner $ConfigPath

Write-Host "[3/4] Registering service '$ServiceName' ($DisplayName)"
# sc.exe with a time limit: on a PC with endpoint security software it once hung for hours, and could not even be ended.
# Its exit code, or $null when it did not finish.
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
# Marked for deletion: Windows deletes the service once no program holds it open (services.msc, Event Viewer), or at
# restart. Measured: a delete that worked while a program held the service sets DeleteFlag = 1 in its key; a failed or
# hung sc.exe delete sets nothing. $true also when the key is gone. (Same as uninstall.ps1)
function Test-DeleteMarked([string] $name) {
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $key = $hklm.OpenSubKey("SYSTEM\CurrentControlSet\Services\$name")
        if (-not $key) { return $true }
        try { return ([int]$key.GetValue("DeleteFlag", 0) -eq 1) } finally { $key.Close() }
    } finally { $hklm.Close() }
}
# Also remove the service name used before 0.2.2 so an upgrade does not leave two agents sending twice
foreach ($svc in (@($ServiceName, "wlm-agent") | Select-Object -Unique)) {
    $existing = Get-Service -Name $svc -ErrorAction SilentlyContinue
    if ($existing) {
        Write-Host "      Cleaning up existing service '$svc'"
        if ($existing.Status -ne "Stopped") { Stop-Service -Name $svc -Force }
        $scCode = Invoke-Sc "delete `"$svc`""
        if ($null -eq $scCode) { Write-Warning "sc.exe delete '$svc' did not finish within 60 seconds." }
        # sc delete only marks the service; New-Service fails until SCM really removes it
        for ($i = 0; $i -lt 30 -and (Get-Service -Name $svc -ErrorAction SilentlyContinue); $i++) {
            Start-Sleep -Milliseconds 500
        }
        if (Get-Service -Name $svc -ErrorAction SilentlyContinue) {
            if (Test-DeleteMarked $svc) {
                throw "Service '$svc' is still marked for deletion. Close services.msc / Event Viewer and run again."
            }
            if ($null -eq $scCode) { $why = "sc.exe delete did not finish within 60 seconds" } else { $why = "sc.exe delete returned $scCode" }
            throw "Could not remove the existing service '$svc' ($why; security software?). Restart this PC and run again."
        }
    }
}
$binPath = "`"$FluentBitExe`" -c `"$ConfigPath`""
New-Service -Name $ServiceName -BinaryPathName $binPath -DisplayName $DisplayName `
    -Description "KNUH Windows Log Monitor Agent (Fluent Bit)" -StartupType Automatic | Out-Null
# Restart automatically if the agent crashes
if ($null -eq (Invoke-Sc "failure `"$ServiceName`" reset= 86400 actions= restart/5000/restart/5000/restart/30000")) {
    Write-Warning "sc.exe did not finish within 60 seconds (security software?): automatic restart after a crash may not be set (services.msc > $ServiceName > Recovery)."
}

# Settings > Apps entry. It runs a copy of the uninstaller in C:\Program Files\knuh-agent, which stays when the package
# folder (with the API key) is deleted after the rollout - and which users cannot change: Program Files is writable only
# for administrators, and that copy later runs as administrator. Registered before the service starts, so a PC whose
# service does not start can still be cleaned up from Settings > Apps.
function Register-Uninstaller {
    $files = @("uninstall.cmd", "uninstall.ps1") | ForEach-Object { Join-Path $Here $_ }
    $missing = @($files | Where-Object { -not (Test-Path -LiteralPath $_ -PathType Leaf) })
    if ($missing.Count) {
        Write-Warning "Not listed in Settings > Apps: $($missing -join ', ') not found next to install.ps1."
        return $false
    }
    if (-not (New-LockedFolder $AppDir -UsersRead)) {
        # Kept from an earlier install (only administrators can make folders in Program Files): its access set again
        $sec = New-LockedSecurity -UsersRead
        $sec.SetOwner((New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")))
        [System.IO.Directory]::SetAccessControl($AppDir, $sec)
    }
    foreach ($file in $files) {
        # Made anew, as the config: a copy kept from before keeps its owner and access
        $copy = Join-Path $AppDir (Split-Path -Leaf $file)
        # (Copy-Item keeps the read-only attribute of a package on read-only media: such a copy is not deleted otherwise)
        $attr = Get-Attributes $copy
        if ($null -ne $attr -and ($attr -band [System.IO.FileAttributes]::ReadOnly) -and -not ($attr -band [System.IO.FileAttributes]::ReparsePoint)) {
            [System.IO.File]::SetAttributes($copy, $attr -bxor [System.IO.FileAttributes]::ReadOnly)
        }
        [System.IO.File]::Delete($copy)
        Copy-Item -LiteralPath $file -Destination $copy
        Set-AdminOwner $copy
    }
    $version = ""
    if ($template -match '"config_version":"([0-9.]+)"') { $version = $Matches[1] }
    # Size shown in Settings > Apps: this folder, and Fluent Bit when the package unpacked it (removed together)
    $sized = @($AppDir)
    # (Not a folder of Windows or a drive root - the folder of a -FluentBitExe right in one is empty)
    if (-not (Test-SystemFolder $FluentBitDir) -and (Test-Path -LiteralPath (Join-Path $FluentBitDir $FluentBitMarker))) { $sized += $FluentBitDir }
    $bytes = 0
    foreach ($dir in $sized) {
        $sum = (Get-ChildItem -LiteralPath $dir -Recurse -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
        if ($sum) { $bytes += $sum }
    }
    # 64-bit registry view also from a 32-bit PowerShell (SCCM can start one): uninstall.ps1 looks there
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        # Made anew, with its access (New-EntrySecurity) given when it is made
        $sec = New-EntrySecurity
        $old = $hklm.OpenSubKey($AppKey)
        if ($old) { $old.Close(); $hklm.DeleteSubKeyTree($AppKey) }
        $key = $hklm.CreateSubKey($AppKey, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, $sec)
        try {
            # A key that is there already keeps its own access: one made by another account in between is not used
            $owner = $key.GetAccessControl().GetOwner([System.Security.Principal.SecurityIdentifier]).Value
            if ($owner -ne "S-1-5-32-544") { throw "$AppKey was made by $(Get-AccountName $owner) while this ran." }
            $text = [Microsoft.Win32.RegistryValueKind]::String
            $dword = [Microsoft.Win32.RegistryValueKind]::DWord
            $uninstall = "`"$AppDir\uninstall.cmd`""
            $key.SetValue("DisplayName", $DisplayName, $text)
            if ($version) { $key.SetValue("DisplayVersion", $version, $text) }
            $key.SetValue("Publisher", "KNUH", $text)
            $key.SetValue("Comments", "Log Monitor agent (Fluent Bit service $ServiceName)", $text)
            $key.SetValue("InstallLocation", $AppDir, $text)
            $key.SetValue("InstallDate", (Get-Date -Format "yyyyMMdd"), $text)
            $key.SetValue("UninstallString", $uninstall, $text)
            $key.SetValue("QuietUninstallString", "$uninstall /quiet", $text)
            $key.SetValue("NoModify", 1, $dword)
            $key.SetValue("NoRepair", 1, $dword)
            $key.SetValue("EstimatedSize", [int][Math]::Ceiling($bytes / 1KB), $dword)
        } finally { $key.Close() }
    } finally { $hklm.Close() }
    Write-Host "      Listed in Settings > Apps (uninstaller: $AppDir\uninstall.cmd)"
    return $true
}
# The agent works without the entry: a failure here must not leave a registered service that never starts
try {
    $registered = Register-Uninstaller
} catch {
    Write-Warning "Not listed in Settings > Apps: $($_.Exception.Message)"
    $registered = $false
}

Write-Host "[4/4] Starting service"
Start-Service -Name $ServiceName
Start-Sleep -Seconds 3
Get-Service -Name $ServiceName | Format-Table -AutoSize Name, Status, StartType

# The usual reason a new PC never shows up: a firewall between this PC and the server's ingest port
$tcp = New-Object System.Net.Sockets.TcpClient
try {
    $wait = $tcp.BeginConnect($ServerHost, $ServerPort, $null, $null)
    $reached = $wait.AsyncWaitHandle.WaitOne(3000) -and $tcp.Connected
} catch {
    $reached = $false
} finally {
    $tcp.Close()
}
if ($reached) {
    Write-Host "Server ingest port reachable: ${ServerHost}:$ServerPort"
} else {
    Write-Warning ("Cannot reach ${ServerHost}:$ServerPort from this PC. Check the server address and allow TCP $ServerPort " +
        "(this PC -> server) in the firewalls. The agent keeps the logs (up to 1 GB) and sends them once it can.")
}

# Finished: tells the first window (double-click), also when this window is then closed with its X button
if ($RunId) {
    try {
        $key = Get-ServiceKey $true
        if ($key) { try { $key.SetValue($RunValue, $RunId, [Microsoft.Win32.RegistryValueKind]::String) } finally { $key.Close() } }
    } catch {
        Write-Warning "Could not note that the install finished: $($_.Exception.Message)"
    }
}
Write-Host "Done. This PC should appear on the server's agents page within 30 seconds."
if ($registered) {
    # Many PCs: the package's own uninstall.cmd on a share (the copy below is gone after it ran, and GPO runs it every boot)
    Write-Host "To remove it later: Settings > Apps > $DisplayName > Uninstall, or `"$AppDir\uninstall.cmd`" /quiet"
    Write-Host "  Many PCs (GPO / SCCM): uninstall.cmd /quiet from a share with uninstall.cmd and uninstall.ps1 of this package"
}
Write-Host "Troubleshooting: run in foreground ->  & `"$FluentBitExe`" -c `"$ConfigPath`""
Wait-Close
