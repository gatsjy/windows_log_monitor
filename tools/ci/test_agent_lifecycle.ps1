# CI (B-28): installs and removes the Windows agent for real, the way the server package is used, as administrator:
#   install.cmd /quiet in a package folder (settings.json + fluent-bit\fluent-bit-<version>-win64.zip), the Settings > Apps
#   entry, the installed uninstaller "C:\Program Files\knuh-agent\uninstall.cmd" /quiet (deletes its own folder), /keepdata,
#   an install from an older package (no marker file), Fluent Bit used by another service or installed by its own setup,
#   a reinstall over a running agent (extra entries on the data folder are dropped), and what a user can leave before the
#   agent comes (in C:\ProgramData a link, a folder others can change, a folder owned by another account; a Fluent Bit
#   folder others can change): never followed, used or emptied. A data folder taken over after the install is kept and
#   reported as not removed (exit 1). A Fluent Bit folder that is there before the install is used only when the package
#   made it (unpacked again, its access set again) and nothing in it is owned by another account (an unpack that broke off
#   where the "Object creator" owner policy is set: delete and run again); one made by another account between the checks
#   is refused before it is taken over (scenario I5 runs the unpack block of install.ps1 alone, on a folder under -Work).
#   Run under the "Object creator" owner policy (scenario J, emulated by the default owner of this process), nothing of
#   the agent is owned by the account that ran it, and the Settings > Apps entry has its own access (owner Administrators).
#   An unpack that broke off after fluent-bit.exe was copied (its marker file does not say done) is done again (I6). A
#   package with only the setup program of Fluent Bit (K: a stand-in built here) installs it locked as well, under the
#   "Object creator" policy too, its own Settings > Apps entry included (made with Administrators as the default owner);
#   with -FluentBitExe elsewhere, or without its bin folder (C:\x\fluent-bit.exe: C:\ would be the Fluent Bit folder), the
#   install refuses before it changes anything. A setup program that fails (K4) leaves its entry locked and the folder to
#   the uninstall to keep; one a 0.9.1 package ran as it came (K5) is named in the install's warning and kept by the
#   uninstall, with its uninstaller not advised; a -FluentBitExe right in a drive root (K6) is used with a warning. An entry
#   with what the Uninstall key passes down (K7: made with Administrators as the default owner) is no reason to warn; one
#   the account can change is named with the advice to delete it by hand also when bin\fluent-bit.exe is gone or only the
#   folder was fixed (K8); the setup program is not run over it (K9), and it is not locked when it was there before the
#   setup program ran (K9b) or made by the account while it ran (K11). One whose uninstaller is gone: the install stops
#   over it, and the uninstall removes the folder the package unpacked there, naming it (K10); without the package's marker
#   file the folder is kept, an entry of an MSI never called gone (K13). One shown as Fluent Bit
#   that the account can change, wherever it points (K12). What the warning about an installed Fluent Bit that others
#   can change says to do (M: that block of install.ps1 alone).
#   A service whose deletion is refused stays, and so does what it needs (exit 1, run again later). With -OldPackage
#   (a folder with install.cmd and install.ps1 of an older release, e.g. from git show v0.9.1:agent/windows/...): a PC
#   installed by that release is removed, and taken over by this installer run on top of it.
#   powershell -File tools/ci/test_agent_lifecycle.ps1 -Zip <fluent-bit-4.0.14-win64.zip> [-OldPackage <dir>] [-Port 6999] [-Work <new folder>]
# Changes this PC while it runs (service knuh-agent, C:\Program Files\fluent-bit, C:\ProgramData\wlm-agent,
# C:\Program Files\knuh-agent, the uninstall entries knuh-agent, wlm-ci-fluent-bit and wlm-ci-fluent-bit-other in HKLM)
# and removes all of it at the end. Refuses to start when any of them is already there (a PC that has the agent or its own
# Fluent Bit), or C:\wlm-ci-fb or C:\wlm-ci-fluent-bit.exe.
# ASCII only (Windows PowerShell 5.1 reads BOM-less scripts in the ANSI code page).
param(
    [Parameter(Mandatory = $true)] [string] $Zip,
    [string] $Repo = "",   # default: the repository root (resolved below; 5.1 can leave $PSScriptRoot empty in param defaults)
    # Nothing listens there: the agent only buffers (6976 can be a dev server on a developer PC)
    [int] $Port = 6999,
    [string] $Work = (Join-Path ([System.IO.Path]::GetTempPath()) "wlm-lifecycle"),
    # Folder with install.cmd and install.ps1 of an older release (scenario O); empty: scenario O is skipped
    [string] $OldPackage = ""
)
$ErrorActionPreference = "Stop"
if (-not $Repo) {
    $here = $PSScriptRoot
    if (-not $here) { $here = Split-Path -Parent $MyInvocation.MyCommand.Definition }
    $Repo = Join-Path $here "..\.."
}
$Repo = (Resolve-Path $Repo).ProviderPath
$Zip = (Resolve-Path $Zip).ProviderPath
if ($OldPackage) { $OldPackage = (Resolve-Path $OldPackage).ProviderPath }
$FluentBitDir = "C:\Program Files\fluent-bit"
$DataDir = "C:\ProgramData\wlm-agent"
$AppDir = "C:\Program Files\knuh-agent"
$AppKey = "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\knuh-agent"
$Marker = Join-Path $FluentBitDir "installed-by-log-monitor-agent.txt"
$Other = "wlm-ci-other"
# Scenario K: the Settings > Apps entry of the stand-in setup program, and a folder no install may make (K2, K3)
$SetupKey = "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\wlm-ci-fluent-bit"
# Scenario K12: an entry shown as Fluent Bit that the account can change, pointing elsewhere
$OtherEntryKey = "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\wlm-ci-fluent-bit-other"
$NoDir = "C:\wlm-ci-fb"
# Scenario K6: a -FluentBitExe right in a drive root
$RootExe = "C:\wlm-ci-fluent-bit.exe"
# Scenario J: the default owner of this process's token - what the "System objects: Default owner for objects created by
# members of the Administrators group = Object creator" policy sets at sign-in. Programs this starts inherit it.
Add-Type -TypeDefinition @"
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
public static class WlmDefaultOwner {
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool SetTokenInformation(IntPtr token, int infoClass, IntPtr info, int length);
    // TOKEN_ADJUST_DEFAULT; TokenOwner (4) takes a TOKEN_OWNER, one pointer to the SID
    public static void Set(SecurityIdentifier sid) {
        byte[] bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        IntPtr token;
        if (!OpenProcessToken(GetCurrentProcess(), 0x0080, out token)) throw new Win32Exception(Marshal.GetLastWin32Error());
        IntPtr buffer = Marshal.AllocHGlobal(IntPtr.Size + bytes.Length);
        try {
            IntPtr sidAt = new IntPtr(buffer.ToInt64() + IntPtr.Size);
            Marshal.Copy(bytes, 0, sidAt, bytes.Length);
            Marshal.WriteIntPtr(buffer, sidAt);
            if (!SetTokenInformation(token, 4, buffer, IntPtr.Size + bytes.Length)) throw new Win32Exception(Marshal.GetLastWin32Error());
        } finally {
            Marshal.FreeHGlobal(buffer);
            CloseHandle(token);
        }
    }
}
"@

function Fail([string] $msg) { Write-Host "FAIL: $msg"; throw "lifecycle test failed: $msg" }
function Check([bool] $ok, [string] $msg) { if (-not $ok) { Fail $msg } }
function Open-Key([string] $path = $AppKey) {
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try { return $hklm.OpenSubKey($path) } finally { $hklm.Close() }
}
function Get-AppValue([string] $name) {
    $key = Open-Key
    if (-not $key) { return $null }
    try { return $key.GetValue($name) } finally { $key.Close() }
}
function Test-Service([string] $name) { return [bool](Get-Service -Name $name -ErrorAction SilentlyContinue) }
# sc.exe with a time limit (see Wait-Step): its exit code ($null when it did not finish within 60 seconds) and output
function Invoke-ScTest([string] $arguments) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = "$env:SystemRoot\System32\sc.exe"
    $psi.Arguments = $arguments
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEndAsync()
    if (-not $p.WaitForExit(60000)) { return @{ Code = $null; Out = "" } }
    [void]$out.Wait(5000)
    $text = ""
    if ($out.IsCompleted) { $text = $out.Result }
    return @{ Code = $p.ExitCode; Out = $text }
}
# Stops the agent service and waits until no program runs from the Fluent Bit folder (its files can then be changed)
function Stop-Agent([string] $name) {
    Stop-Service -Name knuh-agent -Force
    for ($i = 0; $i -lt 40; $i++) {
        $running = @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith("$FluentBitDir\", "OrdinalIgnoreCase") })
        if (-not $running.Count) { return }
        Start-Sleep -Milliseconds 500
    }
    Fail "${name}: Fluent Bit still running after the service stopped"
}
# Waits for that process only, with a time limit. Not Start-Process -Wait: in 5.1 it waits for every process the step
# started, and endpoint security software once held an sc.exe that could not be ended - the test hung for hours.
function Wait-Step($p, [string] $name) {
    if ($p.WaitForExit(600000)) { return }
    $kids = @(Get-CimInstance Win32_Process | Where-Object { $_.ParentProcessId -eq $p.Id } | ForEach-Object { "$($_.Name) $($_.ProcessId)" })
    Fail "$name did not finish within 10 minutes (still running: $($kids -join ', '))"
}
# cmd /c the way Explorer, Settings > Apps, GPO and SCCM start a .cmd: own process, output and exit code kept
function Invoke-Cmd([string] $file, [string] $arguments, [string] $name) {
    $out = Join-Path $Work "$name.out"
    $err = Join-Path $Work "$name.err"
    $p = Start-Process -FilePath $env:ComSpec -ArgumentList "/d /s /c `"`"$file`" $arguments`"" -WorkingDirectory $env:SystemRoot `
        -RedirectStandardOutput $out -RedirectStandardError $err -NoNewWindow -PassThru
    $null = $p.Handle   # keeps the exit code readable after the process ends
    Wait-Step $p $name
    $text = (Get-Content -Raw $out) + (Get-Content -Raw $err)
    Write-Host "---- $name (exit $($p.ExitCode))"
    Write-Host $text
    $r = @{ Code = $p.ExitCode; Out = ($text -replace '\s+', ' '); Bare = ($text -replace '\s', '') }
    # cmd reading a batch file that is gone: "The batch file cannot be found." / "The system cannot find the path specified."
    Check (-not (Test-Said $r "batch file cannot be found", "cannot find the path specified")) "$name printed a cmd read error"
    return $r
}
# A script run directly with powershell.exe, without switches
function Invoke-Script([string] $file, [string] $name) {
    $out = Join-Path $Work "$name.out"
    $err = Join-Path $Work "$name.err"
    $p = Start-Process -FilePath powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$file`"" -WorkingDirectory $env:SystemRoot `
        -RedirectStandardOutput $out -RedirectStandardError $err -NoNewWindow -PassThru
    $null = $p.Handle
    Wait-Step $p $name
    $text = (Get-Content -Raw $out) + (Get-Content -Raw $err)
    Write-Host "---- $name (exit $($p.ExitCode))"
    Write-Host $text
    return @{ Code = $p.ExitCode; Out = ($text -replace '\s+', ' '); Bare = ($text -replace '\s', '') }
}
# Whether the output of Invoke-Cmd has one of the phrases, looked for with all white space taken out: PowerShell 5.1 wraps
# warnings and errors at the console width also when the output is redirected, the text of an error even inside a word
# ("wit hout"), and where a line breaks depends on the path lengths (a phrase split by the break failed H6, then I1)
function Test-Said($r, [string[]] $phrases) {
    foreach ($phrase in $phrases) {
        if ($r.Bare.IndexOf(($phrase -replace '\s', ''), [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
    }
    return $false
}
function Install([string] $name) {
    $r = Invoke-Cmd (Join-Path $Pkg "install.cmd") "/quiet" $name
    Check ($r.Code -eq 0) "${name}: install.cmd /quiet exit $($r.Code)"
    Check (Test-Path -LiteralPath "$FluentBitDir\bin\fluent-bit.exe") "${name}: Fluent Bit not unpacked"
    Check (Test-Service "knuh-agent") "${name}: no service"
    return $r
}
function Assert-Gone([string] $name, [switch] $KeepData, [switch] $KeepFluentBit) {
    Check (-not (Test-Service "knuh-agent")) "${name}: service still there"
    Check (-not (Open-Key)) "${name}: Settings > Apps entry still there"
    Check (-not (Test-Path -LiteralPath $AppDir)) "${name}: $AppDir still there"
    Check ((Test-Path -LiteralPath $DataDir) -eq [bool]$KeepData) "${name}: $DataDir kept=$([bool]$KeepData) expected"
    Check ((Test-Path -LiteralPath $FluentBitDir) -eq [bool]$KeepFluentBit) "${name}: $FluentBitDir kept=$([bool]$KeepFluentBit) expected"
}
# Link-safe delete for the cleanup (scenario H leaves junctions pointing into the work folder)
function Remove-Tree([string] $path) {
    try { $attr = [System.IO.File]::GetAttributes($path) } catch { return }   # gone
    $dir = [bool]($attr -band [System.IO.FileAttributes]::Directory)
    if ($dir -and -not ($attr -band [System.IO.FileAttributes]::ReparsePoint)) {
        foreach ($child in [System.IO.Directory]::GetFileSystemEntries($path)) { Remove-Tree $child }
    }
    if ($dir) { [System.IO.Directory]::Delete($path, $false) } else {
        if (($attr -band [System.IO.FileAttributes]::ReadOnly) -and -not ($attr -band [System.IO.FileAttributes]::ReparsePoint)) { [System.IO.File]::SetAttributes($path, $attr -bxor [System.IO.FileAttributes]::ReadOnly) }
        # Security software can hold a file that was just written for some seconds
        for ($try = 1; ; $try++) {
            try { [System.IO.File]::Delete($path); return } catch { if ($try -ge 40) { throw } }
            Start-Sleep -Milliseconds 500
        }
    }
}
# As install.ps1 leaves its folders: owner Administrators, only SYSTEM and Administrators (-UsersRead: and Users, to
# read) and OWNER RIGHTS (read permissions only), nothing inherited (-Inherited: what is in such a folder, inheriting from
# it). No CREATOR OWNER entry: where the creating account owns new files (the "Object creator" owner policy) uninstall.ps1
# would keep the folder. Files too are owned by Administrators (-Agent: or SYSTEM, files the agent service wrote): under
# that policy an owning admin account could change their access from its programs without administrator rights.
function Assert-Locked([string] $path, [string] $name, [switch] $Inherited, [switch] $UsersRead, [switch] $Agent) {
    $acl = Get-Acl -LiteralPath $path
    $sid = [System.Security.Principal.SecurityIdentifier]
    $owner = $acl.GetOwner($sid).Value
    Check ($owner -eq "S-1-5-32-544" -or ($Agent -and $owner -eq "S-1-5-18")) "${name}: $path is owned by $owner, not Administrators"
    if (-not $Inherited) { Check ($acl.AreAccessRulesProtected) "${name}: $path inherits access from its parent" }
    $rules = @($acl.GetAccessRules($true, $true, $sid))
    $sids = @($rules | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
    $expect = "S-1-3-4,S-1-5-18,S-1-5-32-544"
    if ($UsersRead) { $expect = "S-1-3-4,S-1-5-18,S-1-5-32-544,S-1-5-32-545" }
    Check (($sids -join ",") -eq $expect) "${name}: $path gives access to $($sids -join ', ')"
    $change = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
    $users = @($rules | Where-Object { $_.IdentityReference.Value -eq "S-1-5-32-545" -and ([int]$_.FileSystemRights -band $change) })
    Check ($users.Count -eq 0) "${name}: users can change $path"
    # ReadPermissions and Synchronize only (.NET adds Synchronize)
    $owners = @($rules | Where-Object { $_.IdentityReference.Value -eq "S-1-3-4" -and ([int]$_.FileSystemRights -band (-bnot 0x120000)) })
    Check ($owners.Count -eq 0) "${name}: OWNER RIGHTS may do more than read the permissions of $path"
}
# The Settings > Apps entry as install.ps1 makes it: owner Administrators, its own access (the Uninstall key's CREATOR OWNER
# entry would give the account that ran the install full control under the "Object creator" owner policy - and Settings
# > Apps runs its UninstallString as administrator), Users and app packages may only read it.
function Assert-KeyLocked([string] $name, [string] $path = $AppKey) {
    $key = Open-Key $path
    Check ($null -ne $key) "${name}: no Settings > Apps entry HKLM\$path"
    try { $acl = $key.GetAccessControl() } finally { $key.Close() }
    $sid = [System.Security.Principal.SecurityIdentifier]
    $owner = $acl.GetOwner($sid).Value
    Check ($owner -eq "S-1-5-32-544") "${name}: HKLM\$path is owned by $owner, not Administrators"
    Check ($acl.AreAccessRulesProtected) "${name}: HKLM\$path inherits access from the Uninstall key"
    $rules = @($acl.GetAccessRules($true, $true, $sid))
    $sids = @($rules | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
    Check (($sids -join ",") -eq "S-1-15-2-1,S-1-5-18,S-1-5-32-544,S-1-5-32-545") "${name}: HKLM\$path gives access to $($sids -join ', ')"
    # ReadKey only (0x20019) for Users and app packages
    $writers = @($rules | Where-Object { @("S-1-5-32-545", "S-1-15-2-1") -contains $_.IdentityReference.Value -and ([int]$_.RegistryRights -band (-bnot 0x20019)) })
    Check ($writers.Count -eq 0) "${name}: users may change HKLM\$path"
}
# Uninstall output of a normal install: no warning about links or folders others can change (a file the agent deletes
# while the folder is walked once looked like a link)
function Assert-NoForeign($r, [string] $name) {
    Check (-not (Test-Said $r "Links in", "other accounts can change", "not made by the agent")) "${name}: warned about links or foreign folders"
}
function Clean-All {
    # H8 denies deleting the service: allowed again first
    if ($script:SavedSddl -and (Test-Service "knuh-agent")) { [void](Invoke-ScTest "sdset knuh-agent $script:SavedSddl") }
    foreach ($svc in @("knuh-agent", "wlm-agent", $Other)) {
        if (Test-Service $svc) {
            try { Stop-Service -Name $svc -Force } catch { }
            if ($null -eq (Invoke-ScTest "delete $svc").Code) { Write-Host "cleanup: sc.exe delete $svc did not finish" }
        }
    }
    Start-Sleep -Seconds 2
    foreach ($dir in @($AppDir, $DataDir, $FluentBitDir, $NoDir, $RootExe)) {
        try { Remove-Tree $dir } catch { Write-Host "cleanup: $dir - $($_.Exception.Message)" }
    }
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $hklm.DeleteSubKeyTree($AppKey, $false)
        $hklm.DeleteSubKeyTree($SetupKey, $false)
        $hklm.DeleteSubKeyTree($OtherEntryKey, $false)
    } finally { $hklm.Close() }
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Write-Host "Run as administrator."; exit 2 }
# The scenarios before J are about the default: what an administrator makes through UAC is owned by Administrators.
# Git Bash (Cygwin) gives the programs it starts the account itself as default owner, as does the "Object creator" policy
# with UAC off - then an install by the older package (O) is owned by the account and rightly kept by the uninstaller.
$DefaultOwner = [Security.Principal.WindowsIdentity]::GetCurrent().Owner
if ($DefaultOwner.Value -ne "S-1-5-32-544") {
    Write-Host "Note: this process makes objects owned by $DefaultOwner (started from Git Bash?): using Administrators, as an elevated window does"
    [WlmDefaultOwner]::Set((New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")))
}
$busy = @()
foreach ($svc in @("knuh-agent", "wlm-agent", $Other)) { if (Test-Service $svc) { $busy += "service $svc" } }
foreach ($dir in @($FluentBitDir, $DataDir, $AppDir, $NoDir, $RootExe)) { if (Test-Path -LiteralPath $dir) { $busy += $dir } }
foreach ($key in @($AppKey, $SetupKey, $OtherEntryKey)) { if (Open-Key $key) { $busy += "HKLM\$key" } }
if ($busy.Count) { Write-Host "Refusing to run: this PC already has $($busy -join ', ')"; exit 2 }

# The work folder is deleted when it is run again: only one this test made (its marker file), never someone else's folder
$madeMark = Join-Path $Work "made-by-test_agent_lifecycle.txt"
if (Test-Path -LiteralPath $Work) {
    if (-not (Test-Path -LiteralPath $madeMark)) { Write-Host "$Work exists and was not made by this test: give a new -Work folder"; exit 2 }
    Remove-Tree $Work
}
New-Item -ItemType Directory -Path $Work | Out-Null
Set-Content -LiteralPath $madeMark -Value "test_agent_lifecycle.ps1" -Encoding ASCII
# A package folder whose path needs quoting everywhere (spaces, parentheses, ampersand)
$Pkg = Join-Path $Work "pkg (1) & co"
New-Item -ItemType Directory -Force -Path (Join-Path $Pkg "fluent-bit") | Out-Null
Copy-Item (Join-Path $Repo "agent\windows\*") $Pkg
Copy-Item -LiteralPath $Zip (Join-Path $Pkg "fluent-bit")
@{ ServerHost = "127.0.0.1"; ServerPort = $Port; ApiKey = "ci-lifecycle"; Iis = $false; MssqlErrorlog = $false } |
    ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $Pkg "settings.json")
$template = [System.IO.File]::ReadAllText((Join-Path $Repo "agent\windows\fluent-bit.yaml"))
$version = [regex]::Match($template, '"config_version":"([0-9.]+)"').Groups[1].Value
"PowerShell $($PSVersionTable.PSVersion), package: $Pkg"

try {
    # A) Package install, then the copy that Settings > Apps runs (it removes its own folder)
    $r = Install "A-install"
    Check (Test-Path -LiteralPath $Marker) "A: marker file missing after unpacking Fluent Bit"
    for ($i = 0; $i -lt 20 -and (Get-Service knuh-agent).Status -ne "Running"; $i++) { Start-Sleep -Milliseconds 500 }
    Check ((Get-Service knuh-agent).Status -eq "Running") "A: service not running"
    Check (Test-Said $r "Cannot reach 127.0.0.1:$Port") "A: unreachable server port not reported"
    Check ((Get-AppValue "UninstallString") -eq "`"$AppDir\uninstall.cmd`"") "A: UninstallString"
    Check ((Get-AppValue "QuietUninstallString") -eq "`"$AppDir\uninstall.cmd`" /quiet") "A: QuietUninstallString"
    Check ((Get-AppValue "DisplayVersion") -eq $version) "A: DisplayVersion is not config_version $version"
    $want = [System.Text.Encoding]::UTF8.GetString([byte[]]@(0x6b, 0x6e, 0x75, 0x68, 0x20, 0xec, 0x9c, 0x88, 0xeb, 0x8f, 0x84, 0xec, 0x9a, 0xb0, 0x20, 0xeb, 0xaa, 0xa8, 0xeb, 0x8b, 0x88, 0xed, 0x84, 0xb0, 0xeb, 0xa7, 0x81))
    Check ((Get-AppValue "DisplayName") -eq $want) "A: DisplayName is not the service display name"
    Check ([int](Get-AppValue "EstimatedSize") -gt 50000) "A: EstimatedSize should include the unpacked Fluent Bit"
    foreach ($f in "uninstall.cmd", "uninstall.ps1") {
        Check ((Get-FileHash (Join-Path $AppDir $f)).Hash -eq (Get-FileHash -LiteralPath (Join-Path $Pkg $f)).Hash) "A: $AppDir\$f differs from the package"
    }
    # Users may read and run the uninstaller copy but not change it (it runs as administrator)
    $R = [System.Security.AccessControl.FileSystemRights]
    $writeBits = $R::Write -bor $R::Delete -bor $R::ChangePermissions -bor $R::TakeOwnership
    foreach ($f in @($AppDir, (Join-Path $AppDir "uninstall.ps1"), (Join-Path $AppDir "uninstall.cmd"))) {
        # SIDs straight from the ACL (names like ALL APPLICATION PACKAGES do not translate)
        $rules = (Get-Acl -LiteralPath $f).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
        $users = @($rules | Where-Object {
            $_.AccessControlType -eq "Allow" -and $_.IdentityReference.Value -in @("S-1-5-32-545", "S-1-5-11", "S-1-1-0") -and
            ($_.FileSystemRights -band $writeBits)
        })
        Check ($users.Count -eq 0) "A: users can change $f"
    }
    Assert-Locked $DataDir "A"
    Assert-Locked "$DataDir\buffer" "A"
    Assert-Locked "$DataDir\fluent-bit.yaml" "A" -Inherited
    Assert-Locked $AppDir "A" -UsersRead
    Assert-Locked "$AppDir\uninstall.cmd" "A" -Inherited -UsersRead
    Assert-Locked "$AppDir\uninstall.ps1" "A" -Inherited -UsersRead
    Assert-Locked $FluentBitDir "A" -UsersRead
    Assert-Locked "$FluentBitDir\bin" "A" -Inherited -UsersRead
    Assert-Locked "$FluentBitDir\bin\fluent-bit.exe" "A" -Inherited -UsersRead
    Assert-Locked $Marker "A" -Inherited -UsersRead
    Assert-KeyLocked "A"
    # Running the installer again on a running agent (how PCs get a new package): the agent writes and deletes files in
    # the data folder meanwhile. An administrator had added entries to the folder that do not let Users change it (read,
    # inherit-only): the reinstall leaves only SYSTEM and Administrators, also on what is in it (the new config included).
    Start-Sleep -Seconds 5
    & icacls $DataDir /grant "*S-1-5-32-545:(OI)(CI)(RX)" "*S-1-5-32-545:(OI)(CI)(IO)(M)" | Out-Null
    # The uninstaller copies are read-only (from a package on read-only media: Copy-Item keeps the attribute): made anew
    foreach ($f in "uninstall.cmd", "uninstall.ps1") {
        $copy = Join-Path $AppDir $f
        [System.IO.File]::SetAttributes($copy, [System.IO.File]::GetAttributes($copy) -bor [System.IO.FileAttributes]::ReadOnly)
    }
    $r = Install "A-reinstall-running"
    Check (-not (Test-Said $r "Not listed in Settings > Apps")) "A2: read-only uninstaller copies kept the Settings > Apps entry from being made anew"
    Assert-Locked $DataDir "A2"
    Assert-Locked "$DataDir\fluent-bit.yaml" "A2" -Inherited
    # What the agent wrote before (log, read positions): files it deletes meanwhile (journals) are skipped
    foreach ($f in @(Get-ChildItem -LiteralPath $DataDir -File)) {
        try { Assert-Locked $f.FullName "A2" -Inherited -Agent } catch { if (Test-Path -LiteralPath $f.FullName) { throw } }
    }
    Assert-KeyLocked "A2"
    $r = Invoke-Cmd "$AppDir\uninstall.cmd" "/quiet" "A-uninstall"
    # (The hint comes only when it counted the one service it removed)
    Check ($r.Code -eq 0 -and (Test-Said $r "Also delete this PC on the server's agents page")) "A: installed uninstall.cmd /quiet exit $($r.Code)"
    Assert-NoForeign $r "A"
    Assert-Gone "A"

    # B) /keepdata from the package folder keeps read positions and the buffer; a reinstall on top of it works
    Install "B-install" | Out-Null
    $r = Invoke-Cmd (Join-Path $Pkg "uninstall.cmd") "/quiet /keepdata" "B-uninstall-keepdata"
    Check ($r.Code -eq 0) "B: uninstall.cmd /quiet /keepdata exit $($r.Code)"
    Assert-NoForeign $r "B"
    Assert-Gone "B" -KeepData
    Check (Test-Path -LiteralPath "$DataDir\fluent-bit.yaml") "B: kept data lacks the config"
    Install "B-reinstall" | Out-Null
    $r = Invoke-Cmd (Join-Path $Pkg "uninstall.cmd") "/quiet" "B-uninstall"
    Check ($r.Code -eq 0) "B: uninstall exit $($r.Code)"
    Assert-NoForeign $r "B2"
    Assert-Gone "B2"

    # C) An install from an older package: no marker, no Settings > Apps entry, no uninstaller copy
    Install "C-install" | Out-Null
    Remove-Item -LiteralPath $Marker, $AppDir -Recurse -Force
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try { $hklm.DeleteSubKeyTree($AppKey) } finally { $hklm.Close() }
    $r = Invoke-Cmd (Join-Path $Pkg "uninstall.cmd") "/quiet" "C-uninstall-old"
    Check ($r.Code -eq 0 -and (Test-Said $r "older agent package")) "C: older install not recognised"
    Assert-Gone "C"

    # O) A PC installed by the real older installer (-OldPackage: its install.cmd and install.ps1, e.g. 0.9.1, which made
    #    the data folder its own way and no marker, entry or uninstaller copy). The new uninstaller removes all of it, and
    #    the new installer run on top of it (how such PCs get listed in Settings > Apps) uses it without complaint.
    if ($OldPackage) {
        $old = Join-Path $Work "old pkg (0.9) & co"
        Copy-Item -LiteralPath $Pkg -Destination $old -Recurse
        foreach ($f in "install.cmd", "install.ps1") { Copy-Item -LiteralPath (Join-Path $OldPackage $f) -Destination (Join-Path $old $f) -Force }
        Remove-Item -LiteralPath (Join-Path $old "uninstall.cmd"), (Join-Path $old "uninstall.ps1")
        $r = Invoke-Cmd (Join-Path $old "install.cmd") "/quiet" "O-old-install"
        Check ($r.Code -eq 0 -and (Test-Service "knuh-agent") -and (Test-Path -LiteralPath $DataDir)) "O: older package did not install (exit $($r.Code))"
        Check (-not (Open-Key) -and -not (Test-Path -LiteralPath $Marker) -and -not (Test-Path -LiteralPath $AppDir)) "O: -OldPackage is not an older package (it left a marker, entry or uninstaller copy)"
        $r = Invoke-Cmd (Join-Path $Pkg "uninstall.cmd") "/quiet" "O-uninstall-old"
        Check ($r.Code -eq 0 -and (Test-Said $r "older agent package")) "O: install by the older package not removed (exit $($r.Code))"
        Assert-NoForeign $r "O"
        Assert-Gone "O"
        $r = Invoke-Cmd (Join-Path $old "install.cmd") "/quiet" "O-old-install-again"
        Check ($r.Code -eq 0) "O: older package install exit $($r.Code)"
        # Run without switches (what the 0.9.1 guide said): the service is all there is to remove, and it goes
        $r = Invoke-Script (Join-Path $Pkg "uninstall.ps1") "O-uninstall-service-only"
        Check ($r.Code -eq 0 -and -not (Test-Service "knuh-agent")) "O: uninstall.ps1 without switches left the service (exit $($r.Code))"
        Check ((Test-Said $r "Also delete this PC on the server's agents page") -and -not (Test-Said $r "Nothing to remove")) "O: uninstall.ps1 without switches did not count the service"
        Check ((Test-Path -LiteralPath $DataDir) -and (Test-Path -LiteralPath "$FluentBitDir\bin\fluent-bit.exe")) "O: uninstall.ps1 without switches removed more than the service"
        $r = Install "O-new-over-old"
        Check (-not (Test-Said $r "Not using", "Not unpacking", "other accounts can change")) "O: the new installer complained about what the older one made"
        Check ((Get-AppValue "UninstallString") -eq "`"$AppDir\uninstall.cmd`"") "O: new install over the older one not listed in Settings > Apps"
        Assert-Locked $DataDir "O2"
        $r = Invoke-Cmd "$AppDir\uninstall.cmd" "/quiet" "O-uninstall"
        Check ($r.Code -eq 0) "O: uninstall after the new install exit $($r.Code)"
        Assert-NoForeign $r "O2"
        Assert-Gone "O2"
    }

    # D) Another service runs the same Fluent Bit: everything else goes, Fluent Bit stays
    Install "D-install" | Out-Null
    New-Service -Name $Other -BinaryPathName "`"$FluentBitDir\bin\fluent-bit.exe`" -c `"C:\wlm-ci-other.yaml`"" -StartupType Manual | Out-Null
    $r = Invoke-Cmd (Join-Path $Pkg "uninstall.cmd") "/quiet" "D-uninstall-shared"
    Check ($r.Code -eq 0 -and (Test-Said $r "service '$Other'")) "D: other user of Fluent Bit not reported"
    Assert-Gone "D" -KeepFluentBit
    $sc = Invoke-ScTest "delete $Other"
    Check ($sc.Code -eq 0) "D: sc.exe delete $Other exit $($sc.Code)"
    Remove-Item -LiteralPath $FluentBitDir -Recurse -Force

    # E) Fluent Bit with its own uninstaller (setup program) and no marker: kept
    Install "E-install" | Out-Null
    Remove-Item -LiteralPath $Marker
    Set-Content -LiteralPath (Join-Path $FluentBitDir "Uninstall.exe") -Value "x"
    $r = Invoke-Cmd (Join-Path $Pkg "uninstall.cmd") "/quiet" "E-uninstall-own-setup"
    Check ($r.Code -eq 0 -and (Test-Said $r "its own setup program")) "E: own setup not reported"
    Assert-NoForeign $r "E"
    Assert-Gone "E" -KeepFluentBit
    Remove-Item -LiteralPath $FluentBitDir -Recurse -Force

    # I) A Fluent Bit folder that is there before the install
    # I1) not made by the package (an administrator made it, or what an older Fluent Bit left), only administrators can
    #     change it: not unpacked into (what is in it is not ours), nothing changed
    New-Item -ItemType Directory -Path $FluentBitDir | Out-Null
    Set-Content -LiteralPath (Join-Path $FluentBitDir "keep.txt") -Value "keep"
    $r = Invoke-Cmd (Join-Path $Pkg "install.cmd") "/quiet" "I1-install-existing-folder"
    Check ($r.Code -eq 1 -and (Test-Said $r "without the marker file of this agent package (unpacked by a 0.9.1 or older package")) "I1: install must refuse a Fluent Bit folder it did not make (exit $($r.Code))"
    Check ((Test-Path -LiteralPath (Join-Path $FluentBitDir "keep.txt")) -and -not (Test-Path -LiteralPath "$FluentBitDir\bin") -and -not (Test-Path -LiteralPath $Marker)) "I1: install changed the existing folder"
    Check (-not (Test-Service "knuh-agent") -and -not (Test-Path -LiteralPath $DataDir)) "I1: install changed the PC before refusing"
    Remove-Tree $FluentBitDir
    # I2) made by the package, fluent-bit.exe taken away (security software): unpacked again
    Install "I2-install" | Out-Null
    Stop-Agent "I2"
    Remove-Item -LiteralPath "$FluentBitDir\bin\fluent-bit.exe" -Force
    $r = Install "I2-reinstall-no-exe"
    Check (Test-Said $r "Installing Fluent Bit from") "I2: Fluent Bit not unpacked again"
    # I3) an unpack that broke off (only the marker file is left), and an administrator added an entry that applies only
    #     to what is created in it (inherit-only, Users may modify): the folder's access is set again before unpacking,
    #     so the new fluent-bit.exe is not open to Users
    Stop-Agent "I3"
    Get-ChildItem -LiteralPath $FluentBitDir | Where-Object { $_.FullName -ne $Marker } | Remove-Item -Recurse -Force
    & icacls $FluentBitDir /grant "*S-1-5-32-545:(OI)(CI)(IO)(M)" | Out-Null
    $r = Install "I3-reinstall-broken-off"
    Assert-Locked $FluentBitDir "I3" -UsersRead
    Assert-Locked "$FluentBitDir\bin" "I3" -Inherited -UsersRead
    Assert-Locked "$FluentBitDir\bin\fluent-bit.exe" "I3" -Inherited -UsersRead
    Assert-Locked $Marker "I3" -Inherited -UsersRead
    Check (-not (Test-Path -LiteralPath "$FluentBitDir\wlm-unpack")) "I3: the unpack folder in $FluentBitDir was left"
    # I4) an unpack that broke off where the "Object creator" owner policy is set: what it copied is owned by the account
    #     that ran it, whose programs without administrator rights could change it. Refused with what to do (delete the
    #     folder, run again), not "use another -FluentBitExe"; after that the install works again.
    Stop-Agent "I4"
    Get-ChildItem -LiteralPath $FluentBitDir | Where-Object { $_.FullName -ne $Marker } | Remove-Item -Recurse -Force
    New-Item -ItemType Directory -Path "$FluentBitDir\bin" | Out-Null
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    & icacls "$FluentBitDir\bin" /setowner "*$me" /C /Q | Out-Null
    $r = Invoke-Cmd (Join-Path $Pkg "install.cmd") "/quiet" "I4-reinstall-broken-off-owned"
    Check ($r.Code -eq 1 -and (Test-Said $r "An earlier unpack or install into it broke off") -and -not (Test-Said $r "Use the default -FluentBitExe")) "I4: a broken-off unpack owned by the account must be refused with what to do (exit $($r.Code))"
    Remove-Tree $FluentBitDir
    Install "I4-reinstall" | Out-Null
    # I5) a folder made by another account between the first check and its use, marker file included (a -FluentBitExe
    #     right under a drive root, C:\x\bin\fluent-bit.exe: users can create that folder): refused before its access is
    #     set anew, which would make it look made by the package. Only the unpack block of install.ps1 runs here, taken
    #     out of it with its helper functions, on a folder under -Work that appears right after the first check.
    & {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Repo "agent\windows\install.ps1"), [ref]$null, [ref]$null)
        $unpack = $null
        # Every function of install.ps1 (definitions only: nothing runs), so that a helper the block starts to call is
        # there too; the two below are replaced afterwards
        foreach ($a in $ast.EndBlock.Statements) {
            if ($a -is [System.Management.Automation.Language.FunctionDefinitionAst]) {
                . ([scriptblock]::Create($a.Extent.Text.Replace("function Get-FluentBitProblems(", "function Get-FluentBitProblemsOnce(")))
            } elseif ($a -is [System.Management.Automation.Language.AssignmentStatementAst] -and @('$TrustedSids', '$ChangeRights', '$FluentBitMarker', '$SystemFolders', '$MarkerDone', '$MarkerSetup', '$UninstallKey', '$KeyChangeRights') -contains $a.Left.Extent.Text) {
                . ([scriptblock]::Create($a.Extent.Text))
            } elseif ($a -is [System.Management.Automation.Language.IfStatementAst] -and $a.Clauses[0].Item1.Extent.Text -eq '-not $RenderOnly -and (-not $haveExe -or $brokeOff)') {
                $unpack = [scriptblock]::Create($a.Extent.Text)
            }
        }
        Check ($unpack -and (Get-Command Get-FluentBitProblemsOnce -ErrorAction SilentlyContinue)) "I5: the unpack block of install.ps1 was not found"
        $RenderOnly = ""
        $Here = $Pkg
        $FluentBitDir = Join-Path $Work "I5-fluent-bit"
        $FluentBitExe = "$FluentBitDir\bin\fluent-bit.exe"
        $DefaultDir = $false
        $haveExe = $false
        $brokeOff = $false
        $zip = Get-ChildItem -LiteralPath (Join-Path $Pkg "fluent-bit") -Filter "fluent-bit-*-win64.zip" | Select-Object -Last 1
        $exe = $null
        $user = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $race = @{ Pending = $true }
        # The folders above -Work belong to the account running this: not what is tested here
        function Get-Parents([string] $path) { return @() }
        function Get-FluentBitProblems([switch] $Made) {
            $found = Get-FluentBitProblemsOnce -Made:$Made
            if (-not $Made -and $race.Pending) {
                $race.Pending = $false
                New-Item -ItemType Directory -Path $FluentBitDir | Out-Null
                Set-Content -LiteralPath (Join-Path $FluentBitDir $FluentBitMarker) -Value "planted"
                & icacls $FluentBitDir /setowner "*$user" /C /Q | Out-Null
            }
            return , $found
        }
        $err = ""
        try { . $unpack } catch { $err = [string]$_ }
        Check ($err -match "Not unpacking Fluent Bit to .*I5-fluent-bit: .*owned by") "I5: a folder made in between must be refused before it is taken over: '$err'"
        $owner = (Get-Acl -LiteralPath $FluentBitDir).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        Check ($owner -eq $user -and -not (Test-Path -LiteralPath "$FluentBitDir\bin")) "I5: the folder made in between was taken over or unpacked into (owner $owner)"
    }
    # I6) an unpack that broke off after fluent-bit.exe was copied (the marker file does not say done, the unpack folder is
    #     left): unpacked again, not used as it is. Where what it copied is owned by the account (the "Object creator"
    #     owner policy), refused with what to do, as in I4.
    Stop-Agent "I6"
    Set-Content -LiteralPath $Marker -Value "Fluent Bit is being unpacked here (I6)" -Encoding ASCII
    New-Item -ItemType Directory -Force -Path "$FluentBitDir\wlm-unpack\left" | Out-Null
    $r = Install "I6-reinstall-broken-off-after-exe"
    Check (Test-Said $r "Installing Fluent Bit from") "I6: an unpack that broke off after fluent-bit.exe was copied was not done again"
    Check (-not (Test-Path -LiteralPath "$FluentBitDir\wlm-unpack")) "I6: the unpack folder in $FluentBitDir was left"
    Check ([System.IO.File]::ReadAllText($Marker).StartsWith("Fluent Bit unpacked here by the Log Monitor agent package")) "I6: the marker file does not say done"
    Assert-Locked "$FluentBitDir\bin\fluent-bit.exe" "I6" -Inherited -UsersRead
    Stop-Agent "I6b"
    Set-Content -LiteralPath $Marker -Value "Fluent Bit is being unpacked here (I6b)" -Encoding ASCII
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    & icacls "$FluentBitDir\bin" /setowner "*$me" /C /Q | Out-Null
    $r = Invoke-Cmd (Join-Path $Pkg "install.cmd") "/quiet" "I6-reinstall-broken-off-after-exe-owned"
    Check ($r.Code -eq 1 -and (Test-Said $r "broke off, or it was changed since: delete the folder $FluentBitDir")) "I6: a broken-off unpack owned by the account must be refused with what to do (exit $($r.Code))"
    Remove-Tree $FluentBitDir
    Install "I6-reinstall" | Out-Null
    # M) What the warning about an installed Fluent Bit that others can change says to do: only that block of install.ps1
    #    runs, with the problems given here (nothing above C:\Program Files\fluent-bit is changed for this). Installing
    #    again is advised only where it helps: not for a folder above it (the install refuses that too), nor without a
    #    Fluent Bit in the package.
    & {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Repo "agent\windows\install.ps1"), [ref]$null, [ref]$null)
        $block = $null
        foreach ($a in $ast.EndBlock.Statements) {
            if ($a -is [System.Management.Automation.Language.IfStatementAst] -and $a.Clauses[0].Item1.Extent.Text -eq '$haveExe -and -not $brokeOff') {
                $block = [scriptblock]::Create($a.Extent.Text)
            }
        }
        Check ([bool]$block) "M: the block of install.ps1 that checks an installed Fluent Bit was not found"
        $haveExe = $true
        $brokeOff = $false
        $exe = $null
        function Test-SystemFolder([string] $dir) { return $false }
        function Get-ChangeProblem([string] $path) { return "" }
        # No Settings > Apps entries for it here (K5 has a real one others can change)
        function Get-SetupEntries([string] $dir) { return , (New-Object System.Collections.ArrayList) }
        $UninstallKey = "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
        $cases = @(
            @{ Name = "above"; Dir = "C:\Program Files\fluent-bit"; Found = "C:\Program Files can be changed by BUILTIN\Users"; Zip = "zip"
               Say = "Only administrators may change C:\Program Files"; Not = "uninstall.cmd" },
            @{ Name = "in it"; Dir = "C:\Program Files\fluent-bit"; Found = "C:\Program Files\fluent-bit\bin owned by X"; Zip = "zip"
               Say = "remove the agent with uninstall.cmd of this package"; Not = "Only administrators" },
            @{ Name = "no Fluent Bit in the package"; Dir = "C:\Program Files\fluent-bit"; Found = "C:\Program Files\fluent-bit owned by X"; Zip = $null
               Say = "Fix the owner and permissions."; Not = "uninstall.cmd" },
            @{ Name = "elsewhere"; Dir = "D:\tools\fluent-bit"; Found = "D:\tools can be changed by BUILTIN\Users"; Zip = "zip"
               Say = "use the Fluent Bit of the package (default -FluentBitExe)"; Not = "uninstall.cmd" }
        )
        foreach ($case in $cases) {
            function Get-FluentBitProblems { $list = New-Object System.Collections.ArrayList; [void]$list.Add($case.Found); return , $list }
            $FluentBitDir = $case.Dir
            $FluentBitExe = "$FluentBitDir\bin\fluent-bit.exe"
            $DefaultDir = $FluentBitDir -eq "C:\Program Files\fluent-bit"
            $zip = $case.Zip
            $said = (. $block 3>&1 | ForEach-Object { "$_" }) -join " "
            Check ($said.Contains("other accounts can change it") -and $said.Contains($case.Say) -and -not $said.Contains($case.Not)) "M ($($case.Name)): '$said'"
        }
    }
    $r = Invoke-Cmd "$AppDir\uninstall.cmd" "/quiet" "I-uninstall"
    Check ($r.Code -eq 0) "I: uninstall exit $($r.Code)"
    Assert-NoForeign $r "I"
    Assert-Gone "I"

    # J) The "Object creator" owner policy: what an administrator makes is owned by that account, whose programs without
    #    administrator rights may then change its access (owner rights), and the Uninstall key's CREATOR OWNER entry gives
    #    it full control of a new entry. With the install run that way, nothing of the agent may be owned by the account.
    $sidType = [System.Security.Principal.SecurityIdentifier]
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
    [WlmDefaultOwner]::Set($me)
    try {
        $probe = Join-Path $Work "J-probe.txt"
        [System.IO.File]::WriteAllText($probe, "probe")
        Check ((Get-Acl -LiteralPath $probe).GetOwner($sidType).Value -eq $me.Value) "J: the default owner of this process was not changed"
        Install "J-install" | Out-Null
    } finally {
        [WlmDefaultOwner]::Set((New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")))
    }
    $owned = @()
    foreach ($dir in @($FluentBitDir, $DataDir, $AppDir)) {
        # (the agent service deletes files meanwhile)
        foreach ($path in @(@($dir) + @(Get-ChildItem -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }))) {
            $owner = ""
            try { $owner = (Get-Acl -LiteralPath $path).GetOwner($sidType).Value } catch { if (Test-Path -LiteralPath $path) { throw } }
            if ($owner -eq $me.Value) { $owned += $path }
        }
    }
    Check ($owned.Count -eq 0) "J: owned by the account that ran the install: $($owned -join ', ')"
    Assert-Locked $FluentBitDir "J" -UsersRead
    Assert-Locked "$FluentBitDir\bin" "J" -Inherited -UsersRead
    Assert-Locked "$FluentBitDir\bin\fluent-bit.exe" "J" -Inherited -UsersRead
    Assert-Locked "$DataDir\fluent-bit.yaml" "J" -Inherited
    Assert-Locked "$AppDir\uninstall.ps1" "J" -Inherited -UsersRead
    Assert-KeyLocked "J"
    $r = Invoke-Cmd "$AppDir\uninstall.cmd" "/quiet" "J-uninstall"
    Check ($r.Code -eq 0) "J: uninstall exit $($r.Code)"
    Assert-NoForeign $r "J"
    Assert-Gone "J"

    # K) A package with only the setup program of Fluent Bit (fluent-bit-<version>-win64.exe, no zip). A stand-in for it,
    #    built here, does what such a setup program does with /S: puts Fluent Bit from -Zip in C:\Program Files\fluent-bit
    #    with the access it inherits there, and its own Uninstall.exe and Settings > Apps entry. Run under the "Object
    #    creator" owner policy as in J: nothing it made may be owned by the account or changeable by it, the entry included.
    #    Installing again uses it without a warning; the uninstall keeps it (it has its own uninstaller).
    $PkgSetup = Join-Path $Work "pkg setup"
    Copy-Item -LiteralPath $Pkg -Destination $PkgSetup -Recurse
    Remove-Item -LiteralPath (Join-Path $PkgSetup "fluent-bit\$(Split-Path -Leaf $Zip)")
    $setupFrom = Join-Path $Work "K-fluent-bit"
    Expand-Archive -LiteralPath $Zip -DestinationPath $setupFrom
    $inner = Get-ChildItem -LiteralPath $setupFrom -Directory | Select-Object -First 1
    if ($inner -and (Test-Path -LiteralPath (Join-Path $inner.FullName "bin"))) { $setupFrom = $inner.FullName }
    $setupName = "fluent-bit-9.9.9-win64.exe"
    Add-Type -OutputType ConsoleApplication -OutputAssembly (Join-Path $PkgSetup "fluent-bit\$setupName") -TypeDefinition @"
using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;
public static class WlmSetupStandIn {
    // Scenario K11: its entry made with another owner, as one another account made first for it to write into
    static RegistryKey CreateOwned(RegistryKey hklm, string path, string owner) {
        RegistrySecurity sec = new RegistrySecurity();
        SecurityIdentifier sid = new SecurityIdentifier(owner);
        sec.SetOwner(sid);
        sec.AddAccessRule(new RegistryAccessRule(sid, RegistryRights.FullControl, InheritanceFlags.ContainerInherit, PropagationFlags.None, AccessControlType.Allow));
        sec.AddAccessRule(new RegistryAccessRule(new SecurityIdentifier("S-1-5-32-544"), RegistryRights.FullControl, InheritanceFlags.ContainerInherit, PropagationFlags.None, AccessControlType.Allow));
        return hklm.CreateSubKey(path, RegistryKeyPermissionCheck.ReadWriteSubTree, sec);
    }
    static void CopyTree(string from, string to) {
        Directory.CreateDirectory(to);
        foreach (string f in Directory.GetFiles(from)) File.Copy(f, Path.Combine(to, Path.GetFileName(f)), true);
        foreach (string d in Directory.GetDirectories(from)) CopyTree(d, Path.Combine(to, Path.GetFileName(d)));
    }
    public static int Main(string[] args) {
        if (args.Length != 1 || args[0] != "/S") return 3;
        string to = @"$FluentBitDir";
        CopyTree(Environment.GetEnvironmentVariable("WLM_CI_SETUP_FROM"), to);
        File.Copy(System.Reflection.Assembly.GetExecutingAssembly().Location, Path.Combine(to, "Uninstall.exe"), true);
        string entryOwner = Environment.GetEnvironmentVariable("WLM_CI_SETUP_ENTRY_OWNER");
        using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
        using (RegistryKey key = String.IsNullOrEmpty(entryOwner) ? hklm.CreateSubKey(@"$SetupKey") : CreateOwned(hklm, @"$SetupKey", entryOwner)) {
            key.SetValue("DisplayName", "wlm-ci stand-in of the Fluent Bit setup program");
            key.SetValue("UninstallString", "\"" + Path.Combine(to, "Uninstall.exe") + "\"");
            // The default owner it ran with: what it made is owned by that (install.ps1 sets Administrators meanwhile)
            key.SetValue("WlmCiOwner", System.Security.Principal.WindowsIdentity.GetCurrent().Owner.Value);
        }
        // Scenario K4: a setup program that fails after it made its files and entry
        string exit = Environment.GetEnvironmentVariable("WLM_CI_SETUP_EXIT");
        return String.IsNullOrEmpty(exit) ? 0 : Int32.Parse(exit);
    }
}
"@
    $env:WLM_CI_SETUP_FROM = $setupFrom
    [WlmDefaultOwner]::Set($me)
    try {
        $r = Invoke-Cmd (Join-Path $PkgSetup "install.cmd") "/quiet" "K-install-setup-program"
    } finally {
        [WlmDefaultOwner]::Set((New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")))
    }
    Check ($r.Code -eq 0 -and (Test-Said $r "Installing Fluent Bit with $setupName")) "K: install with the setup program exit $($r.Code)"
    Check ((Test-Path -LiteralPath "$FluentBitDir\bin\fluent-bit.exe") -and (Test-Path -LiteralPath "$FluentBitDir\Uninstall.exe") -and (Test-Service "knuh-agent")) "K: Fluent Bit or the agent service missing"
    Check (-not (Test-Path -LiteralPath $Marker)) "K: the marker file was left (Fluent Bit of a setup program is removed by its own uninstaller)"
    $owned = @()
    foreach ($path in @(@($FluentBitDir) + @(Get-ChildItem -LiteralPath $FluentBitDir -Recurse -Force | ForEach-Object { $_.FullName }))) {
        if ((Get-Acl -LiteralPath $path).GetOwner($sidType).Value -eq $me.Value) { $owned += $path }
    }
    Check ($owned.Count -eq 0) "K: owned by the account that ran the install: $($owned -join ', ')"
    $key = Open-Key $SetupKey
    try { $setupOwner = [string]$key.GetValue("WlmCiOwner", "") } finally { $key.Close() }
    Check ($setupOwner -eq "S-1-5-32-544") "K: the setup program ran with $setupOwner as the default owner, not Administrators"
    Assert-Locked $FluentBitDir "K" -UsersRead
    Assert-Locked "$FluentBitDir\bin" "K" -Inherited -UsersRead
    Assert-Locked "$FluentBitDir\bin\fluent-bit.exe" "K" -Inherited -UsersRead
    Assert-Locked "$FluentBitDir\Uninstall.exe" "K" -Inherited -UsersRead
    Assert-KeyLocked "K" $SetupKey
    $r = Invoke-Cmd (Join-Path $PkgSetup "install.cmd") "/quiet" "K-reinstall"
    Check ($r.Code -eq 0 -and -not (Test-Said $r "Installing Fluent Bit", "other accounts can change")) "K: a reinstall must use it as it is, without a warning (exit $($r.Code))"
    $r = Invoke-Cmd "$AppDir\uninstall.cmd" "/quiet" "K-uninstall"
    Check ($r.Code -eq 0 -and (Test-Said $r "its own setup program")) "K: the uninstall must keep Fluent Bit of its own setup program (exit $($r.Code))"
    Assert-NoForeign $r "K"
    Assert-Gone "K" -KeepFluentBit
    Remove-Tree $FluentBitDir
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try { $hklm.DeleteSubKeyTree($SetupKey) } finally { $hklm.Close() }
    # K2) that package with -FluentBitExe elsewhere: the setup program would not install there - refused before anything
    #     changes. K3) a -FluentBitExe without its bin folder (C:\wlm-ci-fb\fluent-bit.exe would make C:\ the folder of Fluent
    #     Bit): refused before anything changes, without the advice to delete that folder.
    $ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $r = Invoke-Cmd $ps "-NoProfile -ExecutionPolicy Bypass -File `"$PkgSetup\install.ps1`" -FluentBitExe `"$NoDir\bin\fluent-bit.exe`"" "K2-setup-program-elsewhere"
    Check ($r.Code -eq 1 -and (Test-Said $r "the package has only the setup program of Fluent Bit")) "K2: must refuse the setup program for another folder (exit $($r.Code))"
    Check (-not (Test-Path -LiteralPath $NoDir) -and -not (Test-Path -LiteralPath $FluentBitDir) -and -not (Test-Service "knuh-agent") -and -not (Test-Path -LiteralPath $DataDir)) "K2: the install changed the PC before refusing"
    $r = Invoke-Cmd $ps "-NoProfile -ExecutionPolicy Bypass -File `"$Pkg\install.ps1`" -FluentBitExe `"$NoDir\fluent-bit.exe`"" "K3-no-bin-folder"
    Check ($r.Code -eq 1 -and (Test-Said $r "a drive root or a folder of Windows itself") -and -not (Test-Said $r "delete it")) "K3: must refuse C:\ as the folder of Fluent Bit, without the advice to delete it (exit $($r.Code))"
    Check (-not (Test-Path -LiteralPath $NoDir) -and -not (Test-Path -LiteralPath "C:\bin\fluent-bit.exe") -and -not (Test-Service "knuh-agent") -and -not (Test-Path -LiteralPath $DataDir)) "K3: the install changed the PC before refusing"
    $admins = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")
    # K4) The setup program fails after it made its files and entry: the install stops (exit 1), its entry locked all the
    #     same and the marker file saying an install broke off; the uninstall keeps that folder (removing it would leave
    #     the entry behind) and says so; installing again runs the setup program again and finishes.
    $env:WLM_CI_SETUP_EXIT = "2"
    [WlmDefaultOwner]::Set($me)
    try {
        $r = Invoke-Cmd (Join-Path $PkgSetup "install.cmd") "/quiet" "K4-setup-program-fails"
    } finally {
        [WlmDefaultOwner]::Set($admins)
        Remove-Item Env:\WLM_CI_SETUP_EXIT
    }
    Check ($r.Code -eq 1 -and (Test-Said $r "ended with exit code 2")) "K4: a setup program that fails must stop the install (exit $($r.Code))"
    Assert-KeyLocked "K4" $SetupKey
    Check ((Test-Path -LiteralPath $Marker) -and -not (Test-Service "knuh-agent")) "K4: the marker file must stay (an install that broke off), and no service"
    $r = Invoke-Cmd (Join-Path $PkgSetup "uninstall.cmd") "/quiet" "K4-uninstall"
    Check ($r.Code -eq 0 -and (Test-Said $r "which broke off") -and (Test-Path -LiteralPath "$FluentBitDir\Uninstall.exe")) "K4: the uninstall must keep what the setup program made, and say why (exit $($r.Code))"
    [WlmDefaultOwner]::Set($me)
    try {
        $r = Invoke-Cmd (Join-Path $PkgSetup "install.cmd") "/quiet" "K4-install-again"
    } finally {
        [WlmDefaultOwner]::Set($admins)
    }
    Check ($r.Code -eq 0 -and (Test-Said $r "Installing Fluent Bit with $setupName") -and -not (Test-Path -LiteralPath $Marker)) "K4: installing again must finish (exit $($r.Code))"
    Assert-KeyLocked "K4" $SetupKey
    Assert-Locked "$FluentBitDir\Uninstall.exe" "K4" -Inherited -UsersRead
    $r = Invoke-Cmd "$AppDir\uninstall.cmd" "/quiet" "K4-uninstall-after"
    Check ($r.Code -eq 0 -and (Test-Said $r "remove it with its uninstaller, $FluentBitDir\Uninstall.exe, if no longer needed")) "K4: uninstall exit $($r.Code)"
    Assert-Gone "K4" -KeepFluentBit
    Remove-Tree $FluentBitDir
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try { $hklm.DeleteSubKeyTree($SetupKey) } finally { $hklm.Close() }
    # K5) Fluent Bit a 0.9.1 package installed with the setup program, which it ran as it came, under the "Object creator"
    #     policy (the stand-in run directly with the account as the default owner): its folder, its uninstaller and its
    #     Settings > Apps entry are the account's, and Settings > Apps runs that entry as administrator. Installing this
    #     package over it warns, naming the entry, and does not advise its uninstaller; the uninstall keeps it and says to
    #     delete it by hand.
    [WlmDefaultOwner]::Set($me)
    try {
        $p = Start-Process -FilePath (Join-Path $PkgSetup "fluent-bit\$setupName") -ArgumentList "/S" -NoNewWindow -PassThru
        $null = $p.Handle
        Wait-Step $p "K5 setup program"
    } finally {
        [WlmDefaultOwner]::Set($admins)
    }
    Check ($p.ExitCode -eq 0 -and (Test-Path -LiteralPath "$FluentBitDir\bin\fluent-bit.exe")) "K5: the stand-in did not install (exit $($p.ExitCode))"
    $r = Invoke-Cmd (Join-Path $Pkg "install.cmd") "/quiet" "K5-install-over-an-old-setup"
    Check ($r.Code -eq 0 -and (Test-Said $r "its entry 'wlm-ci-fluent-bit' in Settings > Apps owned by")) "K5: the install must name the entry others can change (exit $($r.Code))"
    Check ((Test-Said $r "not with the uninstaller of Fluent Bit") -and -not (Test-Said $r "Installing Fluent Bit")) "K5: the install must not advise that uninstaller, nor unpack over it"
    $r = Invoke-Cmd "$AppDir\uninstall.cmd" "/quiet" "K5-uninstall"
    Check ($r.Code -eq 0 -and (Test-Said $r "not with its uninstaller")) "K5: the uninstall must keep it, to be deleted by hand (exit $($r.Code))"
    Assert-Gone "K5" -KeepFluentBit
    Remove-Tree $FluentBitDir
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try { $hklm.DeleteSubKeyTree($SetupKey) } finally { $hklm.Close() }
    # K6) -FluentBitExe right in a drive root (the folder of Fluent Bit is then empty): the install warns about it (users
    #     may change it here) and goes through; the uninstall leaves that file.
    Copy-Item -LiteralPath (Join-Path $setupFrom "bin\fluent-bit.exe") -Destination $RootExe
    & icacls $RootExe /grant "*S-1-5-32-545:M" /C /Q | Out-Null
    $r = Invoke-Cmd $ps "-NoProfile -ExecutionPolicy Bypass -File `"$Pkg\install.ps1`" -FluentBitExe `"$RootExe`"" "K6-exe-in-a-drive-root"
    Check ($r.Code -eq 0 -and (Test-Said $r "The agent service runs $RootExe as SYSTEM, but other accounts can change it")) "K6: install exit $($r.Code), or no warning"
    Check (-not (Test-Path -LiteralPath $FluentBitDir)) "K6: the install must not unpack Fluent Bit"
    # (The first version failed on the empty folder name in its size step: only the entry went missing, with a warning)
    Check ((Get-AppValue "UninstallString") -eq "`"$AppDir\uninstall.cmd`"" -and -not (Test-Said $r "Not listed in Settings > Apps")) "K6: not listed in Settings > Apps"
    $r = Invoke-Cmd "$AppDir\uninstall.cmd" "/quiet" "K6-uninstall"
    Check ($r.Code -eq 0 -and (Test-Path -LiteralPath $RootExe)) "K6: the uninstall must leave $RootExe (exit $($r.Code))"
    Assert-Gone "K6"
    Remove-Tree $RootExe

    # The stand-in setup program run directly, with $owner as the default owner of what it makes
    function Invoke-StandIn([string] $name, $owner) {
        [WlmDefaultOwner]::Set($owner)
        try {
            $p = Start-Process -FilePath (Join-Path $PkgSetup "fluent-bit\$setupName") -ArgumentList "/S" -NoNewWindow -PassThru
            $null = $p.Handle
            Wait-Step $p "$name setup program"
        } finally {
            [WlmDefaultOwner]::Set($admins)
        }
        Check ($p.ExitCode -eq 0 -and (Test-Path -LiteralPath "$FluentBitDir\bin\fluent-bit.exe")) "${name}: the stand-in did not install (exit $($p.ExitCode))"
    }
    function Remove-StandIn {
        Remove-Tree $FluentBitDir
        $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
        try { $hklm.DeleteSubKeyTree($SetupKey, $false) } finally { $hklm.Close() }
    }
    # K7) Fluent Bit its setup program installed the way an administrator's window does by default (owner Administrators):
    #     its entry keeps what the Uninstall key passes down - TERMINAL SERVER USER with write access too, a SID in no token
    #     unless Remote Desktop runs in the compatibility mode of Windows NT 4.0. Installing over it uses it without a
    #     warning; the uninstall keeps it and advises its uninstaller.
    Invoke-StandIn "K7" $admins
    $key = Open-Key $SetupKey
    try { $inherits = -not $key.GetAccessControl().AreAccessRulesProtected } finally { $key.Close() }
    Check $inherits "K7: the entry of the stand-in does not keep what the Uninstall key passes down"
    $r = Invoke-Cmd (Join-Path $Pkg "install.cmd") "/quiet" "K7-install-over-a-setup-install"
    Check ($r.Code -eq 0 -and -not (Test-Said $r "other accounts can change", "Installing Fluent Bit")) "K7: the install must use it as it is, without a warning (exit $($r.Code))"
    $r = Invoke-Cmd "$AppDir\uninstall.cmd" "/quiet" "K7-uninstall"
    Check ($r.Code -eq 0 -and (Test-Said $r "remove it with its uninstaller, $FluentBitDir\Uninstall.exe, if no longer needed")) "K7: the uninstall must keep it and advise its uninstaller (exit $($r.Code))"
    Assert-Gone "K7" -KeepFluentBit
    Remove-StandIn
    # K8) As K5, then bin\fluent-bit.exe taken away: the install stops and advises to delete the folder and its entry by
    #     hand. Then with only the folder given back to Administrators (what "Fix the owner and permissions" would do): the
    #     entry is still the account's, so still not its uninstaller - Settings > Apps runs that entry as administrator.
    Invoke-StandIn "K8" $me
    Remove-Item -LiteralPath "$FluentBitDir\bin\fluent-bit.exe"
    $r = Invoke-Cmd (Join-Path $Pkg "install.cmd") "/quiet" "K8-install-without-fluent-bit-exe"
    Check ($r.Code -eq 1 -and (Test-Said $r "Check what the folder $FluentBitDir is and delete it and its entries in Settings > Apps (wlm-ci-fluent-bit")) "K8: the install must advise to delete the folder and its entry (exit $($r.Code))"
    Check (-not (Test-Said $r "Remove Fluent Bit with its uninstaller")) "K8: the install advised the uninstaller of Fluent Bit"
    & icacls $FluentBitDir /setowner "*S-1-5-32-544" /T /C /Q | Out-Null
    & icacls $FluentBitDir /reset /T /C /Q | Out-Null
    $r = Invoke-Cmd (Join-Path $Pkg "install.cmd") "/quiet" "K8-install-with-the-folder-fixed"
    Check ($r.Code -eq 1 -and (Test-Said $r "its entry 'wlm-ci-fluent-bit' in Settings > Apps owned by")) "K8: with the folder fixed the install must name the entry (exit $($r.Code))"
    Check ((Test-Said $r "not with the uninstaller of Fluent Bit") -and -not (Test-Said $r "Remove Fluent Bit with its uninstaller")) "K8: with the folder fixed the install advised the uninstaller of Fluent Bit"
    Check (-not (Test-Service "knuh-agent") -and -not (Test-Path -LiteralPath $DataDir)) "K8: the install changed the PC before refusing"
    Remove-StandIn
    # K9) An entry for C:\Program Files\fluent-bit that the account can change was there before a package with only the
    #     setup program installs (a 0.9.1 install whose folder was deleted by hand): the setup program would write into it
    #     and may run the uninstaller it names as administrator - not run, the install stops naming it, nothing made.
    #     K9b) That entry pointed elsewhere then (not seen as one for the folder): the setup program writes into it, but it
    #     is not locked - a program of the account may have it open - and the install stops, naming it.
    function Get-StandInOwner {
        $key = Open-Key $SetupKey
        try { return @($key.GetAccessControl().GetOwner($sidType).Value, [string]$key.GetValue("WlmCiOwner", "")) } finally { $key.Close() }
    }
    foreach ($case in "K9", "K9b") {
        Invoke-StandIn $case $me
        Remove-Tree $FluentBitDir
        if ($case -eq "K9b") {
            $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
            try {
                $key = $hklm.OpenSubKey($SetupKey, $true)
                try { $key.SetValue("UninstallString", "`"$NoDir\Uninstall.exe`"") } finally { $key.Close() }
            } finally { $hklm.Close() }
        }
        [WlmDefaultOwner]::Set($me)
        try {
            $r = Invoke-Cmd (Join-Path $PkgSetup "install.cmd") "/quiet" "$case-setup-program-over-an-old-entry"
        } finally {
            [WlmDefaultOwner]::Set($admins)
        }
        $owners = Get-StandInOwner
        if ($case -eq "K9") {
            Check ($r.Code -eq 1 -and (Test-Said $r "Not running the setup program of Fluent Bit ($setupName): its entry 'wlm-ci-fluent-bit' in Settings > Apps owned by")) "K9: the install must not run the setup program over the entry (exit $($r.Code))"
            Check ($owners[1] -eq $me.Value -and -not (Test-Path -LiteralPath $FluentBitDir)) "K9: the setup program ran (it wrote $($owners[1]))"
        } else {
            Check ($r.Code -eq 1 -and (Test-Said $r "its entry 'wlm-ci-fluent-bit' in Settings > Apps owned by") -and (Test-Said $r "before the setup program ran")) "K9b: the install must stop at the entry from before (exit $($r.Code))"
            Check ($owners[1] -eq "S-1-5-32-544") "K9b: the setup program did not run (it wrote $($owners[1]))"
        }
        Check ($owners[0] -eq $me.Value) "${case}: the entry from before was locked all the same (owner $($owners[0]))"
        Check (-not (Test-Service "knuh-agent") -and -not (Test-Path -LiteralPath $DataDir)) "${case}: the install went on"
        Remove-StandIn
    }
    # K10) An entry left by an install with the setup program whose folder was deleted by hand (only administrators can
    #      change it): this package unpacks its zip there anew. With its bin\fluent-bit.exe gone, installing again stops
    #      and says to delete those entries (the folder has the marker file, nothing else to delete). The uninstall removes
    #      the folder (its uninstaller is gone, only administrators can make it again) and names the entries to delete.
    Invoke-StandIn "K10" $admins
    Remove-Tree $FluentBitDir
    $r = Invoke-Cmd (Join-Path $Pkg "install.cmd") "/quiet" "K10-install-over-an-old-entry"
    Check ($r.Code -eq 0 -and (Test-Said $r "Installing Fluent Bit from")) "K10: install exit $($r.Code)"
    Stop-Agent "K10"
    $saved = Join-Path $Work "K10-fluent-bit.exe"
    Copy-Item -LiteralPath "$FluentBitDir\bin\fluent-bit.exe" -Destination $saved
    Remove-Item -LiteralPath "$FluentBitDir\bin\fluent-bit.exe"
    $r = Invoke-Cmd (Join-Path $Pkg "install.cmd") "/quiet" "K10-install-without-fluent-bit-exe"
    Check ($r.Code -eq 1 -and (Test-Said $r "Delete those entries (wlm-ci-fluent-bit under") -and -not (Test-Said $r "Installing Fluent Bit")) "K10: the install must stop and say to delete the entries (exit $($r.Code))"
    Copy-Item -LiteralPath $saved -Destination "$FluentBitDir\bin\fluent-bit.exe"
    $r = Invoke-Cmd "$AppDir\uninstall.cmd" "/quiet" "K10-uninstall"
    Check ($r.Code -eq 0 -and (Test-Said $r "whose uninstaller is gone (wlm-ci-fluent-bit under") -and (Test-Said $r "Removed Fluent Bit: $FluentBitDir")) "K10: the uninstall must remove it and name the entry (exit $($r.Code))"
    Assert-Gone "K10"
    Remove-StandIn
    # K13) No marker file and an entry for the folder: whose it is cannot be told, so the uninstall keeps it. "nsis": the
    #      entry runs an Uninstall.exe that is gone; "msi": of an MSI (it never has one), whose entry is good - never called
    #      gone, never said to delete.
    foreach ($case in "nsis", "msi") {
        Invoke-StandIn "K13-$case" $admins
        Remove-Item -LiteralPath "$FluentBitDir\Uninstall.exe"
        if ($case -eq "msi") {
            $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
            try {
                $key = $hklm.OpenSubKey($SetupKey, $true)
                try { $key.SetValue("UninstallString", "MsiExec.exe /X{00000000-0000-0000-0000-000000000000}"); $key.SetValue("InstallLocation", "$FluentBitDir\") } finally { $key.Close() }
            } finally { $hklm.Close() }
        }
        $r = Invoke-Cmd (Join-Path $Pkg "install.cmd") "/quiet" "K13-$case-install"
        Check ($r.Code -eq 0 -and -not (Test-Said $r "Installing Fluent Bit")) "K13-${case}: the install must use it as it is (exit $($r.Code))"
        $r = Invoke-Cmd "$AppDir\uninstall.cmd" "/quiet" "K13-$case-uninstall"
        if ($case -eq "msi") { $said = (Test-Said $r "of another installer (wlm-ci-fluent-bit under") -and -not (Test-Said $r "uninstaller is gone") }
        else { $said = Test-Said $r "Settings > Apps has entries for it (wlm-ci-fluent-bit under" }
        Check ($r.Code -eq 0 -and $said) "K13-${case}: the uninstall must keep it and say why (exit $($r.Code))"
        Assert-Gone "K13-$case" -KeepFluentBit
        Remove-StandIn
    }
    # K11) An entry for the folder made while the setup program ran, by another account (the stand-in makes its entry with
    #      the account as owner - as one a program of theirs made first, for the setup program to write into): not locked,
    #      a program of theirs may have it open - the install stops, naming it.
    $env:WLM_CI_SETUP_ENTRY_OWNER = $me.Value
    try {
        $r = Invoke-Cmd (Join-Path $PkgSetup "install.cmd") "/quiet" "K11-entry-made-by-another-account"
    } finally {
        Remove-Item Env:\WLM_CI_SETUP_ENTRY_OWNER
    }
    $owners = Get-StandInOwner
    Check ($r.Code -eq 1 -and (Test-Said $r "Not using the Fluent Bit installed to ${FluentBitDir}: its entry 'wlm-ci-fluent-bit' in Settings > Apps owned by") -and -not (Test-Said $r "before the setup program ran")) "K11: the install must stop at the entry made meanwhile (exit $($r.Code))"
    Check ($owners[0] -eq $me.Value) "K11: the entry made meanwhile was locked all the same (owner $($owners[0]))"
    Check (-not (Test-Service "knuh-agent") -and -not (Test-Path -LiteralPath $DataDir)) "K11: the install went on"
    Remove-StandIn
    # K12) An entry shown as Fluent Bit that the account can change, pointing elsewhere (the account sets where it points;
    #      an administrator picks it in Settings > Apps by its name): the uninstall keeps a Fluent Bit of its setup program
    #      without advising its uninstaller, naming that entry; a package with only the setup program does not run it.
    Invoke-StandIn "K12" $admins
    [WlmDefaultOwner]::Set($me)
    try {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
        try {
            $key = $hklm.CreateSubKey($OtherEntryKey)
            try {
                $key.SetValue("DisplayName", "Fluent Bit (wlm-ci)")
                $key.SetValue("UninstallString", "`"$NoDir\Uninstall.exe`"")
            } finally { $key.Close() }
        } finally { $hklm.Close() }
    } finally {
        [WlmDefaultOwner]::Set($admins)
    }
    $r = Invoke-Cmd (Join-Path $Pkg "install.cmd") "/quiet" "K12-install"
    Check ($r.Code -eq 0) "K12: install exit $($r.Code)"
    $r = Invoke-Cmd "$AppDir\uninstall.cmd" "/quiet" "K12-uninstall"
    Check ($r.Code -eq 0 -and (Test-Said $r "the entry 'wlm-ci-fluent-bit-other' in Settings > Apps shown as Fluent Bit owned by") -and (Test-Said $r "not with its uninstaller")) "K12: the uninstall must name the entry and not advise the uninstaller (exit $($r.Code))"
    Assert-Gone "K12" -KeepFluentBit
    Remove-StandIn
    $r = Invoke-Cmd (Join-Path $PkgSetup "install.cmd") "/quiet" "K12-setup-program"
    Check ($r.Code -eq 1 -and (Test-Said $r "Not running the setup program of Fluent Bit ($setupName): the entry 'wlm-ci-fluent-bit-other' in Settings > Apps shown as Fluent Bit owned by")) "K12: the setup program must not run (exit $($r.Code))"
    Check (-not (Test-Path -LiteralPath $FluentBitDir) -and -not (Test-Service "knuh-agent") -and -not (Test-Path -LiteralPath $DataDir)) "K12: the install changed the PC before refusing"
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try { $hklm.DeleteSubKeyTree($OtherEntryKey) } finally { $hklm.Close() }
    Assert-Gone "K12"

    # F) Double-click mode answers: "n" changes nothing, "y" removes (only where a user session can answer)
    if ([Environment]::UserInteractive) {
        Install "F-install" | Out-Null
        foreach ($answer in "n", "y") {
            $in = Join-Path $Work "answer-$answer.txt"
            Set-Content -LiteralPath $in -Value @($answer, "") -Encoding ASCII
            $out = Join-Path $Work "F-$answer.out"
            $p = Start-Process -FilePath powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$AppDir\uninstall.ps1`" -Interactive -RemoveData -RemoveFluentBit" `
                -RedirectStandardInput $in -RedirectStandardOutput $out -NoNewWindow -PassThru
            $null = $p.Handle
            Wait-Step $p "F answer $answer"
            Write-Host "---- F answer $answer (exit $($p.ExitCode))"
            Get-Content $out
            if ($answer -eq "n") {
                Check ($p.ExitCode -eq 1223 -and (Test-Service "knuh-agent") -and (Test-Path -LiteralPath $DataDir)) "F: 'n' must change nothing"
            } else {
                Check ($p.ExitCode -eq 0) "F: 'y' exit $($p.ExitCode)"
                Assert-Gone "F"
            }
        }
    } else {
        Write-Host "---- F skipped (no interactive user session)"
    }

    # H) What a standard user can leave in C:\ProgramData before the agent comes (users may create folders there):
    #    links are never followed, folders others can change are never used or emptied
    $sentinel = Join-Path $Work "sentinel"
    New-Item -ItemType Directory -Force -Path $sentinel | Out-Null
    Set-Content -LiteralPath (Join-Path $sentinel "keep.txt") -Value "keep"
    $sddl = (Get-Acl -LiteralPath $sentinel).Sddl
    # H1) the data folder is a link before the first install: refused before anything changes, nothing behind it touched
    New-Item -ItemType Junction -Path $DataDir -Target $sentinel | Out-Null
    $r = Invoke-Cmd (Join-Path $Pkg "install.cmd") "/quiet" "H1-install-over-link"
    Check ($r.Code -eq 1 -and (Test-Said $r "Not using") -and (Test-Said $r "is a link")) "H1: install must refuse a link at $DataDir"
    Check (-not (Test-Path -LiteralPath $FluentBitDir) -and -not (Test-Service "knuh-agent")) "H1: install changed the PC before refusing"
    Check ((Get-Acl -LiteralPath $sentinel).Sddl -eq $sddl) "H1: install changed the permissions behind the link"
    # H2) uninstall where only that link exists: removes the link, keeps what it points to
    $r = Invoke-Cmd (Join-Path $Pkg "uninstall.cmd") "/quiet" "H2-uninstall-link-only"
    Check ($r.Code -eq 0 -and (Test-Said $r "Removed the link") -and -not (Test-Path -LiteralPath $DataDir)) "H2: link at $DataDir not removed (exit $($r.Code))"
    Check (Test-Path -LiteralPath (Join-Path $sentinel "keep.txt")) "H2: deleted the target of the link"
    # H4) a folder made there without locking it (users can add to it): install refuses it, uninstall keeps it
    New-Item -ItemType Directory -Path $DataDir | Out-Null
    $r = Invoke-Cmd (Join-Path $Pkg "install.cmd") "/quiet" "H4-install-open-folder"
    Check ($r.Code -eq 1 -and (Test-Said $r "Not using") -and (Test-Said $r "can be changed by")) "H4: install must refuse a folder users can change"
    Check (-not (Test-Path -LiteralPath $FluentBitDir) -and -not (Test-Service "knuh-agent")) "H4: install changed the PC before refusing"
    $r = Invoke-Cmd (Join-Path $Pkg "uninstall.cmd") "/quiet" "H4-uninstall-open-folder"
    Check ($r.Code -eq 0 -and (Test-Said $r "not made by the agent") -and (Test-Path -LiteralPath $DataDir)) "H4: uninstall must keep a folder it did not make"
    Remove-Tree $DataDir
    # H5) a locked folder owned by another account (its owner can always change its permissions): refused as well
    New-Item -ItemType Directory -Path $DataDir | Out-Null
    & icacls $DataDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
    & icacls $DataDir /setowner "*S-1-5-32-545" | Out-Null
    $r = Invoke-Cmd (Join-Path $Pkg "install.cmd") "/quiet" "H5-install-other-owner"
    Check ($r.Code -eq 1 -and (Test-Said $r "Not using") -and (Test-Said $r "owned by")) "H5: install must refuse a folder owned by another account"
    Check (-not (Test-Path -LiteralPath $FluentBitDir) -and -not (Test-Service "knuh-agent")) "H5: install changed the PC before refusing"
    Remove-Tree $DataDir
    # H7) a Fluent Bit folder that is there before and that users can change (the service would run what they put in it):
    #     refused before anything changes
    New-Item -ItemType Directory -Path $FluentBitDir | Out-Null
    & icacls $FluentBitDir /grant "*S-1-5-32-545:(OI)(CI)(M)" | Out-Null
    $r = Invoke-Cmd (Join-Path $Pkg "install.cmd") "/quiet" "H7-install-open-fluent-bit"
    Check ($r.Code -eq 1 -and (Test-Said $r "Not unpacking Fluent Bit") -and (Test-Said $r "can be changed by")) "H7: install must refuse a Fluent Bit folder users can change"
    # What to do with that folder: not "use the default -FluentBitExe", which it is
    Check ((Test-Said $r "Check what the folder $FluentBitDir is and delete it") -and -not (Test-Said $r "Use the default -FluentBitExe", "Or pass -FluentBitExe")) "H7: wrong advice for the default Fluent Bit folder"
    Check (-not (Test-Path -LiteralPath "$FluentBitDir\bin") -and -not (Test-Service "knuh-agent") -and -not (Test-Path -LiteralPath $DataDir)) "H7: install changed the PC before refusing"
    Remove-Tree $FluentBitDir
    # H6) an installed agent whose data folder another account was given: kept, and that is a failure (exit 1, the
    #     Settings > Apps entry stays) - the ingest API key must not stay behind unnoticed. Then deleted by hand: exit 0.
    Install "H6-install" | Out-Null
    & icacls $DataDir /setowner "*S-1-5-32-545" | Out-Null
    $r = Invoke-Cmd "$AppDir\uninstall.cmd" "/quiet" "H6-uninstall-foreign-data"
    Check ($r.Code -eq 1 -and (Test-Said $r "may hold the ingest API key")) "H6: a kept data folder of an installed agent must fail (exit $($r.Code))"
    Check ((Test-Path -LiteralPath $DataDir) -and [bool](Open-Key) -and (Test-Path -LiteralPath "$AppDir\uninstall.cmd")) "H6: data folder, Settings > Apps entry and uninstaller must stay"
    Check (-not (Test-Service "knuh-agent")) "H6: service not removed"
    Remove-Tree $DataDir
    $r = Invoke-Cmd "$AppDir\uninstall.cmd" "/quiet" "H6-uninstall-again"
    Check ($r.Code -eq 0) "H6: second uninstall exit $($r.Code)"
    Assert-Gone "H6"
    # H3) a link inside the data folder of an installed agent: removed as a link, reported
    Install "H3-install" | Out-Null
    New-Item -ItemType Junction -Path (Join-Path $DataDir "buffer\planted") -Target $sentinel | Out-Null
    $r = Invoke-Cmd (Join-Path $Pkg "uninstall.cmd") "/quiet" "H3-uninstall-link-inside"
    Check ($r.Code -eq 0 -and (Test-Said $r "Links in")) "H3: link inside the data folder not reported (exit $($r.Code))"
    Assert-Gone "H3"
    Check (Test-Path -LiteralPath (Join-Path $sentinel "keep.txt")) "H3: deleted the target of a link inside the data folder"
    Check ((Get-Acl -LiteralPath $sentinel).Sddl -eq $sddl) "H3: permissions behind the link changed"
    # H8) the service cannot be deleted (security software can refuse it: here a deny entry on the service, sc.exe delete
    #     returns 5 and the service is not marked for deletion). It would start again at the next boot: not reported as
    #     removed, and what it needs stays (data folder with its config, Fluent Bit, the Settings > Apps entry). Exit 1.
    #     Once deleting is allowed again, the uninstall run again removes all.
    Install "H8-install" | Out-Null
    $sc = Invoke-ScTest "sdshow knuh-agent"
    $script:SavedSddl = @($sc.Out -split "`r?`n" | Where-Object { $_ -match '^D:' })[0]
    Check ([bool]$script:SavedSddl) "H8: sc.exe sdshow knuh-agent gave no SDDL (exit $($sc.Code))"
    $sc = Invoke-ScTest ("sdset knuh-agent " + ($script:SavedSddl -replace '^D:', 'D:(D;;SD;;;BA)'))
    Check ($sc.Code -eq 0) "H8: sc.exe sdset exit $($sc.Code)"
    $r = Invoke-Cmd "$AppDir\uninstall.cmd" "/quiet" "H8-uninstall-delete-refused"
    Check ($r.Code -eq 1 -and (Test-Said $r "Service 'knuh-agent' was not removed (sc.exe delete returned 5")) "H8: a service that was not deleted must fail (exit $($r.Code))"
    Check ((Test-Service "knuh-agent") -and [bool](Open-Key) -and (Test-Path -LiteralPath "$AppDir\uninstall.cmd")) "H8: service, Settings > Apps entry and uninstaller must stay"
    Check ((Test-Path -LiteralPath "$DataDir\fluent-bit.yaml") -and (Test-Path -LiteralPath "$FluentBitDir\bin\fluent-bit.exe")) "H8: the config and Fluent Bit of the service left must stay"
    Check ((Test-Said $r "Kept Fluent Bit") -and (Test-Said $r "the agent service is still there")) "H8: what was kept is not reported"
    $sc = Invoke-ScTest "sdset knuh-agent $script:SavedSddl"
    Check ($sc.Code -eq 0) "H8: sc.exe sdset (restore) exit $($sc.Code)"
    $script:SavedSddl = ""
    $r = Invoke-Cmd "$AppDir\uninstall.cmd" "/quiet" "H8-uninstall-again"
    Check ($r.Code -eq 0) "H8: second uninstall exit $($r.Code)"
    Assert-NoForeign $r "H8"
    Assert-Gone "H8"

    # G) Nothing installed: says so, exit 0
    $r = Invoke-Cmd (Join-Path $Pkg "uninstall.cmd") "/quiet" "G-nothing"
    Check ($r.Code -eq 0 -and (Test-Said $r "Nothing to remove")) "G: empty PC"
    $r = Invoke-Cmd (Join-Path $Pkg "uninstall.cmd") "/bogus" "G-bad-option"
    Check ($r.Code -eq 87) "G: unknown option must fail with 87"
} finally {
    Clean-All
}
"agent lifecycle tests passed"
exit 0
