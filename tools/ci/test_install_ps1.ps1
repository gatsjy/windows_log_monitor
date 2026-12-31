# CI (B-06): runs agent/windows/install.ps1 -RenderOnly the way the server package uses it and checks the result.
#   Windows PowerShell 5.1 in CI (what install.cmd uses), pwsh 7 on a developer PC:
#   powershell -File tools/ci/test_install_ps1.ps1 -RenderDir agent-render -CaSha256 <sha of the fixture, computed elsewhere>
# -RenderDir is the output of tools/ci/render_agent_configs.py: install.ps1 must render byte for byte the same.
# -CaSha256 comes from render_agent_configs.py --ca-sha256 (a separate implementation), not from this script.
# -FluentBitExe (Windows, optional): also starts that Fluent Bit with a rendered config and checks that it reads the logs.
# Changes nothing on this PC but the -Work folder, and a key of its own under HKCU\Software while it runs.
# ASCII only (Windows PowerShell 5.1 reads BOM-less scripts in the ANSI code page).
param(
    [Parameter(Mandatory = $true)] [string] $RenderDir,
    [Parameter(Mandatory = $true)] [string] $CaSha256,
    [string] $Repo = "",   # default: the repository root (resolved below; 5.1 can leave $PSScriptRoot empty in param defaults)
    [string] $Work = (Join-Path ([System.IO.Path]::GetTempPath()) "wlm-ps1-test"),
    [string] $FluentBitExe = ""
)
$ErrorActionPreference = "Stop"
if (-not $Repo) {
    $here = $PSScriptRoot
    if (-not $here) { $here = Split-Path -Parent $MyInvocation.MyCommand.Definition }
    $Repo = Join-Path $here "..\.."
}
$Repo = (Resolve-Path $Repo).ProviderPath
$RenderDir = (Resolve-Path $RenderDir).ProviderPath
$Ps = Join-Path $Repo "agent/windows/install.ps1"
$Fix = Join-Path $Repo "tools/ci/fixtures/ci-ca.crt"
$Exe = (Get-Process -Id $PID).Path
if (Test-Path $Work) { Remove-Item -Recurse -Force $Work }
New-Item -ItemType Directory -Force -Path $Work | Out-Null
if ($FluentBitExe) { $FluentBitExe = (Resolve-Path -LiteralPath $FluentBitExe).ProviderPath }
$None = Join-Path $Work "none.json"
"PowerShell $($PSVersionTable.PSVersion) ($Exe)"

function Fail([string] $msg) { Write-Host "FAIL: $msg"; exit 1 }
function Run([string] $script, [string[]] $arguments) {
    # Windows PowerShell 5.1 turns redirected stderr of a native command into a terminating error under "Stop":
    # judge by the exit code and the text instead
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = & $Exe -NoProfile -ExecutionPolicy Bypass -File $script @arguments 2>&1 | Out-String
        return @{ Code = $LASTEXITCODE; Out = $out }
    } finally {
        $ErrorActionPreference = $old
    }
}
function Same([string] $a, [string] $b) {
    return [System.IO.File]::ReadAllText($a) -eq [System.IO.File]::ReadAllText($b)
}
# Active lines only: install.ps1 leaves @IIS_PATH@ / @MSSQL_PATH@ in the commented-out blocks it does not enable
function Same-Active([string] $a, [string] $b) {
    $strip = { param($f) ([System.IO.File]::ReadAllText($f) -split "`n" | Where-Object { $_ -notmatch '^\s*#' }) -join "`n" }
    return (& $strip $a) -eq (& $strip $b)
}
# Whether this PC has IIS and SQL Server decides the states and whether HTTPERR is collected (tests of that: 7 to 11, with a
# stand-in for the PC). For the comparison with the render script: as on a server that has both and the given locations
function Set-AsServer([string] $path) {
    $text = [System.IO.File]::ReadAllText($path) -replace '"(iis|mssql)":"(off|missing)"', '"$1":"on"' -replace '/ true / (off|missing) /', '/ true / on /'
    $text = $text -replace '(W3SVC1\\\*\.log)(?!,)', '$1,C:\Windows\System32\LogFiles\HTTPERR\httperr*.log'
    [System.IO.File]::WriteAllText($path, $text)
}
function Cert-Body([string] $path) {
    $m = [regex]::Matches([System.IO.File]::ReadAllText($path), '-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----')
    return (($m | ForEach-Object { $_.Groups[1].Value -replace '\s', '' }) -join "|")
}
$plainArgs = @("-ServerHost", "logmon.ci.local", "-ApiKey", "ci-test-key", "-Channels", "System,Application,Security", "-Settings", $None)
# (-Iis and -MssqlErrorlog left out in 2: a location is enough)
$iisArgs = @("-Iis", "-IisLogPath", "C:\inetpub\logs\LogFiles\W3SVC1\*.log",
             "-MssqlErrorlog", "-MssqlErrorlogPath", "C:\Program Files\Microsoft SQL Server\MSSQL16.MSSQLSERVER\MSSQL\Log\ERRORLOG")

# 1) Plain: same as the render script (windows-min.yaml, windows.yaml)
$r = Run $Ps (@("-RenderOnly", (Join-Path $Work "plain.yaml"), "-ServerPort", "6976") + $plainArgs)
if ($r.Code -ne 0) { $r.Out; Fail "plain render" }
# (off or available: whether this PC has IIS or SQL Server logs. On a PC without them: 7)
$text = [System.IO.File]::ReadAllText((Join-Path $Work "plain.yaml"))
[System.IO.File]::WriteAllText((Join-Path $Work "plain.yaml"), ($text -replace '"(iis|mssql)":"available"', '"$1":"off"'))
if (-not (Same-Active (Join-Path $Work "plain.yaml") (Join-Path $RenderDir "windows-min.yaml"))) { Fail "plain render differs from windows-min.yaml" }
$r = Run $Ps (@("-RenderOnly", (Join-Path $Work "plain-iis.yaml"), "-ServerPort", "6976") + $plainArgs + $iisArgs)
if ($r.Code -ne 0) { $r.Out; Fail "plain IIS/MSSQL render" }
Set-AsServer (Join-Path $Work "plain-iis.yaml")
if (-not (Same (Join-Path $Work "plain-iis.yaml") (Join-Path $RenderDir "windows.yaml"))) { $r.Out; Fail "plain IIS/MSSQL render differs from windows.yaml" }

# 2) TLS from the command line: same as windows-tls.yaml (default port 6977), CA written as ASCII PEM
$r = Run $Ps (@("-RenderOnly", (Join-Path $Work "tls.yaml"), "-CaFile", $Fix, "-TlsServerName", "logmon.ci.internal") + $plainArgs + @($iisArgs | Where-Object { @("-Iis", "-MssqlErrorlog") -notcontains $_ }))
if ($r.Code -ne 0) { $r.Out; Fail "tls render" }
Set-AsServer (Join-Path $Work "tls.yaml")
if (-not (Same (Join-Path $Work "tls.yaml") (Join-Path $RenderDir "windows-tls.yaml"))) { Fail "tls render differs from windows-tls.yaml" }
if ((Cert-Body (Join-Path $Work "tls.yaml.ca.crt")) -ne (Cert-Body $Fix)) { Fail "rendered CA differs from the fixture" }

# 3) The server package: settings.json next to install.ps1 with a RELATIVE CaFile and the server's CaSha256, run from elsewhere
$pkg = Join-Path $Work "pkg"
New-Item -ItemType Directory -Force -Path $pkg | Out-Null
Copy-Item $Ps, (Join-Path $Repo "agent/windows/fluent-bit.yaml") $pkg
Copy-Item $Fix (Join-Path $pkg "ca.crt")
@{ ServerHost = "10.0.0.10"; ServerPort = 6977; ApiKey = "ci"; Iis = $false; MssqlErrorlog = $false
   CaFile = "ca.crt"; TlsServerName = "logmon.ci.internal"; CaSha256 = $CaSha256 } | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $pkg "settings.json")
Push-Location $Repo
try { $r = Run (Join-Path $pkg "install.ps1") @("-RenderOnly", (Join-Path $Work "pkg.yaml")) } finally { Pop-Location }
if ($r.Code -ne 0) { $r.Out; Fail "package render (relative CaFile + server CaSha256)" }
$cfg = [System.IO.File]::ReadAllText((Join-Path $Work "pkg.yaml"))
foreach ($want in @("port: 6977", "tls.vhost: logmon.ci.internal", "tls.ca_file: C:\ProgramData\wlm-agent\ca.crt", "host: 10.0.0.10")) {
    if (-not $cfg.Contains($want)) { Fail "package render lacks '$want'" }
}

# 4) Old plain package folder (ServerPort 6976) + -CaFile on the command line: TLS must go to 6977, not 6976
$old = Join-Path $Work "oldpkg"
New-Item -ItemType Directory -Force -Path $old | Out-Null
Copy-Item $Ps, (Join-Path $Repo "agent/windows/fluent-bit.yaml") $old
@{ ServerHost = "10.0.0.10"; ServerPort = 6976; ApiKey = "old" } | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $old "settings.json")
$r = Run (Join-Path $old "install.ps1") @("-RenderOnly", (Join-Path $Work "old.yaml"), "-CaFile", $Fix, "-TlsServerName", "logmon.ci.internal")
if ($r.Code -ne 0 -or -not [System.IO.File]::ReadAllText((Join-Path $Work "old.yaml")).Contains("port: 6977")) { $r.Out; Fail "-CaFile on an old plain package must use 6977" }

# 5) CA saved as UTF-16 (PS 5.1 '>' / Out-File): accepted, but installed as ASCII PEM (OpenSSL cannot read UTF-16)
$utf16 = Join-Path $Work "ca-utf16.crt"
Get-Content $Fix | Out-File -Encoding Unicode $utf16
$r = Run $Ps (@("-RenderOnly", (Join-Path $Work "u16.yaml"), "-CaFile", $utf16, "-TlsServerName", "logmon.ci.internal") + $plainArgs)
if ($r.Code -ne 0) { $r.Out; Fail "UTF-16 CA render" }
$bytes = [System.IO.File]::ReadAllBytes((Join-Path $Work "u16.yaml.ca.crt"))
if ($bytes -contains 0 -or [System.Text.Encoding]::ASCII.GetString($bytes, 0, 27) -ne "-----BEGIN CERTIFICATE-----") { Fail "CA must be written as ASCII PEM" }

# 6) Must fail, without writing a config
function Must-Fail([string] $name, [string] $want, [string[]] $arguments) {
    $out = (Join-Path $Work "neg.yaml")
    if (Test-Path $out) { Remove-Item $out }
    $r = Run $Ps (@("-RenderOnly", $out) + $arguments)
    # (without line breaks and spaces: PowerShell wraps its error messages)
    if ($r.Code -eq 0 -or -not ($r.Out -replace '\s', '').Contains(($want -replace '\s', ''))) { $r.Out; Fail "$name must fail with '$want'" }
    if (Test-Path $out) { Fail "$name wrote a config" }
}
Must-Fail "IP host without a name" "IP host needs -TlsServerName" @("-ServerHost", "10.0.0.10", "-ApiKey", "ci", "-CaFile", $Fix, "-Settings", $None)
$bad = Join-Path $Work "bad-sha.json"
@{ ServerHost = "logmon.ci.internal"; ApiKey = "ci"; CaFile = $Fix; CaSha256 = ("0" * 64) } | ConvertTo-Json | Set-Content -Encoding UTF8 $bad
Must-Fail "CaSha256 mismatch" "differs from the one packaged" @("-Settings", $bad)
$broken = Join-Path $Work "broken.crt"
Set-Content -Encoding ASCII $broken "-----BEGIN CERTIFICATE-----`nAAA=AAA`n-----END CERTIFICATE-----"
Must-Fail "broken base64" "broken certificate" @("-ServerHost", "logmon.ci.internal", "-ApiKey", "ci", "-CaFile", $broken, "-Settings", $None)
foreach ($name in @("*.corp.local", "a b.corp", "x.corp`n  tls: off", "10.0.0.1")) {
    Must-Fail "name '$name'" "Invalid -TlsServerName" @("-ServerHost", "logmon.ci.internal", "-ApiKey", "ci", "-CaFile", $Fix, "-TlsServerName", $name, "-Settings", $None)
}
# ---- IIS and SQL Server log files. What the PC has must not decide the result (GitHub's Windows runner has IIS files): a
# copy of install.ps1 asks a stand-in for the PC, made of folders under -Work and a registry key of this user, instead of
# the PC itself (its one line '$ThisPc = Get-ThisPc').
$OnWindows = [Environment]::OSVersion.Platform -eq "Win32NT"
$TestKey = "Software\wlm-agent-test-$([guid]::NewGuid().ToString('N'))"
function Quote([string] $text) { return "'" + $text.Replace("'", "''") + "'" }
# A package folder whose install.ps1 finds $pc instead of this PC. $pc: a folder with the parts that are there; -Installed: IIS and
# a SQL Server instance are installed there, says the registry; -Registry: the registry is the rest of the test key
function New-Package([string] $name, [string] $pc, $settings, [switch] $Registry, [switch] $Installed) {
    $dir = Join-Path $Work $name
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    Copy-Item (Join-Path $Repo "agent/windows/fluent-bit.yaml") $dir
    $keys = "Machine = @(); Users = `$null"
    $open = "[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('$TestKey\{0}')"
    if ($Installed) { $keys = "Machine = @(, ($($open -f 'Installed'))); Users = `$null" }
    if ($Registry) {
        $keys = "Machine = @(($($open -f 'Machine64')), ($($open -f 'Machine32'))); Users = $($open -f 'Users')"
    }
    $stand = "`$ThisPc = @{ Windows = $(Quote "$pc\Windows"); IisConfig = $(Quote "$pc\config"); IisLogs = $(Quote "$pc\inetpub\logs\LogFiles"); " +
        "ProgramFiles = @($(Quote "$pc\Program Files"), $(Quote "$pc\Program Files (x86)")); $keys }"
    $text = [System.IO.File]::ReadAllText($Ps)
    $line = '$ThisPc = Get-ThisPc'
    if (($text.Length - $text.Replace($line, "").Length) -ne $line.Length) { Fail "install.ps1 must have '$line' exactly once" }
    [System.IO.File]::WriteAllText((Join-Path $dir "install.ps1"), $text.Replace($line, $stand))
    $all = @{ ServerHost = "logmon.ci.local"; ServerPort = 6976; ApiKey = "ci-test-key"; Channels = "System,Application,Security" }
    foreach ($key in $settings.Keys) { $all[$key] = $settings[$key] }
    [System.IO.File]::WriteAllText((Join-Path $dir "settings.json"), ($all | ConvertTo-Json))
    return (Join-Path $dir "install.ps1")
}
# Runs it with -RenderOnly: Code, Out (without line breaks and spaces: PowerShell wraps its warnings), Text (config), Iis / Sql (the active "path:" of the block), State (heartbeat)
function Render([string] $script, [string[]] $arguments = @()) {
    $out = "$script.yaml"
    if (Test-Path $out) { Remove-Item $out }
    $r = Run $script (@("-RenderOnly", $out) + $arguments)
    $r.Raw = $r.Out
    $r.Out = $r.Out -replace '\s', ''
    $r.Text = ""
    if (Test-Path $out) { $r.Text = [System.IO.File]::ReadAllText($out).Replace("`r", "") }
    foreach ($block in @("iis", "mssql")) {
        $m = [regex]::Match($r.Text, "(?m)^      tag: file\.$block\n      path: '(.*)'\n(?:      .*\n)*?      read_from_head: (\S+)\n")
        $r["$block-path"] = $m.Groups[1].Value
        $r["$block-head"] = $m.Groups[2].Value
        $r["$block-state"] = [regex]::Match($r.Text, "`"$block`":`"([a-z]*)`"").Groups[1].Value
    }
    return $r
}
function Said($r, [string] $text) { return $r.Out.Contains(($text -replace '\s', '')) }
# At the point where it comes up and again after the last step
function Said-Twice($r, [string] $text) {
    $want = $text -replace '\s', ''
    $first = $r.Out.IndexOf($want)
    $end = $r.Out.IndexOf("Pleasecheck")
    return ($first -ge 0 -and $end -ge 0 -and $r.Out.LastIndexOf($want) -gt $end -and $first -lt $r.Out.IndexOf("Renderedconfigonly"))
}
function Check([bool] $ok, [string] $msg, $r = $null) { if (-not $ok) { if ($r) { $r.Raw; $r.Text }; Fail $msg } }
function New-Log([string] $path, [string] $text = "line`r`n") {
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $path) | Out-Null
    [System.IO.File]::WriteAllText($path, $text)
}
$Bare = Join-Path $Work "pc-bare"
New-Item -ItemType Directory -Force -Path $Bare | Out-Null

# 7) A PC without IIS and SQL Server. Not asked for: off, and the same as the render script byte for byte
$r = Render (New-Package "bare" $Bare @{})
Check ($r.Code -eq 0 -and (Same-Active (Join-Path $Work "bare/install.ps1.yaml") (Join-Path $RenderDir "windows-min.yaml"))) "a PC without IIS / SQL Server differs from windows-min.yaml" $r
Check (-not (Said $r "Please check")) "nothing asked for, nothing to check" $r
# Asked for (the package has both ticked by default): the same, one line each, and nothing to check
$r = Render (New-Package "ordinary" $Bare @{ Iis = $true; MssqlErrorlog = $true })
Check ($r.Code -eq 0 -and (Same-Active (Join-Path $Work "ordinary/install.ps1.yaml") (Join-Path $RenderDir "windows-min.yaml"))) "asked for on a PC without IIS / SQL Server: differs from windows-min.yaml" $r
Check ((Said $r "IIS is not installed on this PC") -and (Said $r "SQL Server is not installed on this PC") -and (Said $r "Run this again after installing IIS.") -and (Said $r "Run this again after installing SQL Server.") -and -not (Said $r "WARNING") -and -not (Said $r "Please check")) "a PC without IIS / SQL Server is no problem to report" $r

# 8) What must be refused before anything is changed: it would break the config
Must-Fail "control character in a location" "Invalid location" ($plainArgs + @("-IisLogPath", "D:\logs`n  x: y"))
Must-Fail "variable in a location" "Invalid location" ($plainArgs + @("-MssqlErrorlogPath", 'D:\${API}\ERRORLOG'))
foreach ($name in @("D:\a<b", "D:\a>b", "D:\a|b", 'D:\a"b')) {
    $json = Join-Path $Work "bad-place.json"
    @{ ServerHost = "logmon.ci.internal"; ApiKey = "ci"; IisLogPath = "D:\ok;$name" } | ConvertTo-Json | Set-Content -Encoding UTF8 $json
    Must-Fail "location $name" "Invalid location" @("-Settings", $json)
}

if (-not $OnWindows) {
    "install.ps1 tests passed (not on Windows: the tests of the IIS / SQL Server log locations were skipped)"
    exit 0
}

$Pc = Join-Path $Work "pc it's #1"
$Ko = -join [char[]]@(0xB85C, 0xADF8)   # Korean letters (this file is ASCII)
# 1 on a Windows whose language has no such letters (GitHub runners): Fluent Bit cannot open them there
$NoKo = [int]([System.Text.Encoding]::Default.GetString([System.Text.Encoding]::Default.GetBytes($Ko)) -cne $Ko)
$user = [Microsoft.Win32.Registry]::CurrentUser
$put = { param($path, $name, $value) $key = $user.CreateSubKey("$TestKey\$path"); if ($name) { $key.SetValue($name, $value) }; $key.Close() }
$sql = "SOFTWARE\Microsoft\Microsoft SQL Server"
$iis = "SYSTEM\CurrentControlSet\Services\W3SVC"
try {
    & $put "Installed\$iis"
    & $put "Installed\$sql\Instance Names\SQL" "MSSQLSERVER" "MSSQL16.MSSQLSERVER"
    # IIS and SQL Server are there, their logs are not found: installed all the same, reported, and said again at the end
    $r = Render (New-Package "missing" $Bare @{ Iis = $true; MssqlErrorlog = $true } -Installed)
    Check ($r.Code -eq 0 -and $r."iis-state" -eq "missing" -and $r."mssql-state" -eq "missing") "missing logs must not stop the install" $r
    Check (-not $r."iis-path" -and -not $r."mssql-path" -and $r.Text.Contains("name: winevtlog")) "missing: the log blocks must stay off, the event log on" $r
    Check ((Said-Twice $r "IIS is on this PC, but its logs were not found") -and (Said-Twice $r "SQL Server is on this PC, but its logs were not found") -and (Said $r "powershell -ExecutionPolicy Bypass -File install.ps1 -IisLogPath") -and (Said $r "powershell -ExecutionPolicy Bypass -File install.ps1 -MssqlErrorlogPath")) "missing: must be said with what to do, also at the end" $r

    # 9) Locations: from settings.json, without Iis / MssqlErrorlog; the command line wins
    New-Log "$Pc\logs\W3SVC1\u_ex1.log"
    New-Log "$Pc\sql\ERRORLOG"
    $script = New-Package "given" $Bare @{ Iis = $false; MssqlErrorlog = $false; IisLogPath = " `"$Pc\logs\`" ; $Pc\none "; MssqlErrorlogPath = "$Pc\sql" } -Installed
    $r = Render $script
    $q = $Pc.Replace("'", "''")
    $httperr = "$Bare\Windows\System32\LogFiles\HTTPERR\httperr*.log"
    Check ($r.Code -eq 0 -and $r."iis-path" -eq "$q\logs\W3SVC*\*.log,$q\none\W3SVC*\*.log,$q\none\*.log,$httperr") "locations from settings.json: $($r.'iis-path')" $r
    Check ($r."mssql-path" -eq "$q\sql\ERRORLOG" -and $r."iis-state" -eq "on" -and $r."mssql-state" -eq "on") "a location must turn the collection on" $r
    Check ($r."iis-head" -eq "true" -and $r."mssql-head" -eq "true" -and $r.Text.Contains("ignore_older: 7d")) "small logs must be read from the start" $r
    Check ((Said-Twice $r "$Pc\none: no log file there now") -and -not (Said $r "$Pc\logs: no log file")) "a location that is not there must be said" $r
    $r = Render $script @("-IisLogPath", "$Pc\none\a.log", "-MssqlErrorlogPath", "$Pc\sql\ERRORLOG*")
    Check ($r."iis-path" -eq "$q\none\a.log,$httperr" -and $r."mssql-path" -eq "$q\sql\ERRORLOG*") "the command line must win over settings.json" $r
    # A location that is not there: collected all the same, it may come later. On the server that is a problem to report; on a PC
    # without IIS and SQL Server (one package for all) it is not, and HTTPERR has the requests of other programs there
    $none = @{ IisLogPath = "$Pc\none"; MssqlErrorlogPath = "$Pc\none\ERRORLOG" }
    $r = Render (New-Package "given-missing" $Bare $none -Installed)
    Check ($r.Code -eq 0 -and $r."iis-state" -eq "missing" -and $r."mssql-state" -eq "missing") "a location that is not there, on the server" $r
    Check ($r."iis-path" -eq "$q\none\W3SVC*\*.log,$q\none\*.log,$httperr" -and $r."mssql-path" -eq "$q\none\ERRORLOG" -and (Said-Twice $r "$Pc\none: no log file there now")) "a location that is not there must be said and still be collected" $r
    $r = Render (New-Package "given-ordinary" $Bare $none)
    Check ($r.Code -eq 0 -and $r."iis-state" -eq "off" -and $r."mssql-state" -eq "off") "the server's location in the package of a PC without IIS / SQL Server" $r
    Check ($r."iis-path" -eq "$q\none\W3SVC*\*.log,$q\none\*.log" -and $r."mssql-path" -eq "$q\none\ERRORLOG" -and (Said $r "no log file in $Pc\none for this PC") -and -not (Said $r "WARNING")) "a PC without IIS / SQL Server: collected if it appears, no warning, no HTTPERR" $r
    # Logs copied there from elsewhere, or an empty folder: it is there, so it is collected
    New-Item -ItemType Directory -Force -Path "$Pc\empty" | Out-Null
    $r = Render (New-Package "given-there" $Bare @{ IisLogPath = "$Pc\none;$Pc\logs"; MssqlErrorlogPath = "$Pc\empty" })
    Check ($r."iis-state" -eq "on" -and $r."mssql-state" -eq "on" -and (Said-Twice $r "$Pc\empty: no log file there now")) "a location that is there" $r
    # Not a full path: said, not used - and then looked for as if asked for without a location ("missing", not "off")
    $r = Render (New-Package "relative" $Bare @{ IisLogPath = "logs\iis"; MssqlErrorlogPath = "sql\ERRORLOG" } -Installed)
    Check ($r.Code -eq 0 -and $r."iis-state" -eq "missing" -and (Said-Twice $r "'logs\iis'")) "a relative IIS location" $r
    Check ($r."mssql-state" -eq "missing" -and (Said-Twice $r "'sql\ERRORLOG'")) "a relative SQL Server location" $r

    # 10) Too much for the disk buffer: read from the end, with one line that says so. (Not written: only the length is set.)
    foreach ($f in @(@("big\W3SVC1\a.log", 120), @("big\W3SVC2\a.log", 90), @("bigsql\ERRORLOG", 51))) {
        New-Log "$Pc\$($f[0])"
        $s = [System.IO.File]::OpenWrite("$Pc\$($f[0])"); $s.SetLength($f[1] * 1MB); $s.Close()
    }
    $script = New-Package "big" $Bare @{ IisLogPath = "$Pc\big"; MssqlErrorlogPath = "$Pc\bigsql" }
    $r = Render $script
    Check ($r."iis-head" -eq "false" -and $r."mssql-head" -eq "false" -and $r."iis-state" -eq "on" -and (Said $r "of a file made while the agent is stopped, the lines after its start")) "210 MB of IIS logs / 51 MB of ERRORLOG must not be read from the start" $r
    Check ((Said $r "210 MB together (more than 200 MB)") -and (Said $r "51 MB together (more than 50 MB)")) "the size must be said" $r
    # Files older than 7 days do not count (ignore_older leaves them out)
    [System.IO.File]::SetLastWriteTimeUtc("$Pc\big\W3SVC2\a.log", [DateTime]::UtcNow.AddDays(-8))
    $s = [System.IO.File]::OpenWrite("$Pc\bigsql\ERRORLOG"); $s.SetLength(49MB); $s.Close()
    $r = Render $script
    Check ($r."iis-head" -eq "true" -and $r."mssql-head" -eq "true") "120 MB in 7 days / 49 MB must be read from the start" $r
    Remove-Item -Recurse -Force -LiteralPath "$Pc\big", "$Pc\bigsql"

    # 11) Found from what Windows and IIS say: configuration of IIS, registry of SQL Server and HTTP.sys, network drives
    $web = Join-Path $Work "pc-web"
    New-Item -ItemType Directory -Force -Path "$web\config" | Out-Null
    $env:WLM_TEST_DRIVE = $web
    $appHost = @"
<?xml version="1.0" encoding="UTF-8"?>
<configuration><system.applicationHost>
 <log MODE><centralW3CLogFile enabled="true" directory="%WLM_TEST_DRIVE%\central" /></log>
 <sites>
  <site name="main" id="1" />
  <site name="own folder" id="2"><logFile directory="$web\own" /></site>
  <site name="again" id="3"><logFile directory="$web\OWN\" /></site>
  <site name="shop & co" id="4"><logFile directory="$web\iisformat" logFormat="IIS" /></site>
  <site name="quiet" id="5"><logFile enabled="false" directory="$web\quiet" /></site>
  <site name="etw" id="6"><logFile logTargetW3C="ETW" /></site>
  <site name="odd" id="7"><logFile directory="%WLM_NOT_SET%\logs" /></site>
  <siteDefaults><logFile logFormat="W3C" directory="%WLM_TEST_DRIVE%\inetpub\logs\LogFiles" /></siteDefaults>
 </sites>
</system.applicationHost></configuration>
"@.Replace(" & ", " &amp; ")
    $set = { param($text) [System.IO.File]::WriteAllText("$web\config\applicationHost.config", $text, (New-Object System.Text.UTF8Encoding $false)) }
    & $set $appHost.Replace("<log MODE>", "<log>")
    $script = New-Package "web" $web @{ Iis = $true } -Installed
    $httperr = "$web\Windows\System32\LogFiles\HTTPERR\httperr*.log"
    $r = Render $script
    Check ($r.Code -eq 0 -and $r."iis-state" -eq "on" -and $r."iis-path" -eq "$web\inetpub\logs\LogFiles\W3SVC*\*.log,$web\own\W3SVC*\*.log,$httperr") "IIS configuration: $($r.'iis-path')" $r
    Check ((Said-Twice $r "not in the W3C format: shop & co (IIS)") -and (Said-Twice $r "turned off, so there is no log to collect: quiet.") -and (Said-Twice $r "ETW only, so there is no file to collect: etw.") -and (Said-Twice $r "'%WLM_NOT_SET%\logs' set in IIS is not a full path")) "sites whose log cannot be read must be named" $r
    & $set $appHost.Replace("<log MODE>", '<log centralLogFileMode="CentralW3C">')
    $r = Render $script
    Check ($r."iis-path" -eq "$web\inetpub\logs\LogFiles\W3SVC*\*.log,$web\central\W3SVC*\*.log,$httperr" -and -not (Said $r "quiet")) "one W3C log for all sites: $($r.'iis-path')" $r
    & $set $appHost.Replace("<log MODE>", '<log centralLogFileMode="CentralBinary">')
    $r = Render $script
    Check (Said-Twice $r "one binary log for all sites") "a binary log for all sites must be said" $r
    # Broken, with a document type (which could bring in other files or grow without end: not read at all), shared: the
    # default folder when it is there
    $dtd = $appHost.Replace("<log MODE>", "<log>").Replace("<configuration>", "<!DOCTYPE configuration [<!ENTITY x `"$web\leak`">]>`n<configuration>").Replace("$web\own`"", '&x;"')
    foreach ($case in @(@("broken", $appHost, "could not be read"), @("document type", $dtd, "could not be read"), @("shared", $appHost.Replace("<log MODE>", "<log>"), "shared configuration"))) {
        & $set $case[1]
        if ($case[0] -eq "shared") { [System.IO.File]::WriteAllText("$web\config\redirection.config", '<configuration><configurationRedirection enabled="true" path="\\nas\iis" /></configuration>') }
        if (Test-Path "$web\inetpub") { Remove-Item -Recurse -Force "$web\inetpub" }
        $r = Render $script
        Check ($r.Code -eq 0 -and $r."iis-state" -eq "missing" -and (Said-Twice $r $case[2]) -and -not (Said $r "leak")) "IIS configuration ($($case[0])), no default folder" $r
        New-Log "$web\inetpub\logs\LogFiles\W3SVC1\u.log"
        $r = Render $script
        Check ($r."iis-state" -eq "on" -and $r."iis-path" -eq "$web\inetpub\logs\LogFiles\W3SVC*\*.log,$httperr" -and (Said-Twice $r $case[2])) "IIS configuration ($($case[0])), default folder" $r
    }
    Remove-Item "$web\config\redirection.config"
    & $set $appHost.Replace("<log MODE>", "<log>")
    # Not asked for: reported as available, not collected; without a log file there: off
    $r = Render (New-Package "web-off" $web @{} -Installed)
    Check ($r."iis-state" -eq "available" -and -not $r."iis-path" -and (Said $r "This PC has IIS logs that are not collected") -and -not (Said $r "Please check")) "IIS logs that are there must be reported" $r
    # What a removed IIS left behind: no more logs come there
    foreach ($ask in @($true, $false)) {
        $r = Render (New-Package "web-removed" $web @{ Iis = $ask })
        Check ($r."iis-state" -eq "off" -and -not $r."iis-path" -and -not (Said $r "This PC has IIS logs") -and -not (Said $r "WARNING")) "logs left behind by a removed IIS (asked for: $ask)" $r
    }
    Remove-Item "$web\inetpub\logs\LogFiles\W3SVC1\u.log"
    $r = Render (New-Package "web-off" $web @{} -Installed)
    Check ($r."iis-state" -eq "off" -and -not (Said $r "This PC has IIS logs")) "no IIS log file: off" $r

    $db = Join-Path $Work "pc-db"
    New-Log "$db\Program Files\Microsoft SQL Server\MSSQL16.SETUP\MSSQL\Log\ERRORLOG"
    New-Log "$db\Program Files\Microsoft SQL Server\MSSQL16.SETUP\Shared\Log\ERRORLOG"
    $r = Render (New-Package "db-setup" $db @{ MssqlErrorlog = $true } -Installed)
    Check ($r."mssql-path" -eq "$db\Program Files\Microsoft SQL Server\MSSQL16.SETUP\MSSQL\Log\ERRORLOG" -and $r."mssql-state" -eq "on") "ERRORLOG where the setup puts it: $($r.'mssql-path')" $r
    # The key that stays when the last instance is removed has no values
    & $put "Machine64\$sql\Instance Names\SQL"
    & $put "Machine32"
    $r = Render (New-Package "db-removed" $db @{ MssqlErrorlog = $true } -Registry)
    Check ($r."mssql-state" -eq "off" -and -not $r."mssql-path") "ERRORLOG left behind by a removed SQL Server" $r
    # One package for all PCs: on one without IIS and SQL Server, where Q: is something else and the share is no matter of
    # it, there is nothing to report. It is still collected if it appears.
    & $put "Users\S-1-5-21-1\Network\Q" "RemotePath" "\\nas\web"
    $r = Render (New-Package "ordinary-share" $db @{ IisLogPath = "Q:\LogFiles"; MssqlErrorlogPath = "\\127.0.0.1\wlm-no-such-share\sql" } -Registry)
    Check ($r."iis-state" -eq "off" -and $r."mssql-state" -eq "off" -and -not (Said $r "Please check") -and $r."mssql-path" -eq "\\127.0.0.1\wlm-no-such-share\sql\ERRORLOG" -and $r."iis-path".StartsWith("Q:\LogFiles\")) "a network drive and a share on a PC without IIS / SQL Server" $r
    & $put "Machine64\$iis"
    foreach ($i in @(@("Machine64", "MSSQLSERVER", "MSSQL16.MSSQLSERVER", "-e$db\d1\ERRORLOG"), @("Machine64", "HIS", "MSSQL16.HIS", "-E$db\d 2\Log\ERRORLOG"), @("Machine32", "OLD", "MSSQL.1", "-e`"$db\d3\ERRORLOG`""))) {
        & $put "$($i[0])\$sql\Instance Names\SQL" $i[1] $i[2]
        & $put "$($i[0])\$sql\$($i[2])\MSSQLServer\Parameters" "SQLArg0" "-d$db\master.mdf"
        & $put "$($i[0])\$sql\$($i[2])\MSSQLServer\Parameters" "SQLArg1" $i[3]
        & $put "$($i[0])\$sql\$($i[2])\MSSQLServer\Parameters" "SQLArg3" "-E"
    }
    & $put "Machine64\SYSTEM\CurrentControlSet\Services\HTTP\Parameters" "ErrorLoggingDir" "\??\$db\http"
    $script = New-Package "db" $db @{ MssqlErrorlog = $true; IisLogPath = "$db\iis" } -Registry
    $r = Render $script
    $want = "$db\d1\ERRORLOG,$db\d 2\Log\ERRORLOG,$db\d3\ERRORLOG"
    Check ($r."mssql-path" -eq $want) "ERRORLOG of every instance from the registry: $($r.'mssql-path')" $r
    Check ($r."iis-path" -eq "$db\iis\W3SVC*\*.log,$db\iis\*.log,$db\http\HTTPERR\httperr*.log") "HTTPERR folder set in the registry, also with a location given by hand: $($r.'iis-path')" $r
    # An instance without a usable -e: those where the setup puts them are added
    & $put "Machine64\$sql\MSSQL16.HIS\MSSQLServer\Parameters" "SQLArg1" "-eERRORLOG"
    $r = Render $script
    Check ($r."mssql-path" -eq "$db\d1\ERRORLOG,$db\d3\ERRORLOG,$db\Program Files\Microsoft SQL Server\MSSQL16.SETUP\MSSQL\Log\ERRORLOG") "an instance without -e: $($r.'mssql-path')" $r
    # A drive a user mapped (Q: must not be a drive of this PC), a share
    if ((New-Object System.IO.DriveInfo("Q")).DriveType -eq "NoRootDirectory") {
        $r = Render $script @("-IisLogPath", "Q:\LogFiles")
        Check ((Said-Twice $r "Q: is a network drive of a user") -and (Said $r "give the location as \\nas\web\LogFiles") -and $r."iis-state" -eq "missing") "a network drive must be said with the path to use" $r
    } else { "Q: is a drive of this PC: the network drive test was skipped" }
    $r = Render $script @("-IisLogPath", "\\127.0.0.1\wlm-no-such-share\logs")
    Check ((Said-Twice $r "account of this computer") -and $r."iis-state" -eq "on" -and $r."iis-head" -eq "false" -and $r."iis-path".StartsWith("\\127.0.0.1\wlm-no-such-share\logs\W3SVC*\*.log,")) "a share: account to give access to, size not known" $r
    $r = Render (New-Package "db-off" $db @{} -Registry)
    Check ($r."mssql-state" -eq "available" -and -not $r."mssql-path" -and $r."iis-state" -eq "off") "ERRORLOG that is there must be reported (HTTPERR alone is no IIS)" $r

    # 12) Forms of a location, one by one: the functions of install.ps1 itself (definitions only, nothing else of it runs)
    & {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Ps, [ref]$null, [ref]$null)
        foreach ($a in $ast.EndBlock.Statements) {
            if ($a -is [System.Management.Automation.Language.FunctionDefinitionAst]) { . ([scriptblock]::Create($a.Extent.Text)) }
        }
        $LogWarnings = New-Object System.Collections.ArrayList
        $WarningPreference = "SilentlyContinue"
        $f = Join-Path $Work "forms"
        New-Log "$f\sites\W3SVC1\u.log"; New-Log "$f\sites\stray.log"; New-Log "$f\inetpub\logs\LogFiles\W3SVC1\u.log"; New-Log "$f\flat\u.log"; New-Log "$f\one\access.txt"
        New-Item -ItemType Directory -Force -Path "$f\empty", "$f\zipped\W3SVC3", "$f\dir.log\W3SVC1" | Out-Null
        $env:WLM_TEST_FORMS = $f
        foreach ($case in @(
            @("$f\sites", "$f\sites\W3SVC*\*.log"),                      # the folder set in IIS
            @("$f\sites\W3SVC1", "$f\sites\W3SVC1\*.log"),               # one site
            @("$f\zipped\W3SVC3", "$f\zipped\W3SVC3\*.log"),             # one site without a log now
            @("$f\flat", "$f\flat\*.log"),
            @("$f\empty", "$f\empty\W3SVC*\*.log|$f\empty\*.log"),
            @("$f\later", "$f\later\W3SVC*\*.log|$f\later\*.log"),
            @("$f\inetpub", "$f\inetpub\logs\LogFiles\W3SVC*\*.log"),
            @("$f\flat\u.log", "$f\flat\u.log"),
            @("$f\later\u.log", "$f\later\u.log"),
            @("$f\one\access.txt", "$f\one\access.txt"),
            @("$f\dir.log", "$f\dir.log\W3SVC*\*.log"),                  # a folder named like a file
            @("$f\*\u_ex*.log", "$f\*\u_ex*.log"),
            @("$f\sites\W3SVC*", "$f\sites\W3SVC*\*.log"),               # names folders: Fluent Bit would find nothing
            @("D:", "D:\W3SVC*\*.log|D:\*.log")
        )) {
            if ($case[0] -eq "D:" -and [System.IO.Directory]::Exists("D:\")) { continue }
            $got = (Resolve-IisPlace $case[0]) -join "|"
            if ($got -ne $case[1]) { Fail "IIS location $($case[0]): $got, not $($case[1])" }
        }
        New-Log "$f\inst\MSSQL16.A\MSSQL\Log\ERRORLOG"; New-Log "$f\moved\Log\ERRORLOG"; New-Log "$f\named\sql.err"
        New-Item -ItemType Directory -Force -Path "$f\stopped\MSSQL\Log" | Out-Null
        foreach ($case in @(
            @("$f\inst\MSSQL16.A\MSSQL\Log", "$f\inst\MSSQL16.A\MSSQL\Log\ERRORLOG"),
            @("$f\inst\MSSQL16.A\MSSQL\Log\ERRORLOG", "$f\inst\MSSQL16.A\MSSQL\Log\ERRORLOG"),
            @("$f\inst\MSSQL16.A", "$f\inst\MSSQL16.A\MSSQL\Log\ERRORLOG"),
            @("$f\inst", "$f\inst\*\MSSQL\Log\ERRORLOG"),                 # C:\Program Files\Microsoft SQL Server
            @("$f\moved", "$f\moved\Log\ERRORLOG"),
            @("$f\stopped", "$f\stopped\MSSQL\Log\ERRORLOG"),
            @("$f\empty", "$f\empty\ERRORLOG"),
            @("$f\later\MSSQL16.B", "$f\later\MSSQL16.B\ERRORLOG"),
            @("$f\later\ERRORLOG", "$f\later\ERRORLOG"),
            @("$f\named\sql.err", "$f\named\sql.err"),
            @("$f\inst\*\MSSQL\Log\ERRORLOG*", "$f\inst\*\MSSQL\Log\ERRORLOG*")
        )) {
            $got = (Resolve-SqlPlace $case[0]) -join "|"
            if ($got -ne $case[1]) { Fail "SQL Server location $($case[0]): $got, not $($case[1])" }
        }
        # As people and Windows write them
        foreach ($case in @(
            @("  `"D:\my logs\`"  ", "D:\my logs"), @("D:/logs//iis/", "D:\logs\iis"), @("D:\", "D:"), @("%WLM_TEST_FORMS%\flat", "$f\flat"),
            @("\\?\D:\logs", "D:\logs"), @("\\?\UNC\nas\web", "\\nas\web"), @("\??\D:\logs", "D:\logs"), @("\\nas\web\", "\\nas\web"),
            @("D:\log?\u_ex26*.log", "D:\log*\u_ex26*.log"), @("D:\u_ex2?????.log", "D:\u_ex2*.log")
        )) {
            $got = Format-Place $case[0]
            if ($got -cne $case[1]) { Fail "'$($case[0])' read as '$got', not '$($case[1])'" }
        }
        if (((Split-Places "D:\a; `"D:\b c\`" ,D:\A;;" "IisLogPath") -join "|") -ne "D:\a|D:\b c") { Fail "several locations" }
        if ((Split-Places " ; " "IisLogPath").Count -or $LogWarnings.Count) { Fail "an empty location must be as none" }
        # Letters Fluent Bit cannot open, and a comma from the configuration of IIS: * for them, and what else that takes is said
        New-Log "$f\k\$Ko 1\W3SVC1\u.log"; New-Log "$f\k\a, b\W3SVC1\u.log"
        $got = ConvertTo-AgentPath "$f\k\$Ko 1\W3SVC*\*.log" "IIS logs"
        if ($got -cne "$f\k\* 1\W3SVC*\*.log") { Fail "Korean letters: $got" }
        # On a Windows in another language Fluent Bit cannot open them even so, and that is said (the CI runner is English)
        if ($LogWarnings.Count -ne $NoKo -or ($NoKo -and -not $LogWarnings[0].Contains("(code page "))) { Fail "Korean letters, code page: $LogWarnings" }
        $LogWarnings.Clear()
        $got = ConvertTo-AgentPath "$f\k\a, b\W3SVC*\*.log" "IIS logs"
        if ($got -cne "$f\k\a* b\W3SVC*\*.log" -or $LogWarnings.Count) { Fail "comma: $got $LogWarnings" }
        $got = ConvertTo-AgentPath ($f + '\k\${TEMP}\W3SVC*\*.log') "IIS logs"
        if ($got -cne "$f\k\*TEMP}\W3SVC*\*.log" -or $LogWarnings.Count) { Fail "a variable of Fluent Bit in a folder set in IIS: $got $LogWarnings" }
        New-Log "$f\k\other 1\W3SVC1\u.log"
        [void](ConvertTo-AgentPath "$f\k\$Ko 1\W3SVC*\*.log" "IIS logs")
        if ($LogWarnings.Count -ne 1 + $NoKo -or -not $LogWarnings[$NoKo].Contains("$f\k\other 1\W3SVC1")) { Fail "other folders that * takes must be said: $LogWarnings" }
        $LogWarnings.Clear()
        [void](ConvertTo-AgentPath "\\$Ko\logs\*.log" "IIS logs")
        if ($LogWarnings.Count -ne 1 -or -not $LogWarnings[0].Contains("server or share name")) { Fail "a server name Fluent Bit cannot open must be said: $LogWarnings" }
    }

    # 13) The real Fluent Bit reads what install.ps1 writes (-FluentBitExe): quotes and # in a path, a folder with Korean
    #     letters, one that is made after the start, lines from before the start, and not a file older than 7 days
    if ($FluentBitExe) {
        $live = Join-Path $Work "live it's #1"
        $sqlDir = "$live\$Ko sql"
        if ($NoKo) { $sqlDir = "$live\my sql" }
        $state = Join-Path $Work "live-state"
        New-Item -ItemType Directory -Force -Path $state | Out-Null
        New-Log "$live\iis\W3SVC1\u_ex1.log" "quoted`r`n"
        New-Log "$live\iis\W3SVC1\u_ex0.log" "too old`r`n"
        [System.IO.File]::SetLastWriteTimeUtc("$live\iis\W3SVC1\u_ex0.log", [DateTime]::UtcNow.AddDays(-9))
        # (in folders of their own: the * for the letters must not take the other logs)
        New-Log "$live\k\$Ko\W3SVC1\u_ex1.log" "korean`r`n"
        New-Item -ItemType Directory -Force -Path "$sqlDir\MSSQL\Log" | Out-Null
        [System.IO.File]::WriteAllText("$sqlDir\MSSQL\Log\ERRORLOG", "2026-10-04 10:15:22.53 Server      sql $Ko`r`n", [System.Text.Encoding]::Unicode)
        $script = New-Package "live" $Bare @{ IisLogPath = "$live\iis;$live\k\$Ko;$live\later"; MssqlErrorlogPath = $sqlDir }
        $r = Render $script
        # As it is, but its own state folder, no event log (needs an administrator) and a file instead of the server
        $text = $r.Text.Replace("C:\ProgramData\wlm-agent", $state).Replace("refresh_interval: 30", "refresh_interval: 2")
        $text = [regex]::Replace($text, "    - name: winevtlog\n(?:      .*\n)+", "")
        $text = $text.Substring(0, $text.IndexOf("  outputs:")) + "  outputs:`n    - name: file`n      match: 'file.*'`n      path: '$state'`n      file: out.txt`n      format: plain`n"
        [System.IO.File]::WriteAllText("$state\fb.yaml", $text, (New-Object System.Text.UTF8Encoding $false))
        $p = Start-Process -FilePath $FluentBitExe -ArgumentList "-c", "`"$state\fb.yaml`"" -PassThru -WindowStyle Hidden
        try {
            Start-Sleep -Seconds 4
            New-Log "$live\later\W3SVC9\u_ex1.log" "made later`r`n"
            $wants = @("quoted", "made later", "10:15:22.53 Server")
            if (-not $NoKo) { $wants += "korean" }
            $got = ""
            for ($i = 0; $i -lt 40; $i++) {
                Start-Sleep -Milliseconds 500
                # (open in Fluent Bit)
                try { $s = [System.IO.File]::Open("$state\out.txt", "Open", "Read", "ReadWrite"); $got = (New-Object System.IO.StreamReader($s)).ReadToEnd(); $s.Close() } catch { }
                if (-not @($wants | Where-Object { -not $got.Contains($_) }).Count) { break }
            }
            foreach ($want in $wants) { if (-not $got.Contains($want)) { $text; $got; Get-Content "$state\fluent-bit.log"; Fail "Fluent Bit did not read '$want'" } }
            if ($got.Contains("too old")) { Fail "a file older than 7 days must stay out" }
        } finally { if (-not $p.HasExited) { $p.Kill(); $p.WaitForExit() } }
        "Fluent Bit read the locations as rendered"
    }
} finally {
    [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($TestKey, $false)
}
"install.ps1 tests passed"
exit 0
