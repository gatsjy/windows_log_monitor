# CI (B-28, ADR-074): checks the flow of agent\windows\install.cmd and uninstall.cmd with stand-in scripts.
# No administrator rights needed and nothing is installed: the .cmd files run next to stub install.ps1 / uninstall.ps1.
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\ci\test_agent_cmd.ps1 [-Work <new folder>]
# What it guards (each was measured once and is easy to break by editing the .cmd files):
#   - a missing script, exit codes passed through (0, 1, 1223, 5), PowerShell run from %SystemRoot% as 64-bit (also from 32-bit cmd)
#   - /quiet, /keepdata, unknown option = 87
#   - PowerShell could not run the script (a parse error stands in for a blocking execution policy): message and pause,
#     detected by the started file the real scripts create first thing (the stub line must stay identical to theirs)
#   - the installed copy deletes its own folder while it runs, without cmd read errors
param(
    [string] $Work = (Join-Path $(if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { $env:TEMP }) "wlm-agent-cmd-test")
)
$ErrorActionPreference = "Stop"
$Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$marker = "made-by-test_agent_cmd.txt"
if (Test-Path -LiteralPath $Work) {
    if (-not (Test-Path -LiteralPath (Join-Path $Work $marker))) { throw "$Work exists and was not made by this test: give a new -Work folder" }
    Remove-Item -LiteralPath $Work -Recurse -Force
}
New-Item -ItemType Directory -Path $Work | Out-Null
Set-Content -LiteralPath (Join-Path $Work $marker) -Value "test_agent_cmd.ps1" -Encoding ASCII

$failures = 0
function Expect([bool] $ok, [string] $msg) { if ($ok) { Write-Host "ok   $msg" } else { Write-Host "FAIL $msg"; $script:failures++ } }

# The started-file line of the stub must be the one the real scripts run first: compare the statements
$stub = @'
param([switch]$Interactive, [switch]$RemoveData, [switch]$RemoveFluentBit, [switch]$Elevated)
if ($env:WLM_AGENT_STARTED -and -not $Elevated -and ([System.IO.Path]::GetFileName($env:WLM_AGENT_STARTED) -like "wlm-agent-*.started")) {
    try { [System.IO.File]::Open($env:WLM_AGENT_STARTED, [System.IO.FileMode]::CreateNew).Close() } catch { }
}
"stub ran: Interactive=$Interactive RemoveData=$RemoveData RemoveFluentBit=$RemoveFluentBit cwd=$((Get-Location).Path) ps64=$([Environment]::Is64BitProcess)"
exit [int]$env:STUB_CODE
'@
function Get-StartedLine([System.Management.Automation.Language.ScriptBlockAst] $ast) {
    foreach ($s in $ast.EndBlock.Statements) {
        if ($s -is [System.Management.Automation.Language.IfStatementAst] -and $s.Extent.Text -match 'WLM_AGENT_STARTED') { return ($s.Extent.Text -replace '\s+', ' ') }
    }
    return $null
}
$stubLine = Get-StartedLine ([System.Management.Automation.Language.Parser]::ParseInput($stub, [ref]$null, [ref]$null))
foreach ($name in "install.ps1", "uninstall.ps1") {
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Repo "agent\windows\$name"), [ref]$null, [ref]$errors)
    $real = Get-StartedLine $ast
    Expect ($errors.Count -eq 0 -and $real -and $real -eq $stubLine) "$name creates the started file like the stub"
    # Before it, only the param block and the error preference: nothing that can fail first
    $first = @($ast.EndBlock.Statements | Select-Object -First 2 | ForEach-Object { $_.Extent.Text })
    Expect ($first.Count -eq 2 -and $first[0] -match '^\$ErrorActionPreference' -and ($first[1] -replace '\s+', ' ') -eq $real) "$name runs it right after `$ErrorActionPreference"
}

$pkg = Join-Path $Work "pkg (1) & co"
New-Item -ItemType Directory -Path $pkg | Out-Null
Copy-Item -LiteralPath (Join-Path $Repo "agent\windows\install.cmd"), (Join-Path $Repo "agent\windows\uninstall.cmd") -Destination $pkg
$enter = Join-Path $Work "enter.txt"
Set-Content -LiteralPath $enter -Value @("", "", "") -Encoding ASCII

function Invoke-Cmd([string] $cmdExe, [string] $dir, [string] $cmd, [string] $cmdArgs, [int] $stubCode, [string] $name) {
    $env:STUB_CODE = "$stubCode"
    $out = Join-Path $Work "$name.out"
    $p = Start-Process -FilePath $cmdExe -ArgumentList "/d /s /c `"`"$dir\$cmd`" $cmdArgs`"" -WorkingDirectory $dir `
        -RedirectStandardOutput $out -RedirectStandardError "$out.err" -RedirectStandardInput $enter -NoNewWindow -PassThru
    $null = $p.Handle
    if (-not $p.WaitForExit(60000)) { throw "$name did not finish in 60 seconds" }
    $text = (Get-Content -Raw -LiteralPath $out) + (Get-Content -Raw -LiteralPath "$out.err")
    return @{ Code = $p.ExitCode; Out = "$text" }
}
function Run([string] $cmd, [string] $cmdArgs, [int] $stubCode, [string] $name) { Invoke-Cmd $env:ComSpec $pkg $cmd $cmdArgs $stubCode $name }
# The text of "pause" depends on the Windows language: take it from cmd itself
$pauseOut = Join-Path $Work "pause.out"
$p = Start-Process -FilePath $env:ComSpec -ArgumentList "/d /c pause" -RedirectStandardOutput $pauseOut -RedirectStandardInput $enter -NoNewWindow -PassThru
$null = $p.Handle
[void]$p.WaitForExit(30000)
$pause = (Get-Content -Raw -LiteralPath $pauseOut).Trim()
if (-not $pause) { throw "could not read the text of pause" }
function Paused([string] $text) { return $text.Contains($pause) }
function Left { @(Get-ChildItem -LiteralPath $env:TEMP -Filter "wlm-agent-*.started" -ErrorAction SilentlyContinue).Count }
$before = Left

# 1) script missing next to the .cmd (opened inside the zip)
$r = Run "install.cmd" "" 0 "i-missing"
Expect ($r.Code -eq 1 -and $r.Out -match "install.ps1 is not next to install.cmd" -and (Paused $r.Out)) "install.cmd: missing script -> message, pause, exit 1"
$r = Run "install.cmd" "/quiet" 0 "i-missing-q"
Expect ($r.Code -eq 1 -and -not (Paused $r.Out)) "install.cmd /quiet: missing script -> exit 1, no pause"
$r = Run "uninstall.cmd" "" 0 "u-missing"
Expect ($r.Code -eq 1 -and $r.Out -match "uninstall.ps1 is not next to uninstall.cmd" -and (Paused $r.Out)) "uninstall.cmd: missing script -> message, pause, exit 1"

# 2) the script runs: exit codes pass through, no extra message
Set-Content -LiteralPath (Join-Path $pkg "install.ps1") -Value $stub -Encoding ASCII
Set-Content -LiteralPath (Join-Path $pkg "uninstall.ps1") -Value $stub -Encoding ASCII
foreach ($c in 0, 1, 1223) {
    $r = Run "install.cmd" "" $c "i-ran-$c"
    Expect ($r.Code -eq $c -and $r.Out -match "stub ran: Interactive=True" -and $r.Out -notmatch "could not run" -and -not (Paused $r.Out)) "install.cmd: exit $c passed through, no extra message"
}
$r = Run "install.cmd" "/quiet" 5 "i-quiet-5"
Expect ($r.Code -eq 5 -and $r.Out -match "Interactive=False" -and $r.Out -notmatch "could not run") "install.cmd /quiet: exit 5 passed through"
$r = Run "install.cmd" "" 0 "i-cwd"
Expect ($r.Out -match [regex]::Escape("cwd=$env:SystemRoot") -and $r.Out -match "ps64=True") "install.cmd: PowerShell runs from %SystemRoot%, 64-bit"
$cmd32 = Join-Path $env:SystemRoot "SysWOW64\cmd.exe"
if (Test-Path -LiteralPath $cmd32) {
    $r = Invoke-Cmd $cmd32 $pkg "install.cmd" "/quiet" 3 "i-32"
    Expect ($r.Code -eq 3 -and $r.Out -match "ps64=True") "install.cmd from 32-bit cmd: 64-bit PowerShell, exit 3 passed through"
}
$r = Run "uninstall.cmd" "/quiet" 1 "u-quiet-1"
Expect ($r.Code -eq 1 -and $r.Out -match "Interactive=False RemoveData=True RemoveFluentBit=True") "uninstall.cmd /quiet: removes data and Fluent Bit, exit 1 passed through"
$r = Run "uninstall.cmd" "/quiet /keepdata" 0 "u-quiet-keep"
Expect ($r.Code -eq 0 -and $r.Out -match "Interactive=False RemoveData=False RemoveFluentBit=True") "uninstall.cmd /quiet /keepdata: keeps data"
$r = Run "uninstall.cmd" "" 1223 "u-ran"
Expect ($r.Code -eq 1223 -and $r.Out -match "Interactive=True RemoveData=True" -and $r.Out -notmatch "could not run|cannot find|batch file" -and -not (Paused $r.Out)) "uninstall.cmd: exit 1223 passed through, no extra message"
$r = Run "uninstall.cmd" "/bogus" 0 "u-bogus"
Expect ($r.Code -eq 87 -and $r.Out -notmatch "stub ran") "uninstall.cmd /bogus: 87, nothing run"

# 3) PowerShell cannot run the script: message and pause (interactive), non-zero without pause (/quiet)
Set-Content -LiteralPath (Join-Path $pkg "install.ps1") -Value 'param( $x' -Encoding ASCII
Set-Content -LiteralPath (Join-Path $pkg "uninstall.ps1") -Value 'param( $x' -Encoding ASCII
$r = Run "install.cmd" "" 0 "i-blocked"
Expect ($r.Code -ne 0 -and $r.Out -match "PowerShell could not run install.ps1" -and (Paused $r.Out)) "install.cmd: script did not run -> message, pause, non-zero"
$r = Run "install.cmd" "/quiet" 0 "i-blocked-q"
Expect ($r.Code -ne 0 -and $r.Out -notmatch "could not run" -and -not (Paused $r.Out)) "install.cmd /quiet: script did not run -> non-zero, no pause"
$r = Run "uninstall.cmd" "" 0 "u-blocked"
Expect ($r.Code -ne 0 -and $r.Out -match "PowerShell could not run uninstall.ps1" -and (Paused $r.Out)) "uninstall.cmd: script did not run -> message, pause, non-zero"

# 4) the installed copy deletes its own folder while it runs (as C:\Program Files\knuh-agent does): no cmd read error
$selfStub = $stub.Replace('exit [int]$env:STUB_CODE', 'Remove-Item -LiteralPath $PSScriptRoot -Recurse -Force; exit [int]$env:STUB_CODE')
foreach ($mode in "", "/quiet") {
    $self = Join-Path $Work ("self del" + $(if ($mode) { " quiet" } else { "" }))
    New-Item -ItemType Directory -Path $self | Out-Null
    Copy-Item -LiteralPath (Join-Path $Repo "agent\windows\uninstall.cmd") -Destination $self
    Set-Content -LiteralPath (Join-Path $self "uninstall.ps1") -Value $selfStub -Encoding ASCII
    $r = Invoke-Cmd $env:ComSpec $self "uninstall.cmd" $mode 4 "self-$($mode.Trim('/'))"
    Expect ($r.Code -eq 4 -and -not (Test-Path -LiteralPath $self) -and $r.Out -notmatch "cannot find|batch file|could not run" -and -not (Paused $r.Out)) "uninstall.cmd $mode deletes its own folder cleanly, exit 4 passed through (got $($r.Code))"
}
Expect ((Left) -eq $before) "no wlm-agent-*.started file left in TEMP"

Remove-Item -LiteralPath $Work -Recurse -Force
Write-Host "failures: $failures"
exit $failures
