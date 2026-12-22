@echo off
rem Removes the Log Monitor agent from this PC: the agent service, Fluent Bit when the agent package unpacked it,
rem C:\ProgramData\wlm-agent (config with the ingest API key, read positions, unsent logs) and the Settings > Apps entry.
rem   Double-click (or Settings > Apps > Uninstall): asks for administrator rights, lists what it removes, asks first.
rem   uninstall.cmd /quiet      no questions, no pause (GPO / SCCM: run as administrator or SYSTEM)
rem   uninstall.cmd /keepdata   keep C:\ProgramData\wlm-agent (a later reinstall then neither re-sends nor skips logs)
rem   Installed copy (stays after the package folder is deleted): "C:\Program Files\knuh-agent\uninstall.cmd"
rem   Exit code 0 = removed (or nothing to remove). Keep this file ASCII with CRLF line endings (cmd reads batch files in
rem   the OEM code page).
setlocal
set "HERE=%~dp0"
set "PSARGS=-RemoveFluentBit -RemoveData -Interactive"
set "QUIET="
:args
if "%~1"=="" goto run
if /i "%~1"=="/quiet" (
  set "PSARGS=%PSARGS:-Interactive=%"
  set "QUIET=1"
) else if /i "%~1"=="/keepdata" (
  set "PSARGS=%PSARGS:-RemoveData=%"
) else (
  echo [ERROR] Unknown option "%~1". Usage: uninstall.cmd [/quiet] [/keepdata]
  exit /b 87
)
shift
goto args
:run
if not exist "%HERE%uninstall.ps1" (
  echo [ERROR] uninstall.ps1 is not next to uninstall.cmd. Use the whole agent package folder, or Settings ^> Apps.
  if not defined QUIET pause
  exit /b 1
)
rem Full path, not "powershell" (cmd looks in the current folder first); 64-bit also from a 32-bit cmd: Sysnative.
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
rem uninstall.ps1 deletes C:\Program Files\knuh-agent, which can hold this very file, and cmd reads a batch file
rem line by line. "(goto)" leaves this batch file first; the rest of the line was already read and still runs.
rem The current directory moves out too: a folder that is some program's current directory cannot be deleted.
if defined QUIET goto quiet
rem uninstall.ps1 makes this new file first thing. Missing afterwards: PowerShell could not run it (an execution policy
rem set by Group Policy, AppLocker), its message is above, and the window waits so that it can be read. The variable is
rem set after "(goto)", which ends "setlocal" and would drop it.
rem The exit code of uninstall.ps1 must survive the check ("del" would leave 0): %ERRORLEVEL% in this line is expanded
rem when the line is read, before PowerShell runs, so "call" expands %%ERRORLEVEL%% again right after it, and the last
rem command of each branch hands that code on ("exit /b" outside a batch file would close a console window).
set "STARTED=%TEMP%\wlm-agent-%RANDOM%%RANDOM%.started"
if exist "%STARTED%" del "%STARTED%"
(goto) 2>nul & cd /d "%SystemRoot%" & set "WLM_AGENT_STARTED=%STARTED%" & "%PS%" -NoProfile -ExecutionPolicy Bypass -File "%HERE%uninstall.ps1" %PSARGS% & call set "WLM_AGENT_CODE=%%ERRORLEVEL%%" & if exist "%STARTED%" (del "%STARTED%" & call "%ComSpec%" /d /c exit %%WLM_AGENT_CODE%%) else (echo. & echo [ERROR] PowerShell could not run uninstall.ps1, see the message above. Nothing was removed. & pause & call "%ComSpec%" /d /c exit %%WLM_AGENT_CODE%%)
:quiet
(goto) 2>nul & cd /d "%SystemRoot%" & "%PS%" -NoProfile -ExecutionPolicy Bypass -File "%HERE%uninstall.ps1" %PSARGS%
