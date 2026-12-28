@echo off
rem Log Monitor agent installer for offline (air-gapped) PCs.
rem   Double-click: asks for administrator rights (Windows prompt) when needed, installs, waits for Enter.
rem   GPO / SCCM (run as administrator or SYSTEM): install.cmd /quiet   (no questions, no pause)
rem   Reads settings.json (server, port, API key) and installs Fluent Bit from the fluent-bit folder if needed.
rem   Remove later: Settings > Apps > the agent > Uninstall, or uninstall.cmd (GPO / SCCM: uninstall.cmd /quiet).
rem   Exit code 0 = installed. Keep this file ASCII with CRLF line endings (cmd reads batch files in the OEM code page).
setlocal
rem Before any "cd": %~dp0 of a batch file started by a relative name follows the current folder
set "HERE=%~dp0"
set "QUIET="
if /i "%~1"=="/quiet" set "QUIET=1"
if not exist "%HERE%install.ps1" (
  echo [ERROR] install.ps1 is not next to install.cmd. Extract the whole package zip to a folder and run install.cmd there.
  if not defined QUIET pause
  exit /b 1
)
rem Not from the package folder: cmd looks for "powershell" in the current folder before PATH, and other accounts may be
rem able to add files there. 64-bit PowerShell also from a 32-bit cmd (SCCM can start one): Sysnative.
cd /d "%SystemRoot%"
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
if defined QUIET goto quiet
rem install.ps1 makes this new file first thing. Missing afterwards: PowerShell could not run it (an execution policy set by
rem Group Policy, AppLocker), its message is above, and this window waits so that it can be read.
set "WLM_AGENT_STARTED=%TEMP%\wlm-agent-%RANDOM%%RANDOM%.started"
if exist "%WLM_AGENT_STARTED%" del "%WLM_AGENT_STARTED%"
"%PS%" -NoProfile -ExecutionPolicy Bypass -File "%HERE%install.ps1" -Interactive
set "CODE=%ERRORLEVEL%"
if exist "%WLM_AGENT_STARTED%" (
  del "%WLM_AGENT_STARTED%"
) else (
  echo.
  echo [ERROR] PowerShell could not run install.ps1, see the message above. Nothing was installed.
  pause
)
exit /b %CODE%
:quiet
"%PS%" -NoProfile -ExecutionPolicy Bypass -File "%HERE%install.ps1"
rem On its own line: %ERRORLEVEL% inside an if / else block is read before the block runs
exit /b %ERRORLEVEL%
