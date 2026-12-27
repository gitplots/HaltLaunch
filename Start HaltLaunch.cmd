@rem HaltLaunch first start: double-click this file after you extract the ZIP. It installs nothing by itself.
@rem Step 1: it removes the "downloaded from the internet" mark, only from the folders HaltLaunch, app, setup and docs next to this file.
@rem Step 2: it opens the guided setup in PowerShell with -ExecutionPolicy RemoteSigned for that window only; your PC's policy is not changed.
@rem A script file that is still marked as downloaded is still refused. You can read the setup first: setup\Start-HaltLaunchSetup.ps1
@echo off
set "HALTLAUNCH_ROOT=%~dp0"
if not exist "%~dp0HaltLaunch\HaltLaunch.psd1" goto missing
@rem Windows PowerShell must find its own modules: this clears the module folder list for this window only, so it is built afresh.
set "PSModulePath="
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy RemoteSigned -Command "foreach ($f in 'HaltLaunch','app','setup','docs') { $p = Join-Path $env:HALTLAUNCH_ROOT $f; if (Test-Path -LiteralPath $p) { Get-ChildItem -LiteralPath $p -Recurse -File | Unblock-File -ErrorAction SilentlyContinue } }"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0setup\Start-HaltLaunchSetup.ps1"
if errorlevel 1 goto failed
exit /b 0

:missing
echo Extract the ZIP first (right-click, Extract All), then double-click this file in the extracted folder.
pause
exit /b 1

:failed
echo HaltLaunch could not start. If this PC is managed by an organisation, its script rules may forbid it.
pause
exit /b 1
