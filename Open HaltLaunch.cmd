@rem HaltLaunch: double-click this file and it opens the HaltLaunch app. It installs nothing and changes nothing.
@rem It starts app\Start-HaltLaunchApp.ps1 in PowerShell with -ExecutionPolicy RemoteSigned for that window only; your PC's policy is not changed.
@rem First time in this folder? Double-click "Start HaltLaunch.cmd" instead: it removes the "downloaded from the internet" mark and opens the guided setup.
@rem This window stays open while the app is open, so that a refusal can be read. The Desktop and Start menu icons open the app without it.
@echo off
if not exist "%~dp0app\Start-HaltLaunchApp.ps1" goto missing
@rem Windows PowerShell must find its own modules: this clears the module folder list for this window only, so it is built afresh.
set "PSModulePath="
echo HaltLaunch is opening. This window closes when you close HaltLaunch.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0app\Start-HaltLaunchApp.ps1"
if errorlevel 1 goto failed
exit /b 0

:missing
echo The HaltLaunch app is not in this folder. Extract the whole ZIP first (right-click, Extract All), then double-click this file in the extracted folder.
pause
exit /b 1

:failed
echo HaltLaunch did not open. If you have not yet double-clicked "Start HaltLaunch.cmd" in this folder, do that first.
echo If this PC is managed by an organisation, its script rules may forbid it.
pause
exit /b 1
