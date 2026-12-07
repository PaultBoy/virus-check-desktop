@echo off
rem Negative probe: ordinary file and command work that the behavior rules must
rem not report. Expected result: zero findings.
rem
rem   vcd detonate probes\benign-probe.cmd --backend sandboxie
setlocal
set "PROBE=%TEMP%\vcd-benign"
if not exist "%PROBE%" mkdir "%PROBE%"
echo hello > "%PROBE%\note.txt"
whoami > "%PROBE%\whoami.txt"
dir "%PROBE%" >nul
powershell.exe -NoProfile -Command "Get-Date | Out-Null" >nul 2>&1
endlocal
