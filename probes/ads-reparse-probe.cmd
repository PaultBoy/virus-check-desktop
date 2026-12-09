@echo off
rem Creates a file with a named alternate data stream and a junction inside
rem the guest or box. The probe is the evidence; the snapshot must record both
rem and must not follow the junction to C:\Windows.
set F=%TEMP%\vcd-ads.txt
echo data > "%F%"
echo hidden > "%F%:secret"
mklink /J "%TEMP%\vcd-junction" "C:\Windows" >nul 2>&1
timeout /t 2 /nobreak >nul
