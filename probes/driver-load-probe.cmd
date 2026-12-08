@echo off
rem Loads a signed Windows driver from %TEMP% so the guest reports a driver
rem load from a user-writable folder. The driver object name may already exist,
rem so the start can fail; the load attempt is the evidence.
copy /y C:\Windows\System32\drivers\beep.sys %TEMP%\vcd-beep.sys >nul 2>&1
sc create VcdBeepBin type= kernel start= demand binPath= %TEMP%\vcd-beep.sys >nul 2>&1
sc start VcdBeepBin >nul 2>&1
timeout /t 3 /nobreak >nul
sc stop VcdBeepBin >nul 2>&1
