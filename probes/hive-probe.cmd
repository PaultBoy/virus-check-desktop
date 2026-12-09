@echo off
rem Writes a Run value so the box RegHive snapshot has a persistence key to
rem find without mounting the hive on the host.
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v VcdHiveProbe /t REG_SZ /d "cmd.exe /c calc.exe" /f >nul 2>&1
timeout /t 2 /nobreak >nul
