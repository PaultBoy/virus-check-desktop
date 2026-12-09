@echo off
rem Exercises the phase 5 rules that do not need elevation: MSBuild proxy
rem execution, a version.dll copy loaded from a user folder, and SMB/RPC
rem connection attempts. Failed scans are not claimed by the report.
setlocal
set "DIR=%TEMP%\vcd-leftover"
mkdir "%DIR%" 2>nul

> "%DIR%\vcd.proj" echo ^<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003"^>
>> "%DIR%\vcd.proj" echo   ^<Target Name="Build"^>^<Message Text="vcd" /^>
>> "%DIR%\vcd.proj" echo     ^<Exec Command="ping -n 4 127.0.0.1" /^>^</Target^>
>> "%DIR%\vcd.proj" echo ^</Project^>

set "MSBUILD=%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe"
if not exist "%MSBUILD%" set "MSBUILD=%SystemRoot%\Microsoft.NET\Framework\v4.0.30319\MSBuild.exe"
if exist "%MSBUILD%" "%MSBUILD%" "%DIR%\vcd.proj" /t:Build /nologo >nul 2>&1

copy /y "%SystemRoot%\System32\version.dll" "%DIR%\version.dll" >nul 2>&1
> "%DIR%\load.ps1" echo $path = Join-Path $env:TEMP 'vcd-leftover\version.dll'
>> "%DIR%\load.ps1" echo $signature = '[DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr LoadLibrary(string path);'
>> "%DIR%\load.ps1" echo $type = Add-Type -MemberDefinition $signature -Name Native -Namespace Vcd -PassThru
>> "%DIR%\load.ps1" echo [void]$type::LoadLibrary($path)
if exist "%DIR%\version.dll" powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%DIR%\load.ps1" >nul 2>&1

powershell -NoProfile -Command "$targets=@('192.0.2.10','192.0.2.11','192.0.2.12'); foreach($t in $targets){$c=New-Object Net.Sockets.TcpClient; try{$r=$c.BeginConnect($t,445,$null,$null); [void]$r.AsyncWaitHandle.WaitOne(300)}catch{}; $c.Close()}" >nul 2>&1

ping -n 3 127.0.0.1 >nul
endlocal
