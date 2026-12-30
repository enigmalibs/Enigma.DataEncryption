@echo off
rem Builds the NuGet package of Enigma.DataEncryption into artifacts\, at the root of the repository,
rem from a cmd prompt: it runs pack.ps1, beside this script, with no PowerShell execution policy in
rem the way.
rem
rem pack.ps1 cleans the repository first (git clean -dxf: every file git does not track is deleted).
rem Its help says the rest: powershell -NoProfile -Command "Get-Help .\packaging\pack.ps1 -Full"

setlocal

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0pack.ps1"

rem pack.ps1's exit code is the script's, so a failed pack fails the script.
exit /b %ERRORLEVEL%
