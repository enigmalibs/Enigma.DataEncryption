#Requires -Version 5.1
<#
.SYNOPSIS
    Builds the NuGet package of Enigma.DataEncryption.

.DESCRIPTION
    Writes it to artifacts\, at the root of the repository. Runs, from wherever it is started:

        1. git clean -dxf    deletes every file git does not track, ignored ones included
                             (bin\, obj\, artifacts\, .vs\, and any new file not yet added)
        2. dotnet pack       the library in Release

    The version is the <Version> of the project. It pushes nothing: docs\RELEASE.md has the rest of a
    release.

    git and the .NET 10 SDK must be on the PATH. Everything is checked before anything is deleted.

.EXAMPLE
    .\packaging\pack.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File packaging\pack.ps1

    Windows PowerShell's default policy refuses to run local scripts; this runs this one without
    changing the policy. pack.bat, beside this script, does the same from a cmd prompt.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$library = 'Enigma.DataEncryption'

function Stop-Pack([string] $Reason, [int] $ExitCode = 1) {
    [Console]::Error.WriteLine("pack: $Reason")
    exit $ExitCode
}

function Write-Step([string] $Text) {
    Write-Host ''
    Write-Host "==> $Text" -ForegroundColor Cyan
}

# Resolved from this script rather than the current directory, so it runs from anywhere.
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$project = Join-Path $root "src/$library/$library.csproj"
$artifacts = Join-Path $root 'artifacts'

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Stop-Pack 'git is not on the PATH: install Git for Windows.'
}

if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) {
    Stop-Pack 'dotnet is not on the PATH: install the .NET 10 SDK.'
}

# In a copy without its own .git, inside another repository, git clean would delete the sources.
# Asked through .git rather than git rev-parse: Windows PowerShell 5.1 turns what a native command
# writes to a redirected stderr into a terminating error.
if (-not (Test-Path -LiteralPath (Join-Path $root '.git'))) {
    Stop-Pack "$root is not the root of a git repository."
}

# XmlDocument.Load honours the file's UTF-8 encoding, which Get-Content would read as ANSI.
$xml = New-Object System.Xml.XmlDocument
$xml.Load($project)
$node = $xml.SelectSingleNode('/Project/PropertyGroup/Version')

if ($null -eq $node) {
    Stop-Pack "$library.csproj has no <Version>."
}

$version = $node.InnerText.Trim()

# dotnet takes the SDK version from the global.json above the current directory.
Push-Location -LiteralPath $root
try {
    Write-Step 'Cleaning the repository: git clean -dxf'
    & git clean -dxf
    if ($LASTEXITCODE -ne 0) {
        Stop-Pack "git clean failed (exit code $LASTEXITCODE). Is a file open in another program?" $LASTEXITCODE
    }

    Write-Step "Packing $library $version"
    & dotnet pack $project -c Release -o $artifacts
    if ($LASTEXITCODE -ne 0) {
        Stop-Pack "$library could not be packed (exit code $LASTEXITCODE)." $LASTEXITCODE
    }
}
finally {
    Pop-Location
}

Write-Step "Package in $artifacts"
Get-ChildItem -LiteralPath $artifacts | ForEach-Object { Write-Host $_.Name }
