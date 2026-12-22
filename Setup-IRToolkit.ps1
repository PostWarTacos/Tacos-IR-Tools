#Requires -Version 5.1

<#
==============================================================================
Setup-IRToolkit.ps1
==============================================================================
.SYNOPSIS
    Build the IR working directory and tools directory, then populate the tools
    directory with Tacos-IR-Tools, Sysinternals, and Zimmerman tools.

.DESCRIPTION
    Prompts for the IR working directory, the IR tools directory, and which
    tool sets to install. Creates:
      - _IR                           Working directory (always created)
      - _IR-TOOLS                     Tools directory (created if any tool is selected)
          - Tacos-IR-Tools            Raw files downloaded from the public repo
          - Sysinternals              SysinternalsSuite.zip from Microsoft
          - Zimmerman                 Tools pulled by Get-ZimmermanTools.ps1
    A tool subfolder is only created when that tool set is selected.
    Downloads retry up to 3 times. Each tool set is checked after install.

.NOTES
<<<<<<< HEAD
    Input : IR directory path (default ~\_IR-Tools, resolved to the user profile)
    Output: <IR>\Tacos-IR-Tools, <IR>\SysInternals, <IR>\Zimmerman
=======
    Input : IR directory (default $env:USERPROFILE\_IR)
            IR tools directory (default $env:USERPROFILE\_IR-TOOLS)
    Output: <IR-TOOLS>\Tacos-IR-Tools, <IR-TOOLS>\Sysinternals, <IR-TOOLS>\Zimmerman
>>>>>>> 5f061c8c9fcd515780a2128e4c65c452be9a6925
    Admin : not required
    Safety: writes only under the chosen directories; PATH, shortcuts, and git
            settings are not touched; git is not used or required
    Option: Zimmerman .NET builds are set by $ZimmermanNetVer (4, 10, or 0)
    Source: Tacos-IR-Tools file list comes from the public GitHub tree API
            (unauthenticated, 60 requests per hour per IP)
#>

#region SECTION 0: Prompt helper
function Read-Default {
    param([string]$Prompt, $Default)
    # Prompt with the default shown; strip quotes pasted from Explorer
    $r = ([string](Read-Host "$Prompt [$Default]")).Trim().Trim('"', "'")
    if ([string]::IsNullOrWhiteSpace($r)) { return $Default }
    # Coerce the answer to the type of the default
    if ($Default -is [bool]) { return ($r -match '^(1|true|t|y|yes)$') }
    if ($Default -is [int])  { return [int]$r }
    return $r
}
#endregion

#region SECTION 1: CONFIGURATION AND PROMPTS
# ==============================================================================
# SECTION 1: CONFIGURATION AND PROMPTS
# Set download sources and retry behavior, then ask for the IR directory, the
# IR tools directory, and which tool sets to install.
# ==============================================================================
$ErrorActionPreference = 'Stop'

# Skip the slow progress bar and the script-execution prompt in Windows PowerShell 5.1
$PSDefaultParameterValues['Invoke-WebRequest:UseBasicParsing'] = $true
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$DownloadRetries    = 3
$IRToolsOwner       = 'PostWarTacos'
$IRToolsRepo        = 'Tacos-IR-Tools'
$IRToolsBranch      = 'main'
$IRToolsTreeUrl     = "https://api.github.com/repos/$IRToolsOwner/$IRToolsRepo/git/trees/$IRToolsBranch`?recursive=1"
$IRToolsRawBase     = "https://raw.githubusercontent.com/$IRToolsOwner/$IRToolsRepo/$IRToolsBranch"
$SysinternalsUrl    = 'https://download.sysinternals.com/files/SysinternalsSuite.zip'
$ZimmermanScriptUrl = 'https://raw.githubusercontent.com/EricZimmerman/Get-ZimmermanTools/master/Get-ZimmermanTools.ps1'
# 4 = .NET Framework builds, 10 = .NET 10 builds, 0 = both
$ZimmermanNetVer    = 10

Clear-Host
Write-Host
Write-Host "========================================" -ForegroundColor Cyan
Write-Host " IR Toolkit Setup" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host

Write-Host "[*] Gathering configuration..." -ForegroundColor Cyan
<<<<<<< HEAD
$DefaultIRDir = Join-Path $env:USERPROFILE '_IR-Tools'
=======
$DefaultIRDir      = Join-Path $env:USERPROFILE '_IR'
$DefaultIRToolsDir = Join-Path $env:USERPROFILE '_IR-TOOLS'
>>>>>>> 5f061c8c9fcd515780a2128e4c65c452be9a6925

$IRDir           = Read-Default 'Where do you want your IR directory to live?'        $DefaultIRDir
$IRToolsRoot     = Read-Default 'Where do you want your IR tools directory to live?'  $DefaultIRToolsDir
$GetZimmerman    = Read-Default 'Do you want to download Zimmerman tools? (y/n)'      $true
$GetSysinternals = Read-Default 'Do you want to download SysInternals suite? (y/n)'   $true
$GetIRTools      = Read-Default 'Do you want to download Tacos-IR-Tools? (y/n)'       $true

# Expand a leading ~ because .NET path calls do not
foreach ($PathVar in 'IRDir', 'IRToolsRoot') {
    $PathVal = Get-Variable -Name $PathVar -ValueOnly
    if ($PathVal -match '^~(?=$|[\\/])') { $PathVal = $env:USERPROFILE + $PathVal.Substring(1) }
    try {
        Set-Variable -Name $PathVar -Value ([System.IO.Path]::GetFullPath($PathVal))
    }
    catch {
        Write-Host "[!] Invalid path '$PathVal': $_" -ForegroundColor Red
        Read-Host "Press Enter to exit"
        exit 1
    }
}
Write-Host "[+] IR directory: $IRDir" -ForegroundColor Green
Write-Host "[+] IR tools directory: $IRToolsRoot" -ForegroundColor Green

$IRToolsDir      = Join-Path $IRToolsRoot 'Tacos-IR-Tools'
$SysinternalsDir = Join-Path $IRToolsRoot 'Sysinternals'
$ZimmermanDir    = Join-Path $IRToolsRoot 'Zimmerman'
#endregion

#region SECTION 2: HELPER FUNCTIONS
# ==============================================================================
# SECTION 2: HELPER FUNCTIONS
# Download a file with retries and a basic size check.
# ==============================================================================
function Get-FileWithRetry {
    param([string]$Uri, [string]$OutFile, [string]$Label, [switch]$Quiet)
    for ($Attempt = 1; $Attempt -le $DownloadRetries; $Attempt++) {
        try {
            if (-not $Quiet) {
                Write-Host "  Downloading $Label (attempt $Attempt of $DownloadRetries)..." -ForegroundColor Gray
            }
            Invoke-WebRequest -Uri $Uri -OutFile $OutFile
            # A missing file counts as a failed download; zero-byte files are valid for repo files
            if (-not (Test-Path $OutFile)) {
                throw "Downloaded file is missing"
            }
            return
        }
        catch {
            # Out of retries: let the caller handle it
            if ($Attempt -eq $DownloadRetries) { throw }
            Write-Host "[!] Attempt $Attempt failed for $Label`: $_" -ForegroundColor Yellow
            Start-Sleep -Seconds 5
        }
    }
}
#endregion

#region SECTION 3: DIRECTORY STRUCTURE
# ==============================================================================
# SECTION 3: DIRECTORY STRUCTURE
# Always create the IR directory. Create the tools directory and a tool
# subfolder only for the tool sets that were selected. Existing folders are kept.
# ==============================================================================
Write-Host
Write-Host "[*] Creating directory structure..." -ForegroundColor Cyan

$DirsToCreate = [System.Collections.Generic.List[string]]::new()
$DirsToCreate.Add($IRDir)
if ($GetZimmerman -or $GetSysinternals -or $GetIRTools) { $DirsToCreate.Add($IRToolsRoot) }
if ($GetIRTools)      { $DirsToCreate.Add($IRToolsDir) }
if ($GetSysinternals) { $DirsToCreate.Add($SysinternalsDir) }
if ($GetZimmerman)    { $DirsToCreate.Add($ZimmermanDir) }

foreach ($Dir in $DirsToCreate) {
    try {
        if (-not (Test-Path $Dir)) {
            New-Item -Path $Dir -ItemType Directory -Force | Out-Null
            Write-Host "[+] Created: $Dir" -ForegroundColor Green
        }
        else {
            Write-Host "[+] Exists: $Dir" -ForegroundColor Green
        }
    }
    catch {
        Write-Host "[!] Could not create $Dir`: $_" -ForegroundColor Red
        Read-Host "Press Enter to exit"
        exit 1
    }
}
#endregion

#region SECTION 4: TACOS-IR-TOOLS
# ==============================================================================
# SECTION 4: TACOS-IR-TOOLS
# List every file in the public repo with the GitHub tree API, then download
# each one from raw.githubusercontent.com into the Tacos-IR-Tools folder. Repo
# folders are rebuilt locally. Git metadata files (.git*) are skipped.
# ==============================================================================
Write-Host
Write-Host "[*] Tacos-IR-Tools..." -ForegroundColor Cyan
if (-not $GetIRTools) {
    Write-Host "[!] Skipped Tacos-IR-Tools" -ForegroundColor Yellow
}
else {
    try {
        Write-Host "  Listing files in $IRToolsRepo ($IRToolsBranch)..." -ForegroundColor Gray
        $Tree = Invoke-RestMethod -Uri $IRToolsTreeUrl -Headers @{ Accept = 'application/vnd.github+json' }
        if ($Tree.truncated) { throw "repo file list was truncated by the API" }

        # Files only; folders are rebuilt from the file paths
        $RepoFiles = @($Tree.tree | Where-Object { $_.type -eq 'blob' -and $_.path -notlike '.git*' })
        if ($RepoFiles.Count -eq 0) { throw "repo file list is empty" }

        $FileIndex  = 0
        $FileErrors = 0
        foreach ($RepoFile in $RepoFiles) {
            $FileIndex++
            # Escape each path segment so spaces and symbols survive in the URL
            $UrlPath   = ($RepoFile.path -split '/' | ForEach-Object { [uri]::EscapeDataString($_) }) -join '/'
            $LocalPath = Join-Path $IRToolsDir ($RepoFile.path -replace '/', '\')
            Write-Host ("  [{0}/{1}] {2}" -f $FileIndex, $RepoFiles.Count, $RepoFile.path) -ForegroundColor Gray
            try {
                [void][System.IO.Directory]::CreateDirectory((Split-Path -Path $LocalPath -Parent))
                Get-FileWithRetry -Uri "$IRToolsRawBase/$UrlPath" -OutFile $LocalPath -Label $RepoFile.path -Quiet
            }
            catch {
                # Record the failure and keep going
                $FileErrors++
                Write-Host "[!] Failed: $($RepoFile.path): $_" -ForegroundColor Yellow
            }
        }

        $IRFileCount = (Get-ChildItem $IRToolsDir -Recurse -File | Measure-Object).Count
        if ($IRFileCount -eq 0) { throw "no files were downloaded to $IRToolsDir" }
        if ($FileErrors -gt 0) {
            Write-Host "[!] Installed $IRToolsRepo to $IRToolsDir with $FileErrors failed file(s) ($IRFileCount downloaded)" -ForegroundColor Yellow
        }
        else {
            Write-Host "[+] Installed $IRToolsRepo to $IRToolsDir ($IRFileCount files)" -ForegroundColor Green
        }
    }
    catch {
        Write-Host "[!] Could not install $IRToolsRepo`: $_" -ForegroundColor Yellow
    }
}
#endregion

#region SECTION 5: SYSINTERNALS SUITE
# ==============================================================================
# SECTION 5: SYSINTERNALS SUITE
# Download SysinternalsSuite.zip and extract it into the Sysinternals folder.
# ==============================================================================
Write-Host
Write-Host "[*] Sysinternals Suite..." -ForegroundColor Cyan
if (-not $GetSysinternals) {
    Write-Host "[!] Skipped Sysinternals Suite" -ForegroundColor Yellow
}
else {
    $TempSysinternalsZip = Join-Path $env:TEMP 'SysinternalsSuite.zip'
    try {
        Get-FileWithRetry -Uri $SysinternalsUrl -OutFile $TempSysinternalsZip -Label 'Sysinternals Suite (several hundred MB)'
        Write-Host "  Extracting to $SysinternalsDir..." -ForegroundColor Gray
        Expand-Archive -Path $TempSysinternalsZip -DestinationPath $SysinternalsDir -Force

        # Confirm the extract produced tools
        if (-not (Get-ChildItem $SysinternalsDir -Filter *.exe | Select-Object -First 1)) {
            throw "extraction finished but no tools were found in $SysinternalsDir"
        }
        Write-Host "[+] Installed Sysinternals Suite to $SysinternalsDir" -ForegroundColor Green
    }
    catch {
        Write-Host "[!] Could not install Sysinternals Suite: $_" -ForegroundColor Yellow
    }
    finally {
        Remove-Item $TempSysinternalsZip -ErrorAction SilentlyContinue
    }
}
#endregion

#region SECTION 6: ZIMMERMAN TOOLS
# ==============================================================================
# SECTION 6: ZIMMERMAN TOOLS
# Download Get-ZimmermanTools.ps1 and run it against the Zimmerman folder.
# ==============================================================================
Write-Host
Write-Host "[*] Eric Zimmerman tools..." -ForegroundColor Cyan
if (-not $GetZimmerman) {
    Write-Host "[!] Skipped Zimmerman tools" -ForegroundColor Yellow
}
else {
    try {
        $ZimmermanScript = Join-Path $ZimmermanDir 'Get-ZimmermanTools.ps1'
        Write-Host "  Downloading Get-ZimmermanTools.ps1..." -ForegroundColor Gray
        Invoke-WebRequest -Uri $ZimmermanScriptUrl -OutFile $ZimmermanScript

        Write-Host "  Running Get-ZimmermanTools.ps1 (.NET $ZimmermanNetVer builds)..." -ForegroundColor Gray
        # -NoUpdate: otherwise the downloader can replace itself and stop before fetching any tools
        & $ZimmermanScript -Dest $ZimmermanDir -NetVersion $ZimmermanNetVer -NoUpdate

        # Confirm the downloader produced tools
        if (-not (Get-ChildItem $ZimmermanDir -Filter *.exe -Recurse | Select-Object -First 1)) {
            throw "the downloader finished but no tools were found in $ZimmermanDir"
        }
        Write-Host "[+] Zimmerman tools installed to $ZimmermanDir (any failed downloads are listed above)" -ForegroundColor Green
    }
    catch {
        Write-Host "[!] Could not install Zimmerman tools: $_" -ForegroundColor Yellow
    }
}
#endregion

#region SECTION 7: SUMMARY
# ==============================================================================
# SECTION 7: SUMMARY
# Print the folder locations that were set up and the .NET runtime note.
# ==============================================================================
Write-Host
Write-Host "========================================" -ForegroundColor Cyan
Write-Host " IR Toolkit Setup Complete!" -ForegroundColor Green
Write-Host "========================================" -ForegroundColor Cyan
Write-Host

Write-Host "IR Directory:     " -ForegroundColor White -NoNewline
Write-Host $IRDir -ForegroundColor Yellow
if ($GetZimmerman -or $GetSysinternals -or $GetIRTools) {
    Write-Host "IR Tools:         " -ForegroundColor White -NoNewline
    Write-Host $IRToolsRoot -ForegroundColor Yellow
}
if ($GetIRTools) {
    Write-Host "Tacos-IR-Tools:   " -ForegroundColor White -NoNewline
    Write-Host $IRToolsDir -ForegroundColor Yellow
}
if ($GetSysinternals) {
    Write-Host "Sysinternals:     " -ForegroundColor White -NoNewline
    Write-Host $SysinternalsDir -ForegroundColor Yellow
}
if ($GetZimmerman) {
    Write-Host "Zimmerman:        " -ForegroundColor White -NoNewline
    Write-Host $ZimmermanDir -ForegroundColor Yellow
}
Write-Host

# The .NET 10 builds will not run without the matching Desktop Runtime
if ($GetZimmerman -and $ZimmermanNetVer -ne 4) {
    Write-Host "  Note: Zimmerman .NET $ZimmermanNetVer builds need the .NET $ZimmermanNetVer Desktop Runtime installed" -ForegroundColor Yellow
    Write-Host
}

Read-Host "Press Enter to exit"
#endregion
