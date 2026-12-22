#Requires -Version 5.1

<#
==============================================================================
Setup-IRToolkit.ps1
==============================================================================
.SYNOPSIS
    Build an IR directory and download Tacos-IR-Tools, SysInternals, and
    Zimmerman tools into it.

.DESCRIPTION
    Prompts for where the IR directory should live and which tool sets to
    download. Creates the directory with three subfolders and fills them:
      - Tacos-IR-Tools  Repo zip from GitHub (git is not required)
      - SysInternals    SysinternalsSuite.zip from Microsoft
      - Zimmerman       Tools pulled by Get-ZimmermanTools.ps1
    Downloads retry up to 3 times. Each tool set is checked after install.

.NOTES
    Input : IR directory path (default ~\_IR-Tools, resolved to the user profile)
    Output: <IR>\Tacos-IR-Tools, <IR>\SysInternals, <IR>\Zimmerman
    Admin : not required
    Safety: writes only under the chosen IR directory and the temp folder;
            PATH, shortcuts, and git settings are not touched
    Option: Zimmerman .NET builds are set by $ZimmermanNetVer (4, 10, or 0)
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
# Set download sources and retry behavior, then ask for the IR directory and
# which tool sets to download.
# ==============================================================================
$ErrorActionPreference = 'Stop'

# Skip the slow progress bar and the script-execution prompt in Windows PowerShell 5.1
$PSDefaultParameterValues['Invoke-WebRequest:UseBasicParsing'] = $true
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$DownloadRetries    = 3
$GitHubUser         = 'PostWarTacos'
$IRToolsRepo        = 'Tacos-IR-Tools'
$IRToolsBranch      = 'main'
$IRToolsZipUrl      = "https://github.com/$GitHubUser/$IRToolsRepo/archive/refs/heads/$IRToolsBranch.zip"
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
$DefaultIRDir = Join-Path $env:USERPROFILE '_IR-Tools'

$IRDir           = Read-Default 'Where do you want your IR directory to live?'  $DefaultIRDir
$GetZimmerman    = Read-Default 'Do you want to download Zimmerman tools? (y/n)'      $true
$GetSysinternals = Read-Default 'Do you want to download SysInternals suite? (y/n)'    $true
$GetIRTools      = Read-Default 'Do you want to download Tacos-IR-Tools? (y/n)'        $true

# Expand a leading ~ because .NET path calls do not
if ($IRDir -match '^~(?=$|[\\/])') { $IRDir = $env:USERPROFILE + $IRDir.Substring(1) }
try {
    $IRDir = [System.IO.Path]::GetFullPath($IRDir)
}
catch {
    Write-Host "[!] Invalid path: $_" -ForegroundColor Red
    Read-Host "Press Enter to exit"
    exit 1
}
Write-Host "[+] IR directory: $IRDir" -ForegroundColor Green

$IRToolsDir      = Join-Path $IRDir 'Tacos-IR-Tools'
$SysinternalsDir = Join-Path $IRDir 'SysInternals'
$ZimmermanDir    = Join-Path $IRDir 'Zimmerman'
#endregion

#region SECTION 2: HELPER FUNCTIONS
# ==============================================================================
# SECTION 2: HELPER FUNCTIONS
# Download a file with retries and a basic size check.
# ==============================================================================
function Get-FileWithRetry {
    param([string]$Uri, [string]$OutFile, [string]$Label)
    for ($Attempt = 1; $Attempt -le $DownloadRetries; $Attempt++) {
        try {
            Write-Host "  Downloading $Label (attempt $Attempt of $DownloadRetries)..." -ForegroundColor Gray
            Invoke-WebRequest -Uri $Uri -OutFile $OutFile
            # A missing or zero-byte file counts as a failed download
            if (-not (Test-Path $OutFile) -or (Get-Item $OutFile).Length -eq 0) {
                throw "Downloaded file is missing or empty"
            }
            return
        }
        catch {
            # Out of retries: let the caller handle it
            if ($Attempt -eq $DownloadRetries) { throw }
            Write-Host "[!] Attempt $Attempt failed: $_" -ForegroundColor Yellow
            Start-Sleep -Seconds 5
        }
    }
}
#endregion

#region SECTION 3: DIRECTORY STRUCTURE
# ==============================================================================
# SECTION 3: DIRECTORY STRUCTURE
# Create the IR directory and its three subfolders. Existing folders are kept.
# ==============================================================================
Write-Host
Write-Host "[*] Creating directory structure..." -ForegroundColor Cyan
foreach ($Dir in @($IRDir, $IRToolsDir, $SysinternalsDir, $ZimmermanDir)) {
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
# Download the repo as a zip (no git), unwrap the top-level folder GitHub adds,
# and copy the contents into the Tacos-IR-Tools folder.
# ==============================================================================
Write-Host
Write-Host "[*] Tacos-IR-Tools..." -ForegroundColor Cyan
if (-not $GetIRTools) {
    Write-Host "[!] Skipped Tacos-IR-Tools" -ForegroundColor Yellow
}
else {
    $TempIRZip     = Join-Path $env:TEMP "$IRToolsRepo-$IRToolsBranch.zip"
    $TempIRExtract = Join-Path $env:TEMP "$IRToolsRepo-extract"
    try {
        Get-FileWithRetry -Uri $IRToolsZipUrl -OutFile $TempIRZip -Label $IRToolsRepo
        Write-Host "  Extracting to $IRToolsDir..." -ForegroundColor Gray

        # Start from a clean extract folder so old runs cannot leak in
        if (Test-Path $TempIRExtract) { Remove-Item $TempIRExtract -Recurse -Force }
        Expand-Archive -Path $TempIRZip -DestinationPath $TempIRExtract -Force

        # GitHub zips wrap everything in one <repo>-<branch> folder
        $InnerDir = Get-ChildItem -Path $TempIRExtract -Directory | Select-Object -First 1
        if (-not $InnerDir) { throw "Unexpected archive layout" }
        Copy-Item -Path (Join-Path $InnerDir.FullName '*') -Destination $IRToolsDir -Recurse -Force

        $IRFileCount = (Get-ChildItem $IRToolsDir -Recurse -File | Measure-Object).Count
        if ($IRFileCount -eq 0) { throw "no files were extracted to $IRToolsDir" }
        Write-Host "[+] Installed $IRToolsRepo to $IRToolsDir ($IRFileCount files)" -ForegroundColor Green
    }
    catch {
        Write-Host "[!] Could not install $IRToolsRepo`: $_" -ForegroundColor Yellow
    }
    finally {
        Remove-Item $TempIRZip -ErrorAction SilentlyContinue
        Remove-Item $TempIRExtract -Recurse -Force -ErrorAction SilentlyContinue
    }
}
#endregion

#region SECTION 5: SYSINTERNALS SUITE
# ==============================================================================
# SECTION 5: SYSINTERNALS SUITE
# Download SysinternalsSuite.zip and extract it into the SysInternals folder.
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
# Print the final folder locations and the .NET runtime note.
# ==============================================================================
Write-Host
Write-Host "========================================" -ForegroundColor Cyan
Write-Host " IR Toolkit Setup Complete!" -ForegroundColor Green
Write-Host "========================================" -ForegroundColor Cyan
Write-Host

Write-Host "IR Directory:     " -ForegroundColor White -NoNewline
Write-Host $IRDir -ForegroundColor Yellow
Write-Host "Tacos-IR-Tools:   " -ForegroundColor White -NoNewline
Write-Host $IRToolsDir -ForegroundColor Yellow
Write-Host "SysInternals:     " -ForegroundColor White -NoNewline
Write-Host $SysinternalsDir -ForegroundColor Yellow
Write-Host "Zimmerman:        " -ForegroundColor White -NoNewline
Write-Host $ZimmermanDir -ForegroundColor Yellow
Write-Host

# The .NET 10 builds will not run without the matching Desktop Runtime
if ($GetZimmerman -and $ZimmermanNetVer -ne 4) {
    Write-Host "  Note: Zimmerman .NET $ZimmermanNetVer builds need the .NET $ZimmermanNetVer Desktop Runtime installed" -ForegroundColor Yellow
    Write-Host
}

Read-Host "Press Enter to exit"
#endregion
