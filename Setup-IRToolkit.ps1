#Requires -Version 5.1

<#
==============================================================================
Setup-IRToolkit.ps1
==============================================================================
.SYNOPSIS
    Build the IR working directory and tools directory, then populate the tools
    directory with Tacos-IR-Tools, Sysinternals, Zimmerman tools, and portable
    Notepad++, Trilium Notes, forhunt-viewer, Hindsight, and Wireshark.

.DESCRIPTION
    Prompts for the IR working directory, the IR tools directory, and which
    tool sets to install. Creates:
      - _IR                           Working directory (always created)
      - _IR-TOOLS                     Tools directory (created if any tool is selected)
          - Tacos-IR-Tools            Raw files downloaded from the public repo
          - Sysinternals              SysinternalsSuite.zip from Microsoft
          - Zimmerman                 Tools pulled by Get-ZimmermanTools.ps1
          - NotepadPP                 Notepad++ portable (x64 or arm64 zip)
          - Trilium                   Trilium Notes portable (windows-x64 zip)
          - ForhuntViewer             forhunt-viewer portable (windows-x86_64 zip)
          - Hindsight                 hindsight.exe and hindsight_gui.exe (Windows)
          - Wireshark                 Wireshark PortableApps package (x64)
    A tool subfolder is only created when that tool set is selected.
    Downloads retry up to 3 times. Each tool set is checked after install.

.NOTES
    Input : IR directory (default $env:USERPROFILE\_IR)
            IR tools directory (default $env:USERPROFILE\_IR-Tools)
    Output: <IR-TOOLS>\Tacos-IR-Tools, <IR-TOOLS>\Sysinternals, <IR-TOOLS>\Zimmerman,
            <IR-TOOLS>\NotepadPP, <IR-TOOLS>\Trilium, <IR-TOOLS>\ForhuntViewer,
            <IR-TOOLS>\Hindsight, <IR-TOOLS>\Wireshark
    Admin : not required
    Safety: writes only under the chosen directories; PATH, shortcuts, and git
            settings are not touched; git is not used or required
    Option: Zimmerman .NET builds are set by $ZimmermanNetVer (4, 10, or 0)
    Source: Tacos-IR-Tools file list comes from the public GitHub tree API
            (unauthenticated, 60 requests per hour per IP). Notepad++, Trilium,
            forhunt-viewer, and Hindsight each use one more API call to resolve
            the latest release.
    Wireshark: the PortableApps package comes from wireshark.org (no published
            digest, so it is not hash-verified). Its installer shows a short
            wizard; click through it. Live capture needs Npcap on the host, which
            this script does not install. Hindsight EXEs are PyInstaller builds
            that Windows Defender may flag.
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
$WiresharkUrl       = 'https://www.wireshark.org/download/win64/WiresharkPortable64_latest.paf.exe'
# 4 = .NET Framework builds, 10 = .NET 10 builds, 0 = both
$ZimmermanNetVer    = 10

Clear-Host
Write-Host
Write-Host "========================================" -ForegroundColor Cyan
Write-Host " IR Toolkit Setup" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host

Write-Host "[*] Gathering configuration..." -ForegroundColor Cyan
$DefaultIRDir = "$env:USERPROFILE\_IR"
$DefaultIRToolsDir = "$env:USERPROFILE\_IR-Tools"

$IRDir           = Read-Default 'Where do you want your IR directory to live?'        $DefaultIRDir
$IRToolsRoot     = Read-Default 'Where do you want your IR tools directory to live?'  $DefaultIRToolsDir
$GetZimmerman    = Read-Default 'Do you want to download Zimmerman tools? (y/n)'      $true
$GetSysinternals = Read-Default 'Do you want to download SysInternals suite? (y/n)'   $true
$GetIRTools      = Read-Default 'Do you want to download Tacos-IR-Tools? (y/n)'       $true

Write-Host
Write-Host "The following apps are all portable, open source, free, and my preferred tools for IR." -ForegroundColor Magenta
Write-Host "  - Notepad++ is for viewing various coding languages." -ForegroundColor Magenta
Write-Host "  - Trilium is a hierarchy based note-taking software (similar to CherryTree)." -ForegroundColor Magenta
Write-Host "  - Forhunt-Viewer is a forensic tool for viewing many types of files, including evtx, `$MFT, `$J, prefetch, Zimmerman output, registry hives, and .ost/.pst files." -ForegroundColor Magenta
Write-Host "  - Hindsight parses Chromium and Firefox browser artifacts into a timeline." -ForegroundColor Magenta
Write-Host "  - Wireshark is a packet capture and protocol analyzer (PortableApps package; Npcap is needed for live capture and would need to be installed separately)." -ForegroundColor Magenta
Write-Host

$GetNotepadPP     = Read-Default 'Do you want to download portable Notepad++? (y/n)'        $true
$GetTrilium       = Read-Default 'Do you want to download portable Trilium Notes? (y/n)'     $true
$GetForhuntViewer = Read-Default 'Do you want to download portable forhunt-viewer? (y/n)'    $true
$GetHindsight     = Read-Default 'Do you want to download Hindsight? (y/n)'                  $true
$GetWireshark     = Read-Default 'Do you want to download portable Wireshark? (y/n)'         $true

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
$NotepadPPDir    = Join-Path $IRToolsRoot 'NotepadPP'
$TriliumDir      = Join-Path $IRToolsRoot 'Trilium'
$ForhuntViewerDir = Join-Path $IRToolsRoot 'ForhuntViewer'
$HindsightDir    = Join-Path $IRToolsRoot 'Hindsight'
$WiresharkDir    = Join-Path $IRToolsRoot 'Wireshark'
#endregion

#region SECTION 2: HELPER FUNCTIONS
# ==============================================================================
# SECTION 2: HELPER FUNCTIONS
# Download a file with retries and a basic size check. Resolve and verify
# GitHub release assets.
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

function Get-GitHubReleaseAsset {
    param([string]$Owner, [string]$Repo, [string]$NamePattern)
    # Latest release metadata; pick the first asset whose name matches the regex
    $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Owner/$Repo/releases/latest" -Headers @{ Accept = 'application/vnd.github+json' }
    $Asset = $Release.assets | Where-Object { $_.name -match $NamePattern } | Select-Object -First 1
    if (-not $Asset) { throw "no asset matching '$NamePattern' in latest $Owner/$Repo release ($($Release.tag_name))" }
    $Asset
}

function Test-AssetDigest {
    param($Asset, [string]$Path)
    # GitHub publishes 'sha256:<hex>' per asset; fail on mismatch
    if ($Asset.digest -notmatch '^sha256:(?<h>[0-9a-fA-F]{64})$') {
        Write-Host "  [!] No SHA256 digest published for $($Asset.name); hash not verified" -ForegroundColor Yellow
        return
    }
    $Actual = (Get-FileHash -Path $Path -Algorithm SHA256).Hash
    if ($Actual -ne $Matches.h) { throw "SHA256 mismatch for $($Asset.name): expected $($Matches.h), got $Actual" }
    Write-Host "  SHA256 verified: $($Asset.name)" -ForegroundColor Gray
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
$DirsToCreate.Add("$IRDir\KAPES")
if ($GetZimmerman -or $GetSysinternals -or $GetIRTools -or $GetNotepadPP -or $GetTrilium -or $GetForhuntViewer -or $GetHindsight -or $GetWireshark) { $DirsToCreate.Add($IRToolsRoot) }
if ($GetIRTools)       { $DirsToCreate.Add($IRToolsDir) }
if ($GetSysinternals)  { $DirsToCreate.Add($SysinternalsDir) }
if ($GetZimmerman)     { $DirsToCreate.Add($ZimmermanDir) }
if ($GetNotepadPP)     { $DirsToCreate.Add($NotepadPPDir) }
if ($GetTrilium)       { $DirsToCreate.Add($TriliumDir) }
if ($GetForhuntViewer) { $DirsToCreate.Add($ForhuntViewerDir) }
if ($GetHindsight)     { $DirsToCreate.Add($HindsightDir) }
if ($GetWireshark)     { $DirsToCreate.Add($WiresharkDir) }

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
        $RepoFiles = @($Tree.tree | Where-Object { $_.type -eq 'blob' -and $_.path -notlike '.git*' -and $_.path -notlike 'README*' -and $_.path -notlike 'LICENSE*' -and $_.path -ne 'Setup-IRToolkit.ps1' })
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

#region SECTION 7: NOTEPAD++ PORTABLE
# ==============================================================================
# SECTION 7: NOTEPAD++ PORTABLE
# Resolve the latest release, download the portable zip for this CPU, verify the
# SHA256 digest, and extract into the NotepadPP folder.
# ==============================================================================
Write-Host
Write-Host "[*] Notepad++ (portable)..." -ForegroundColor Cyan
if (-not $GetNotepadPP) {
    Write-Host "[!] Skipped Notepad++" -ForegroundColor Yellow
}
else {
    $TempNppZip = Join-Path $env:TEMP 'npp.portable.zip'
    try {
        $NppArch  = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'x64' }
        $NppAsset = Get-GitHubReleaseAsset -Owner 'notepad-plus-plus' -Repo 'notepad-plus-plus' -NamePattern "^npp\.[\d.]+\.portable\.$NppArch\.zip$"
        Get-FileWithRetry -Uri $NppAsset.browser_download_url -OutFile $TempNppZip -Label $NppAsset.name
        Test-AssetDigest -Asset $NppAsset -Path $TempNppZip
        Write-Host "  Extracting to $NotepadPPDir..." -ForegroundColor Gray
        Expand-Archive -Path $TempNppZip -DestinationPath $NotepadPPDir -Force

        if (-not (Get-ChildItem $NotepadPPDir -Filter notepad++.exe -Recurse | Select-Object -First 1)) {
            throw "extraction finished but notepad++.exe was not found in $NotepadPPDir"
        }
        Write-Host "[+] Installed Notepad++ ($($NppAsset.name)) to $NotepadPPDir" -ForegroundColor Green
    }
    catch {
        Write-Host "[!] Could not install Notepad++: $_" -ForegroundColor Yellow
    }
    finally {
        Remove-Item $TempNppZip -ErrorAction SilentlyContinue
    }
}
#endregion

#region SECTION 8: TRILIUM NOTES PORTABLE
# ==============================================================================
# SECTION 8: TRILIUM NOTES PORTABLE
# Resolve the latest TriliumNext release, download the windows-x64 zip, verify the
# SHA256 digest, extract, and write a launcher that keeps data next to the app.
# ==============================================================================
Write-Host
Write-Host "[*] Trilium Notes (portable)..." -ForegroundColor Cyan
if (-not $GetTrilium) {
    Write-Host "[!] Skipped Trilium Notes" -ForegroundColor Yellow
}
else {
    $TempTriliumZip = Join-Path $env:TEMP 'trilium.windows-x64.zip'
    try {
        $TriliumAsset = Get-GitHubReleaseAsset -Owner 'TriliumNext' -Repo 'Trilium' -NamePattern '^TriliumNotes-v[\d.]+(-[\w.]+)?-windows-x64\.zip$'
        Get-FileWithRetry -Uri $TriliumAsset.browser_download_url -OutFile $TempTriliumZip -Label "$($TriliumAsset.name) (~220 MB)"
        Test-AssetDigest -Asset $TriliumAsset -Path $TempTriliumZip
        Write-Host "  Extracting to $TriliumDir..." -ForegroundColor Gray
        Expand-Archive -Path $TempTriliumZip -DestinationPath $TriliumDir -Force

        $TriliumExe = Get-ChildItem $TriliumDir -Filter trilium.exe -Recurse | Select-Object -First 1
        if (-not $TriliumExe) { throw "extraction finished but trilium.exe was not found in $TriliumDir" }

        # Launcher: keep the Trilium database in <Trilium>\trilium-data instead of %APPDATA%
        $RelExe   = $TriliumExe.FullName.Substring($TriliumDir.TrimEnd('\').Length + 1)
        $Launcher = Join-Path $TriliumDir 'Start-Trilium-Portable.cmd'
        @(
            '@echo off'
            'set "TRILIUM_DATA_DIR=%~dp0trilium-data"'
            "start `"`" `"%~dp0$RelExe`""
        ) | Set-Content -Path $Launcher -Encoding ASCII

        Write-Host "[+] Installed Trilium ($($TriliumAsset.name)) to $TriliumDir" -ForegroundColor Green
        Write-Host "    Launch with: $Launcher" -ForegroundColor Gray
    }
    catch {
        Write-Host "[!] Could not install Trilium Notes: $_" -ForegroundColor Yellow
    }
    finally {
        Remove-Item $TempTriliumZip -ErrorAction SilentlyContinue
    }
}
#endregion

#region SECTION 9: FORHUNT-VIEWER PORTABLE
# ==============================================================================
# SECTION 9: FORHUNT-VIEWER PORTABLE
# Resolve the latest 0xRD/forhunt-viewer release, download the windows-x86_64
# zip, verify the SHA256 digest, and extract into the ForhuntViewer folder.
# Builds are unsigned; SmartScreen may prompt on first launch.
# ==============================================================================
Write-Host
Write-Host "[*] forhunt-viewer (portable)..." -ForegroundColor Cyan
if (-not $GetForhuntViewer) {
    Write-Host "[!] Skipped forhunt-viewer" -ForegroundColor Yellow
}
elseif ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') {
    Write-Host "[!] Skipped forhunt-viewer: upstream publishes windows-x86_64 only" -ForegroundColor Yellow
}
else {
    $TempFhvZip = Join-Path $env:TEMP 'forhunt-viewer.windows-x86_64.zip'
    try {
        $FhvAsset = Get-GitHubReleaseAsset -Owner '0xRD' -Repo 'forhunt-viewer' -NamePattern '^forhunt-viewer-[\d.]+-windows-x86_64\.zip$'
        Get-FileWithRetry -Uri $FhvAsset.browser_download_url -OutFile $TempFhvZip -Label $FhvAsset.name
        Test-AssetDigest -Asset $FhvAsset -Path $TempFhvZip
        Write-Host "  Extracting to $ForhuntViewerDir..." -ForegroundColor Gray
        Expand-Archive -Path $TempFhvZip -DestinationPath $ForhuntViewerDir -Force

        $FhvExe = Get-ChildItem $ForhuntViewerDir -Filter 'forhunt-viewer*.exe' -Recurse | Select-Object -First 1
        if (-not $FhvExe) { throw "extraction finished but forhunt-viewer*.exe was not found in $ForhuntViewerDir" }
        Write-Host "[+] Installed forhunt-viewer ($($FhvAsset.name)) to $ForhuntViewerDir" -ForegroundColor Green
        Write-Host "    Executable: $($FhvExe.FullName)" -ForegroundColor Gray
    }
    catch {
        Write-Host "[!] Could not install forhunt-viewer: $_" -ForegroundColor Yellow
    }
    finally {
        Remove-Item $TempFhvZip -ErrorAction SilentlyContinue
    }
}
#endregion

#region SECTION 10: HINDSIGHT
# ==============================================================================
# SECTION 10: HINDSIGHT
# Resolve the latest RyanDFIR/hindsight release, download hindsight.exe (command
# line) and hindsight_gui.exe (web UI), and verify each SHA256 digest. The EXEs
# are PyInstaller builds; Windows Defender may flag them.
# ==============================================================================
Write-Host
Write-Host "[*] Hindsight..." -ForegroundColor Cyan
if (-not $GetHindsight) {
    Write-Host "[!] Skipped Hindsight" -ForegroundColor Yellow
}
elseif ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') {
    Write-Host "[!] Skipped Hindsight: upstream publishes x64 Windows EXEs only" -ForegroundColor Yellow
}
else {
    try {
        foreach ($HsName in 'hindsight.exe', 'hindsight_gui.exe') {
            $HsAsset = Get-GitHubReleaseAsset -Owner 'RyanDFIR' -Repo 'hindsight' -NamePattern "^$([regex]::Escape($HsName))$"
            $HsPath  = Join-Path $HindsightDir $HsName
            Get-FileWithRetry -Uri $HsAsset.browser_download_url -OutFile $HsPath -Label $HsAsset.name
            Test-AssetDigest -Asset $HsAsset -Path $HsPath
        }

        foreach ($HsName in 'hindsight.exe', 'hindsight_gui.exe') {
            if (-not (Test-Path (Join-Path $HindsightDir $HsName))) { throw "$HsName was not found in $HindsightDir" }
        }
        Write-Host "[+] Installed Hindsight to $HindsightDir" -ForegroundColor Green
        Write-Host "    Web UI: hindsight_gui.exe, then browse to http://localhost:8080" -ForegroundColor Gray
    }
    catch {
        Write-Host "[!] Could not install Hindsight: $_" -ForegroundColor Yellow
    }
}
#endregion

#region SECTION 11: WIRESHARK PORTABLE
# ==============================================================================
# SECTION 11: WIRESHARK PORTABLE
# Download the Wireshark PortableApps package (x64) from wireshark.org and run
# it with /DESTINATION so it unpacks under the Wireshark folder. The installer
# is not silent: a short wizard appears. The download has no published digest,
# so it is not hash-verified. Live capture needs Npcap on the host.
# ==============================================================================
Write-Host
Write-Host "[*] Wireshark (portable)..." -ForegroundColor Cyan
if (-not $GetWireshark) {
    Write-Host "[!] Skipped Wireshark" -ForegroundColor Yellow
}
elseif ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') {
    Write-Host "[!] Skipped Wireshark: the PortableApps package is x64 only" -ForegroundColor Yellow
}
else {
    $TempWsExe = Join-Path $env:TEMP 'WiresharkPortable64_latest.paf.exe'
    try {
        Get-FileWithRetry -Uri $WiresharkUrl -OutFile $TempWsExe -Label 'WiresharkPortable64 (~80 MB)'
        Write-Host "  Running the PortableApps installer. Click through the wizard." -ForegroundColor Gray
        # /DESTINATION needs a trailing backslash; the installer adds its own app folder
        $WsArgs = '/DESTINATION="{0}\"' -f $WiresharkDir.TrimEnd('\')
        Start-Process -FilePath $TempWsExe -ArgumentList $WsArgs -Wait

        $WsExe = Get-ChildItem $WiresharkDir -Filter 'Wireshark*.exe' -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -in 'WiresharkPortable64.exe', 'Wireshark.exe' } | Select-Object -First 1
        if (-not $WsExe) { throw "the installer finished but Wireshark was not found in $WiresharkDir (wizard cancelled?)" }
        Write-Host "[+] Installed Wireshark to $WiresharkDir" -ForegroundColor Green
        Write-Host "    Executable: $($WsExe.FullName)" -ForegroundColor Gray
    }
    catch {
        Write-Host "[!] Could not install Wireshark: $_" -ForegroundColor Yellow
    }
    finally {
        Remove-Item $TempWsExe -ErrorAction SilentlyContinue
    }
}
#endregion

#region SECTION 12: SUMMARY
# ==============================================================================
# SECTION 12: SUMMARY
# Print the folder locations that were set up and the .NET runtime note.
# ==============================================================================
Write-Host
Write-Host "========================================" -ForegroundColor Cyan
Write-Host " IR Toolkit Setup Complete!" -ForegroundColor Green
Write-Host "========================================" -ForegroundColor Cyan
Write-Host

Write-Host "IR Directory:     " -ForegroundColor White -NoNewline
Write-Host $IRDir -ForegroundColor Yellow
if ($GetZimmerman -or $GetSysinternals -or $GetIRTools -or $GetNotepadPP -or $GetTrilium -or $GetForhuntViewer -or $GetHindsight -or $GetWireshark) {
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
if ($GetNotepadPP) {
    Write-Host "Notepad++:        " -ForegroundColor White -NoNewline
    Write-Host $NotepadPPDir -ForegroundColor Yellow
}
if ($GetTrilium) {
    Write-Host "Trilium:          " -ForegroundColor White -NoNewline
    Write-Host $TriliumDir -ForegroundColor Yellow
}
if ($GetForhuntViewer) {
    Write-Host "forhunt-viewer:   " -ForegroundColor White -NoNewline
    Write-Host $ForhuntViewerDir -ForegroundColor Yellow
}
if ($GetHindsight) {
    Write-Host "Hindsight:        " -ForegroundColor White -NoNewline
    Write-Host $HindsightDir -ForegroundColor Yellow
}
if ($GetWireshark) {
    Write-Host "Wireshark:        " -ForegroundColor White -NoNewline
    Write-Host $WiresharkDir -ForegroundColor Yellow
}
Write-Host

# The .NET 10 builds will not run without the matching Desktop Runtime
if ($GetZimmerman -and $ZimmermanNetVer -ne 4) {
    Write-Host "  Note: Zimmerman .NET $ZimmermanNetVer builds need the .NET $ZimmermanNetVer Desktop Runtime installed" -ForegroundColor Yellow
    Write-Host
}

# Wireshark captures nothing without a capture driver on the host
if ($GetWireshark) {
    Write-Host "  Note: Wireshark live capture needs Npcap installed on the host" -ForegroundColor Yellow
    Write-Host
}

Pause
#endregion
