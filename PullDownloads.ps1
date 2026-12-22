<#
==============================================================================
PullDownloads.ps1
==============================================================================
.SYNOPSIS
    Combine NirSoft BrowserDownloadsView CSVs from many KAPE scans into one
    chronological download timeline.

.DESCRIPTION
    Looks under each KAPE scan folder for module_output\WebBrowsers (1 to 3
    levels below the input root) and reads every BrowserDownloadsView*.csv
    it finds. Each row is normalized:
      - Host label from the scan folder, user name from the profile path
      - Start, end, and server-modified times converted to UTC strings
      - Download size parsed to a number
      - If the downloaded file was also captured by KAPE (target_output, tout,
        or Targets), it is hashed in place (SHA256 and SHA1, one read pass)
    All rows from all hosts are sorted newest first by start time and written
    to a single CSV.

.NOTES
    Input : KAPE root with per-host scans (default "$env:USERPROFILE\_IR\KAPES")
    Output: WebBrowser_Downloads.csv (default "$env:USERPROFILE\_IR\out")
    Admin : not required
    Safety: read-only; captured files are opened with shared read access
    Option: 'Succeeded only' drops Canceled and other non-Succeeded rows
#>

#region VARIABLE BLOCK
# ==============================================================================
# VARIABLE BLOCK
# Prompt for KAPE root and combined CSV output path (press Enter for defaults).
# ==============================================================================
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

$DefaultInputDir = "$env:USERPROFILE\_IR\KAPES"
$DefaultOutDir   = "$env:USERPROFILE\_IR\out"

$KapeRoot           = Read-Default 'INPUT folder containing per-host KAPE output'                $DefaultInputDir
$OutDir             = Read-Default 'OUTPUT folder for the combined downloads CSV'                $DefaultOutDir
$WebBrowsersSubPath = Read-Default 'Subfolder under each KAPE scan that holds browser module output' 'module_output\WebBrowsers'
$CsvFileFilter      = Read-Default 'Include filter for the BrowserDownloadsView CSV file names'  'BrowserDownloadsView*.csv'
$SucceededOnly      = Read-Default "Keep only 'Succeeded' downloads? (true = drop Canceled)"     $false

$OutputCsvPath = Join-Path $OutDir 'WebBrowser_Downloads.csv'
#endregion

#region SECTION 1: VALIDATION AND OFFLINE KAPE DISCOVERY
# ==============================================================================
# SECTION 1: VALIDATION AND OFFLINE KAPE DISCOVERY
# Verify local paths and locate module_output\WebBrowsers folders (1-3 levels).
# ==============================================================================
if (-not (Test-Path -LiteralPath $KapeRoot -PathType Container)) {
    throw "Local KAPE directory not found: '$KapeRoot'"
}

# Normalize the root so later substring math on paths is reliable
$ResolvedKapeRoot = (Resolve-Path -LiteralPath $KapeRoot).ProviderPath.TrimEnd('\')

$OutputParentDir = Split-Path -Path $OutputCsvPath -Parent
if ($OutputParentDir) {
    [void][System.IO.Directory]::CreateDirectory($OutputParentDir)
}

# Scan folders may sit 1, 2, or 3 levels below the root (host, case\host, or batch\case\host)
$SearchDepths = @(
    (Join-Path -Path $ResolvedKapeRoot -ChildPath "*\$WebBrowsersSubPath"),
    (Join-Path -Path $ResolvedKapeRoot -ChildPath "*\*\$WebBrowsersSubPath"),
    (Join-Path -Path $ResolvedKapeRoot -ChildPath "*\*\*\$WebBrowsersSubPath")
)

$WebBrowserDirs = @(
    Get-Item -Path $SearchDepths -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.PSIsContainer } |
        Select-Object -ExpandProperty FullName -Unique
)

if ($WebBrowserDirs.Count -eq 0) {
    Write-Warning "No '$WebBrowsersSubPath' folders found under '$ResolvedKapeRoot'."
    return
}

# Collect every matching CSV from every browser-output folder
$CsvFiles = [System.Collections.Generic.List[System.IO.FileInfo]]::new()
foreach ($BrowserDir in $WebBrowserDirs) {
    Get-ChildItem -LiteralPath $BrowserDir -Filter $CsvFileFilter -File -Force -ErrorAction SilentlyContinue |
        ForEach-Object { $CsvFiles.Add($_) }
}

Write-Host ("Found {0:N0} '{1}' file(s) across {2:N0} KAPE scan(s)." -f `
    $CsvFiles.Count, $CsvFileFilter, $WebBrowserDirs.Count)

if ($CsvFiles.Count -eq 0) {
    return
}
#endregion

#region SECTION 2: HELPER FUNCTIONS
# ==============================================================================
# SECTION 2: HELPER FUNCTIONS
# Normalize NirSoft GMT timestamps, byte counts, user/host names, and hashes.
# ==============================================================================
$EnUsCulture = [System.Globalization.CultureInfo]::GetCultureInfo('en-US')
$InvCulture  = [System.Globalization.CultureInfo]::InvariantCulture
# NirSoft exports GMT, so treat unmarked times as UTC
$UtcStyle    = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor `
               [System.Globalization.DateTimeStyles]::AdjustToUniversal

# Parse a timestamp string to a UTC datetime, or $null if it cannot be parsed
function ConvertTo-SortableUtc {
    param([string]$TimeText)
    if ([string]::IsNullOrWhiteSpace($TimeText)) { return $null }
    $CleanText = $TimeText.Trim()
    $ParsedDt  = [datetime]::MinValue
    # Try en-US first (NirSoft default), then the local culture, then invariant
    foreach ($Cult in @($EnUsCulture, [System.Globalization.CultureInfo]::CurrentCulture, $InvCulture)) {
        if ([datetime]::TryParse($CleanText, $Cult, $UtcStyle, [ref]$ParsedDt)) {
            return $ParsedDt
        }
    }
    return $null
}

# Strip thousands separators and units from a size string and return an int64, or $null
function ConvertTo-Int64OrNull {
    param([string]$SizeText)
    if ([string]::IsNullOrWhiteSpace($SizeText)) { return $null }
    $DigitsOnly = $SizeText -replace '[^\d]', ''
    if ([string]::IsNullOrEmpty($DigitsOnly)) { return $null }
    [int64]$ParsedSize = 0
    if ([int64]::TryParse($DigitsOnly, [ref]$ParsedSize)) {
        return $ParsedSize
    }
    return $null
}

# Host label = the scan folder's path relative to the KAPE root
function Get-ScanHostLabel {
    param(
        [string]$ScanRootPath,
        [string]$KapeBaseRoot
    )
    $Rel = $ScanRootPath.Substring($KapeBaseRoot.Length).TrimStart('\')
    if ([string]::IsNullOrWhiteSpace($Rel)) {
        return (Split-Path -Path $ScanRootPath -Leaf)
    }
    return $Rel
}

# Pull the user name from a ...\Users\<name>\... path (the last match wins)
function Get-ProfileUser {
    param(
        [string]$FullTargetPath,
        [string]$ProfilePath
    )
    foreach ($Candidate in @($FullTargetPath, $ProfilePath)) {
        if ([string]::IsNullOrWhiteSpace($Candidate)) { continue }
        $MatchesFound = [regex]::Matches($Candidate, '(?i)(?:^|[\\/])Users[\\/]([^\\/]+)(?:[\\/]|$)')
        if ($MatchesFound.Count -gt 0) {
            return $MatchesFound[$MatchesFound.Count - 1].Groups[1].Value
        }
    }
    return ''
}

# Last folder name of a path (the browser profile name)
function Get-LeafFolder {
    param([string]$FolderPath)
    if ([string]::IsNullOrWhiteSpace($FolderPath)) { return '' }
    $Trimmed = $FolderPath.TrimEnd('\', '/')
    $Idx = $Trimmed.LastIndexOfAny([char[]]@('\', '/'))
    if ($Idx -ge 0 -and $Idx -lt ($Trimmed.Length - 1)) {
        return $Trimmed.Substring($Idx + 1)
    }
    return $Trimmed
}

# Map an endpoint path like C:\Users\x\file.exe to its copy inside the KAPE collection, if any
function Resolve-KapeCapturedFile {
    param(
        [string]$ScanRootPath,
        [string]$EndpointFullPath
    )
    if ([string]::IsNullOrWhiteSpace($EndpointFullPath)) { return $null }
    if ($EndpointFullPath -match '^([A-Za-z]):[\\/](.+)$') {
        $DriveLetter = $Matches[1].ToUpperInvariant()
        $SubPath     = $Matches[2]
        # KAPE stores captures under a drive-letter folder inside one of these roots
        $CandidateRoots = @(
            $ScanRootPath,
            (Join-Path -Path $ScanRootPath -ChildPath 'target_output'),
            (Join-Path -Path $ScanRootPath -ChildPath 'tout'),
            (Join-Path -Path $ScanRootPath -ChildPath 'Targets')
        )
        foreach ($BaseCandidate in $CandidateRoots) {
            $MappedPath = [System.IO.Path]::Combine($BaseCandidate, $DriveLetter, $SubPath)
            if ([System.IO.File]::Exists($MappedPath)) {
                return $MappedPath
            }
        }
    }
    return $null
}

# Single read pass: SHA256 and SHA1 are fed from the same buffer.
function Get-OfflineFileHashes {
    param([string]$LiteralFilePath)
    $Sha256Inc  = [System.Security.Cryptography.IncrementalHash]::CreateHash([System.Security.Cryptography.HashAlgorithmName]::SHA256)
    $Sha1Inc    = [System.Security.Cryptography.IncrementalHash]::CreateHash([System.Security.Cryptography.HashAlgorithmName]::SHA1)
    $FileStream = $null
    try {
        $FileStream = [System.IO.File]::Open(
            $LiteralFilePath,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::ReadWrite
        )
        # 1 MB buffer feeds both hashers
        $Buffer = [byte[]]::new(1048576)
        while (($BytesRead = $FileStream.Read($Buffer, 0, $Buffer.Length)) -gt 0) {
            $Sha256Inc.AppendData($Buffer, 0, $BytesRead)
            $Sha1Inc.AppendData($Buffer, 0, $BytesRead)
        }
        return @{
            SHA256 = [System.BitConverter]::ToString($Sha256Inc.GetHashAndReset()).Replace('-', '')
            SHA1   = [System.BitConverter]::ToString($Sha1Inc.GetHashAndReset()).Replace('-', '')
        }
    }
    finally {
        if ($null -ne $FileStream) { $FileStream.Dispose() }
        $Sha256Inc.Dispose()
        $Sha1Inc.Dispose()
    }
}
#endregion

#region SECTION 3: PARSE BROWSERDOWNLOADSVIEW CSVS
# ==============================================================================
# SECTION 3: PARSE BROWSERDOWNLOADSVIEW CSVS
# Collect all download rows across all PCs with live progress reporting.
# ==============================================================================
$Stopwatch    = [System.Diagnostics.Stopwatch]::StartNew()
$AllDownloads = [System.Collections.Generic.List[object]]::new()
$HostCounts   = @{}
$EmptyCsvs    = 0
$ReadErrors   = 0
$HashErrors   = 0
# Each captured file is hashed once, even if several rows point to it
$HashCache    = @{}

$CsvIndex = 0
$CsvTotal = $CsvFiles.Count

try {
    foreach ($CsvFile in $CsvFiles) {
        $CsvIndex++
        $Pct = [Math]::Min(100, [int](($CsvIndex / $CsvTotal) * 100))

        # CSV sits in <scan>\module_output\WebBrowsers, so the scan root is two levels up
        $ModuleOutDir = Split-Path -Path $CsvFile.DirectoryName -Parent
        $ScanRootDir  = Split-Path -Path $ModuleOutDir -Parent
        $HostLabel    = Get-ScanHostLabel -ScanRootPath $ScanRootDir -KapeBaseRoot $ResolvedKapeRoot

        Write-Progress -Id 1 -Activity 'Parsing KAPE BrowserDownloadsView CSVs' `
            -Status ("Scan {0:N0}/{1:N0} ({2}) | Rows collected: {3:N0}" -f `
                $CsvIndex, $CsvTotal, $HostLabel, $AllDownloads.Count) `
            -PercentComplete $Pct

        if ($CsvFile.Length -eq 0) {
            $EmptyCsvs++
            continue
        }

        $CsvRecords = $null
        try {
            $CsvRecords = @(Import-Csv -LiteralPath $CsvFile.FullName -Encoding UTF8 -ErrorAction Stop)
        }
        catch {
            $ReadErrors++
            Write-Warning "Failed reading '$($CsvFile.FullName)': $($_.Exception.Message)"
            continue
        }

        if ($CsvRecords.Count -eq 0) {
            $EmptyCsvs++
            continue
        }

        # The first header can carry a BOM, so find the real 'Filename' column name
        $FilenameHeader = 'Filename'
        foreach ($Prop in $CsvRecords[0].PSObject.Properties) {
            if ($Prop.Name.Trim([char]0xFEFF).Trim() -ieq 'Filename') {
                $FilenameHeader = $Prop.Name
                break
            }
        }

        foreach ($Row in $CsvRecords) {
            $StateVal = ([string]$Row.'Download State').Trim()
            if ($SucceededOnly -and $StateVal -ine 'Succeeded') { continue }

            $EndpointPath = ([string]$Row.'Full Path Filename').Trim()
            $ProfPath     = ([string]$Row.'Browser Profile Path').Trim()
            $RawStart     = ([string]$Row.'Start Time').Trim()
            $RawEnd       = ([string]$Row.'End Time').Trim()
            $RawSrvMod    = ([string]$Row.'Server Modified Time').Trim()

            $StartDt  = ConvertTo-SortableUtc -TimeText $RawStart
            $EndDt    = ConvertTo-SortableUtc -TimeText $RawEnd
            $SrvModDt = ConvertTo-SortableUtc -TimeText $RawSrvMod

            # In-place read-only hash if the binary happens to exist inside KAPE (cached per file)
            $CapturedPath = Resolve-KapeCapturedFile -ScanRootPath $ScanRootDir -EndpointFullPath $EndpointPath
            $FoundInKape  = ($null -ne $CapturedPath)
            $Sha256Val    = ''
            $Sha1Val      = ''

            if ($FoundInKape) {
                if ($HashCache.ContainsKey($CapturedPath)) {
                    $Hashes = $HashCache[$CapturedPath]
                }
                else {
                    try {
                        $Hashes = Get-OfflineFileHashes -LiteralFilePath $CapturedPath
                    }
                    catch {
                        # Record blank hashes and keep going
                        $HashErrors++
                        $Hashes = @{ SHA256 = ''; SHA1 = '' }
                        Write-Warning ("Hash failed for '{0}': {1}" -f $CapturedPath, $_.Exception.Message)
                    }
                    $HashCache[$CapturedPath] = $Hashes
                }
                $Sha256Val = $Hashes.SHA256
                $Sha1Val   = $Hashes.SHA1
            }

            # One output row per download; unparsed times fall back to the raw text
            $AllDownloads.Add([pscustomobject]@{
                Host               = $HostLabel
                User               = Get-ProfileUser -FullTargetPath $EndpointPath -ProfilePath $ProfPath
                WebBrowser         = ([string]$Row.'Web Browser').Trim()
                ProfileName        = Get-LeafFolder -FolderPath $ProfPath
                Filename           = ([string]$Row.$FilenameHeader).Trim()
                FullPathFilename   = $EndpointPath
                DownloadState      = $StateVal
                StartTimeUtc       = if ($null -ne $StartDt)  { $StartDt.ToString('yyyy-MM-dd HH:mm:ss') }  else { $RawStart }
                EndTimeUtc         = if ($null -ne $EndDt)    { $EndDt.ToString('yyyy-MM-dd HH:mm:ss') }    else { $RawEnd }
                ServerModifiedUtc  = if ($null -ne $SrvModDt) { $SrvModDt.ToString('yyyy-MM-dd HH:mm:ss') } else { $RawSrvMod }
                DownloadSizeBytes  = ConvertTo-Int64OrNull -SizeText ([string]$Row.'Download Size')
                DownloadDuration   = ([string]$Row.'Download Duration').Trim()
                CalculatedSpeed    = ([string]$Row.'Calculated Speed').Trim()
                MimeType           = ([string]$Row.'MIME Type').Trim()
                WebPageUrl         = ([string]$Row.'Web Page URL').Trim()
                DownloadUrl1       = ([string]$Row.'Download URL 1').Trim()
                DownloadUrl2       = ([string]$Row.'Download URL 2').Trim()
                DownloadUrl3       = ([string]$Row.'Download URL 3').Trim()
                FoundInKape        = $FoundInKape
                SHA256             = $Sha256Val
                SHA1               = $Sha1Val
                RecordId           = ([string]$Row.'ID').Trim()
                BrowserProfilePath = $ProfPath
                SourceCsv          = $CsvFile.FullName
                # Helper column for sorting; removed before export
                SortKey            = if ($null -ne $StartDt) { $StartDt } else { [datetime]::MinValue }
            })

            $HostCounts[$HostLabel] = [int]$HostCounts[$HostLabel] + 1
        }
    }
}
finally {
    Write-Progress -Id 1 -Activity 'Parsing KAPE BrowserDownloadsView CSVs' -Completed
}
#endregion

#region SECTION 4: SUMMARY AND COMBINED CSV EXPORT
# ==============================================================================
# SECTION 4: SUMMARY AND COMBINED CSV EXPORT
# Sort chronologically across all PCs (on the parsed start time) and write to
# the single output CSV.
# ==============================================================================
$Stopwatch.Stop()

Write-Host ''
Write-Host ("Completed in {0:hh\:mm\:ss\.fff}" -f $Stopwatch.Elapsed)
Write-Host ("CSVs processed : {0:N0} | Empty CSVs: {1:N0} | Read errors: {2:N0}" -f `
    $CsvTotal, $EmptyCsvs, $ReadErrors)
Write-Host ("Hash failures  : {0:N0}" -f $HashErrors)
Write-Host ("Total items    : {0:N0}" -f $AllDownloads.Count)

if ($AllDownloads.Count -eq 0) {
    return
}

Write-Host "`nDownloads per PC:"
$HostCounts.GetEnumerator() | Sort-Object Name | ForEach-Object {
    Write-Host ("  {0,-45} : {1:N0}" -f $_.Key, $_.Value)
}

# Newest first across all hosts; SortKey is dropped from the output
$SortedDownloads = $AllDownloads | Sort-Object SortKey -Descending | Select-Object * -ExcludeProperty SortKey
$SortedDownloads | Export-Csv -LiteralPath $OutputCsvPath -NoTypeInformation -Encoding UTF8

Write-Host "`nCombined CSV written to: $OutputCsvPath"
#endregion
