<#
==============================================================================
SCRIPT:       PullDownloads.ps1
PURPOSE:      Consolidate browser download history from KAPE collections.
DESCRIPTION:  Locates module_output\WebBrowsers folders in per-host KAPE output
              (1-3 levels deep), parses every BrowserDownloadsView*.csv (NirSoft),
              normalizes timestamps (UTC), sizes, user, and profile, and, when
              the downloaded file was also captured by KAPE, computes SHA256/SHA1
              in place. All hosts are merged into one chronological CSV.
INPUT:        Read-Host prompts (Enter accepts the default):
                - KAPE scans root     (default C:\IR\KAPES)
                - Combined output CSV (default C:\IR\WebBrowser_Downloads.csv)
              $SucceededOnly - set $true to exclude canceled downloads.
OUTPUT:       One CSV sorted by StartTimeUtc (newest first) with host, user,
              browser, URLs, state, timestamps, size, and hashes.
NOTES:        Fully offline and read-only against KAPE data. Hashes are only
              produced when the file exists inside the KAPE capture.
==============================================================================
#>

# ==============================================================================
# VARIABLE BLOCK
# Prompt for KAPE root and combined CSV output path (press Enter for defaults).
# ==============================================================================
#region VARIABLE BLOCK
$DefaultKapeRoot      = 'C:\IR\KAPES'
$DefaultOutputCsvPath = 'C:\IR\WebBrowser_Downloads.csv'

# Blank input falls back to the default (quotes stripped)
$InputKapeRoot = (Read-Host "KAPE scans root folder [Default: $DefaultKapeRoot]").Trim().Trim('"').Trim("'")
$KapeRoot      = if ([string]::IsNullOrWhiteSpace($InputKapeRoot)) { $DefaultKapeRoot } else { $InputKapeRoot }

$InputOutCsv   = (Read-Host "Combined output CSV path [Default: $DefaultOutputCsvPath]").Trim().Trim('"').Trim("'")
$OutputCsvPath = if ([string]::IsNullOrWhiteSpace($InputOutCsv)) { $DefaultOutputCsvPath } else { $InputOutCsv }

$WebBrowsersSubPath = 'module_output\WebBrowsers'
$CsvFileFilter      = 'BrowserDownloadsView*.csv'
$SucceededOnly      = $false   # Set $true to exclude 'Canceled' rows
#endregion VARIABLE BLOCK

# ==============================================================================
# SECTION 1: VALIDATION AND OFFLINE KAPE DISCOVERY
# Verify local paths and locate module_output\WebBrowsers folders (1-3 levels).
# ==============================================================================
#region SECTION 1: VALIDATION AND OFFLINE KAPE DISCOVERY
if (-not (Test-Path -LiteralPath $KapeRoot -PathType Container)) {
    throw "Local KAPE directory not found: '$KapeRoot'"
}

$ResolvedKapeRoot = (Resolve-Path -LiteralPath $KapeRoot).ProviderPath.TrimEnd('\')

# Create the output folder if it does not exist
$OutputParentDir = Split-Path -Path $OutputCsvPath -Parent
if ($OutputParentDir) {
    [void][System.IO.Directory]::CreateDirectory($OutputParentDir)
}

# Wildcard patterns for host folders nested 1, 2, or 3 levels below the root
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

# Gather all matching CSVs from every WebBrowsers folder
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
#endregion SECTION 1: VALIDATION AND OFFLINE KAPE DISCOVERY

# ==============================================================================
# SECTION 2: HELPER FUNCTIONS
# Normalize NirSoft GMT timestamps, byte counts, user/host names, and hashes.
# ==============================================================================
#region SECTION 2: HELPER FUNCTIONS
$EnUsCulture = [System.Globalization.CultureInfo]::GetCultureInfo('en-US')
$InvCulture  = [System.Globalization.CultureInfo]::InvariantCulture
$UtcStyle    = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor `
               [System.Globalization.DateTimeStyles]::AdjustToUniversal

# Parse a timestamp string to UTC, trying en-US, current, then invariant culture
function ConvertTo-SortableUtc {
    param([string]$TimeText)
    if ([string]::IsNullOrWhiteSpace($TimeText)) { return $null }
    $CleanText = $TimeText.Trim()
    $ParsedDt  = [datetime]::MinValue
    foreach ($Cult in @($EnUsCulture, [System.Globalization.CultureInfo]::CurrentCulture, $InvCulture)) {
        if ([datetime]::TryParse($CleanText, $Cult, $UtcStyle, [ref]$ParsedDt)) {
            return $ParsedDt
        }
    }
    return $null
}

# Strip formatting (commas, units) and return a byte count, or $null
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

# Host label = scan folder path relative to the KAPE root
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

# Extract the Windows profile name from the C:\Users\<name>\ portion of a path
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

# Last path component (browser profile folder name), accepting \ or /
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

# Map an endpoint path (C:\...) to its location inside the KAPE capture, if present
function Resolve-KapeCapturedFile {
    param(
        [string]$ScanRootPath,
        [string]$EndpointFullPath
    )
    if ([string]::IsNullOrWhiteSpace($EndpointFullPath)) { return $null }
    if ($EndpointFullPath -match '^([A-Za-z]):[\\/](.+)$') {
        $DriveLetter = $Matches[1].ToUpperInvariant()
        $SubPath     = $Matches[2]
        # KAPE target output folder names vary by collection method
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

# Compute SHA256 and SHA1 for a captured file using a read-only shared handle
function Get-OfflineFileHashes {
    param([string]$LiteralFilePath)
    $Sha256Alg  = [System.Security.Cryptography.SHA256]::Create()
    $Sha1Alg    = [System.Security.Cryptography.SHA1]::Create()
    $FileStream = $null
    try {
        $FileStream = [System.IO.File]::Open(
            $LiteralFilePath,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::ReadWrite
        )
        $Sha256Hex = [System.BitConverter]::ToString($Sha256Alg.ComputeHash($FileStream)).Replace('-', '')
        $FileStream.Position = 0
        $Sha1Hex   = [System.BitConverter]::ToString($Sha1Alg.ComputeHash($FileStream)).Replace('-', '')
        return @{
            SHA256 = $Sha256Hex
            SHA1   = $Sha1Hex
        }
    }
    finally {
        if ($null -ne $FileStream) { $FileStream.Dispose() }
        $Sha256Alg.Dispose()
        $Sha1Alg.Dispose()
    }
}
#endregion SECTION 2: HELPER FUNCTIONS

# ==============================================================================
# SECTION 3: PARSE BROWSERDOWNLOADSVIEW CSVS
# Collect all download rows across all PCs with live progress reporting.
# ==============================================================================
#region SECTION 3: PARSE BROWSERDOWNLOADSVIEW CSVS
$Stopwatch    = [System.Diagnostics.Stopwatch]::StartNew()
$AllDownloads = [System.Collections.Generic.List[object]]::new()
$HostCounts   = @{}
$EmptyCsvs    = 0
$ReadErrors   = 0

$CsvIndex = 0
$CsvTotal = $CsvFiles.Count

try {
    foreach ($CsvFile in $CsvFiles) {
        $CsvIndex++
        $Pct = [Math]::Min(100, [int](($CsvIndex / $CsvTotal) * 100))

        # CSV sits at <scan root>\module_output\WebBrowsers; walk up two levels to the scan root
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

        # Locate the Filename column even if the header carries a BOM or whitespace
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

            # In-place read-only hash if the binary happens to exist inside KAPE
            $CapturedPath = Resolve-KapeCapturedFile -ScanRootPath $ScanRootDir -EndpointFullPath $EndpointPath
            $FoundInKape  = ($null -ne $CapturedPath)
            $Sha256Val    = ''
            $Sha1Val      = ''

            if ($FoundInKape) {
                try {
                    $Hashes    = Get-OfflineFileHashes -LiteralFilePath $CapturedPath
                    $Sha256Val = $Hashes.SHA256
                    $Sha1Val   = $Hashes.SHA1
                }
                catch { }   # Hash failure (locked/denied): leave hash fields blank
            }

            # Fall back to the raw text when a timestamp cannot be parsed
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
            })

            $HostCounts[$HostLabel] = [int]$HostCounts[$HostLabel] + 1
        }
    }
}
finally {
    Write-Progress -Id 1 -Activity 'Parsing KAPE BrowserDownloadsView CSVs' -Completed
}
#endregion SECTION 3: PARSE BROWSERDOWNLOADSVIEW CSVS

# ==============================================================================
# SECTION 4: SUMMARY AND COMBINED CSV EXPORT
# Sort chronologically across all PCs and write to the single output CSV.
# ==============================================================================
#region SECTION 4: SUMMARY AND COMBINED CSV EXPORT
$Stopwatch.Stop()

Write-Host ''
Write-Host ("Completed in {0:hh\:mm\:ss\.fff}" -f $Stopwatch.Elapsed)
Write-Host ("CSVs processed : {0:N0} | Empty CSVs: {1:N0} | Read errors: {2:N0}" -f `
    $CsvTotal, $EmptyCsvs, $ReadErrors)
Write-Host ("Total items    : {0:N0}" -f $AllDownloads.Count)

if ($AllDownloads.Count -eq 0) {
    return
}

Write-Host "`nDownloads per PC:"
$HostCounts.GetEnumerator() | Sort-Object Name | ForEach-Object {
    Write-Host ("  {0,-45} : {1:N0}" -f $_.Key, $_.Value)
}

# Newest downloads first across all hosts
$SortedDownloads = $AllDownloads | Sort-Object StartTimeUtc -Descending
$SortedDownloads | Export-Csv -LiteralPath $OutputCsvPath -NoTypeInformation -Encoding UTF8

Write-Host "`nCombined CSV written to: $OutputCsvPath"
#endregion SECTION 4: SUMMARY AND COMBINED CSV EXPORT
