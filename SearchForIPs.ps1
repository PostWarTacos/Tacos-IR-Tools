<#
==============================================================================
SearchForIPs.ps1
==============================================================================
.SYNOPSIS
    Find external (public) IPv4 addresses inside CSV files.

.DESCRIPTION
    Recursively scans every *.csv under the input folder for IPv4 addresses.
    Private, loopback, link-local, multicast, and broadcast ranges are
    dropped. Matches that look like version strings (for example "v1.2.3.4",
    "build 10.0.1.5", "version=8.8.8.8") are not reported as hits; they are
    written to a separate skipped file for review.
    Three CSVs are produced:
      - external_ips_summary.csv  One row per IP: count and file list
      - external_ips_detail.csv   One row per hit: file, line number, line
      - external_ips_skipped.csv  Version-like matches (only if any exist)

.NOTES
    Input : folder containing CSVs (default "$env:USERPROFILE\_IR\KAPES")
    Output: summary, detail, and skipped CSVs (default "$env:USERPROFILE\_IR\out")
    Admin : not required
    Limits: IPv4 only; the saved line text is truncated to 300 characters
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

#region SECTION 1: INPUT AND OUTPUT PATHS
# ==============================================================================
# SECTION 1: INPUT AND OUTPUT PATHS
# Prompt for the input and output folders, build the three output file paths,
# and create the output folder if it does not exist.
# ==============================================================================
$DefaultInputDir = "$env:USERPROFILE\_IR\KAPES"
$DefaultOutDir   = "$env:USERPROFILE\_IR\out"

$Root   = Read-Default 'INPUT folder; all *.csv files under it are scanned for external IPs' $DefaultInputDir
$OutDir = Read-Default 'OUTPUT folder for external_ips summary, detail, and skipped CSVs'     $DefaultOutDir
$OutSummary = Join-Path $OutDir 'external_ips_summary.csv'
$OutDetail  = Join-Path $OutDir 'external_ips_detail.csv'
$OutSkipped = Join-Path $OutDir 'external_ips_skipped.csv'

[void](New-Item -Path $OutDir -ItemType Directory -Force)
# Detail and skipped paths are rebuilt here (same values as above)
$OutDetail  = Join-Path $OutDir 'external_ips_detail.csv'
$OutSkipped = Join-Path $OutDir 'external_ips_skipped.csv'
#endregion

#region SECTION 2: PATTERNS AND FILTERS
# ==============================================================================
# SECTION 2: PATTERNS AND FILTERS
# Define the IPv4 regex, the private/reserved range filter, and the check that
# separates real addresses from version strings.
# ==============================================================================
# Strict octets (no leading zeros) with boundary guards that reject 5+ octet strings,
# v1.2.3.4, foo-1.2.3.4, and 1.2.3.4.beta
$oct = '(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)'
$rx  = '(?<![\w.\-])' + $oct + '(?:\.' + $oct + '){3}(?![\w\-]|\.\w)'

# Private, loopback, link-local, "this network", multicast/reserved (224-255), and broadcast
$priv = '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|0\.|2(2[4-9]|[3-5]\d)\.|255\.)'

# Text immediately before the IP that indicates a version string
$verCtxRe = '(?i)(?:\b(?:v|ver|build|rev|release|rc|patch|sp|kb)|version)[:=#.,"'' ]{0,4}$|[<>=~^]=?\s*$'

# True when the 25 characters before the match look like a version label
function Test-VersionContext([string]$Line, [int]$Index) {
  $start = [Math]::Max(0, $Index - 25)
  $pre   = $Line.Substring($start, $Index - $start)
  return ($pre -match $verCtxRe)
}
#endregion

#region SECTION 3: FILE DISCOVERY AND SCAN
# ==============================================================================
# SECTION 3: FILE DISCOVERY AND SCAN
# Collect every CSV under the input folder (excluding this script's own
# outputs), search each line for IPv4 addresses, drop private ranges, and sort
# each remaining match into hits or version-like skips.
# ==============================================================================
# Exclude the output files so a re-run does not scan its own results
$files = Get-ChildItem -Path $Root -Filter *.csv -Recurse -File |
  Where-Object { $_.FullName -notin @($OutSummary, $OutDetail, $OutSkipped) }

$total = $files.Count
$i = 0
$hits    = New-Object System.Collections.Generic.List[object]
$skipped = New-Object System.Collections.Generic.List[object]

foreach ($file in $files) {
  $i++
  $path = $file.FullName
  Write-Host ("Parsing file [{0}/{1}]: {2}" -f $i, $total, $path)
  Write-Progress -Activity 'Parsing file' -Status "$i of $total : $($file.Name)" -PercentComplete (($i / $total) * 100)

  # -AllMatches captures every IP on a line, not just the first
  Select-String -Path $path -Pattern $rx -AllMatches | ForEach-Object {
    $line = $_.Line
    $ln   = $_.LineNumber
    foreach ($m in $_.Matches) {
      # Ignore private and reserved addresses
      if ($m.Value -match $priv) { continue }
      $row = [pscustomobject]@{
        IP         = $m.Value
        FullPath   = $path
        LineNumber = $ln
        Line       = $line.Substring(0, [Math]::Min(300, $line.Length))
      }
      # Version-like matches go to the skipped list instead of the hits
      if (Test-VersionContext $line $m.Index) {
        $skipped.Add([pscustomobject]@{
          Reason = 'VERSION-CONTEXT'; IP = $row.IP; FullPath = $path; LineNumber = $ln; Line = $row.Line
        })
        continue
      }
      $hits.Add($row)
    }
  }
}
Write-Progress -Activity 'Parsing file' -Completed
#endregion

#region SECTION 4: SUMMARY AND EXPORT
# ==============================================================================
# SECTION 4: SUMMARY AND EXPORT
# Group hits by IP, write the summary, detail, and skipped CSVs, and print the
# totals plus the 25 most frequent addresses.
# ==============================================================================
# One row per unique IP with its hit count and the files it appeared in
$summary = $hits | Group-Object IP | ForEach-Object {
  [pscustomobject]@{
    IP        = $_.Name
    Count     = $_.Count
    FullPaths = ($_.Group.FullPath | Sort-Object -Unique) -join ' | '
  }
} | Sort-Object Count -Descending

$summary | Export-Csv $OutSummary -NoTypeInformation
$hits    | Export-Csv $OutDetail  -NoTypeInformation
# The skipped file is only written when something was skipped
if ($skipped.Count) { $skipped | Export-Csv $OutSkipped -NoTypeInformation }

Write-Host ("Done. {0} files, {1} matches, {2} unique external IPs, {3} skipped as version-like." -f $total, $hits.Count, $summary.Count, $skipped.Count)
$summary | Select-Object IP, Count, FullPaths -First 25 | Format-Table -AutoSize
#endregion
