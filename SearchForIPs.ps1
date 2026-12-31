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

.PARAMETER InputDir
    Folder containing CSVs. If omitted, the script prompts
    (default "$env:USERPROFILE\_IR\KAPES").

.PARAMETER OutputDir
    Folder for the output CSVs. If omitted, the script prompts
    (default "$env:USERPROFILE\_IR\out").

.NOTES
    Admin : not required
    Limits: IPv4 only; the saved line text is truncated to 300 characters
#>
[CmdletBinding()]
param(
  [string]$InputDir,
  [string]$OutputDir
)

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
# Use -InputDir / -OutputDir when supplied, otherwise prompt. Build the three
# output file paths and create the output folder if it does not exist.
# ==============================================================================
$DefaultInputDir = "$env:USERPROFILE\_IR\KAPES"
$DefaultOutDir   = "$env:USERPROFILE\_IR\out"

$Root   = if ($InputDir)  { $InputDir }  else { Read-Default 'INPUT folder; all *.csv files under it are scanned for external IPs' $DefaultInputDir }
$OutDir = if ($OutputDir) { $OutputDir } else { Read-Default 'OUTPUT folder for external_ips summary, detail, and skipped CSVs'     $DefaultOutDir }
$OutSummary = Join-Path $OutDir 'external_ips_summary.csv'
$OutDetail  = Join-Path $OutDir 'external_ips_detail.csv'
$OutSkipped = Join-Path $OutDir 'external_ips_skipped.csv'

[void](New-Item -Path $OutDir -ItemType Directory -Force)
#endregion

#region SECTION 2: PATTERNS AND FILTERS
# ==============================================================================
# SECTION 2: PATTERNS AND FILTERS
# Define the IPv4 regex, the private/reserved range filter, and the check that
# separates real addresses from version strings. All three are compiled once.
# ==============================================================================
# Strict octets (no leading zeros) with boundary guards that reject 5+ octet strings,
# v1.2.3.4, foo-1.2.3.4, and 1.2.3.4.beta
$oct = '(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)'
$rxPattern = '(?<![\w.\-])' + $oct + '(?:\.' + $oct + '){3}(?![\w\-]|\.\w)'

# Private, loopback, link-local, "this network", multicast/reserved (224-255), and broadcast
$privPattern = '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|0\.|2(2[4-9]|[3-5]\d)\.|255\.)'

# Text immediately before the IP that indicates a version string
$verPattern = '(?i)(?:\b(?:v|ver|build|rev|release|rc|patch|sp|kb)|version)[:=#.,"'' ]{0,4}$|[<>=~^]=?\s*$'

# Compiled once; IsMatch() does not populate $Matches
$rx     = [regex]::new($rxPattern,   [System.Text.RegularExpressions.RegexOptions]::Compiled)
$privRe = [regex]::new($privPattern, [System.Text.RegularExpressions.RegexOptions]::Compiled)
$verRe  = [regex]::new($verPattern,  [System.Text.RegularExpressions.RegexOptions]::Compiled)
#endregion

#region SECTION 3: FILE DISCOVERY AND SCAN
# ==============================================================================
# SECTION 3: FILE DISCOVERY AND SCAN
# Collect every CSV under the input folder (excluding this script's own
# outputs), stream each file line by line, search for IPv4 addresses, drop
# private ranges, and sort each remaining match into hits or version-like skips.
# ==============================================================================
# Exclude the output files so a re-run does not scan its own results
$files = Get-ChildItem -Path $Root -Filter *.csv -Recurse -File |
  Where-Object { $_.FullName -notin @($OutSummary, $OutDetail, $OutSkipped) }

$total = $files.Count
$i = 0
$hits    = New-Object System.Collections.Generic.List[object]
$skipped = New-Object System.Collections.Generic.List[object]
$failed  = New-Object System.Collections.Generic.List[string]

# Throttle progress UI: at most one update per 500 ms
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$lastUi = -1000

foreach ($file in $files) {
  $i++
  $path = $file.FullName

  if (($sw.ElapsedMilliseconds - $lastUi) -ge 500) {
    $lastUi = $sw.ElapsedMilliseconds
    Write-Progress -Activity 'Parsing file' -Status "$i of $total : $($file.Name)" -PercentComplete (($i / $total) * 100)
  }

  $fs = $null; $sr = $null
  try {
    # FileShare.ReadWrite so files still held open by another process can be read
    $fs = [System.IO.FileStream]::new($path, [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    $sr = [System.IO.StreamReader]::new($fs, [System.Text.Encoding]::UTF8, $true, 65536)

    $ln = 0
    while ($null -ne ($line = $sr.ReadLine())) {
      $ln++
      # Prefilter: an IPv4 address needs a dot and at least 7 characters
      if ($line.Length -lt 7 -or $line.IndexOf('.') -lt 0) { continue }

      $ms = $rx.Matches($line)
      if ($ms.Count -eq 0) { continue }

      foreach ($m in $ms) {
        # Ignore private and reserved addresses
        if ($privRe.IsMatch($m.Value)) { continue }

        $text = if ($line.Length -gt 300) { $line.Substring(0, 300) } else { $line }

        # Version-like matches go to the skipped list instead of the hits
        $start = [Math]::Max(0, $m.Index - 25)
        if ($verRe.IsMatch($line.Substring($start, $m.Index - $start))) {
          $skipped.Add([pscustomobject]@{
            Reason = 'VERSION-CONTEXT'; IP = $m.Value; FullPath = $path; LineNumber = $ln; Line = $text
          })
          continue
        }

        $hits.Add([pscustomobject]@{
          IP         = $m.Value
          FullPath   = $path
          LineNumber = $ln
          Line       = $text
        })
      }
    }
  }
  catch {
    $failed.Add($path)
    Write-Warning "Failed to read $path : $($_.Exception.Message)"
  }
  finally {
    if ($sr) { $sr.Dispose() }
    if ($fs) { $fs.Dispose() }
  }
}
Write-Progress -Activity 'Parsing file' -Completed
if ($failed.Count) { Write-Host ("{0} file(s) could not be read." -f $failed.Count) }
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