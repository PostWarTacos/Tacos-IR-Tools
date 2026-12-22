<#
==============================================================================
SCRIPT:       SearchForIPs.ps1
PURPOSE:      Extract external (non-private) IPv4 addresses from KAPE CSV output.
DESCRIPTION:  Recursively reads every CSV under $Root, regex-matches IPv4
              addresses, discards private/loopback/link-local/multicast/
              broadcast ranges, and writes a per-IP summary plus a per-hit
              detail file.
INPUT:        $Root (default C:\IR\KAPES) - folder tree containing CSV files.
OUTPUT:       $OutDir\external_ips_summary.csv - IP, hit count, source files.
              $OutDir\external_ips_detail.csv  - IP, file, line number, line text.
NOTES:        Read-only against source data. Line text is truncated to 300 chars.
              Does not create $OutDir; it must exist before export.
==============================================================================
#>

# ==============================================================================
# VARIABLE BLOCK
# Define the CSV search root, output paths, and the IPv4 / private-range regexes.
# ==============================================================================
#region VARIABLE BLOCK
$Root   = 'C:\IR\KAPES'
$OutDir = 'C:\IR\out'
$OutSummary = Join-Path $OutDir 'external_ips_summary.csv'
$OutDetail  = Join-Path $OutDir 'external_ips_detail.csv'

# Valid dotted-quad IPv4 (each octet 0-255)
$rx   = '\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b'
# Excluded: RFC1918, loopback, link-local, 0.x, multicast/reserved (224-255)
$priv = '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|0\.|2(2[4-9]|[3-5]\d)\.|255\.)'
#endregion VARIABLE BLOCK

# ==============================================================================
# SECTION 1: FILE ENUMERATION
# Recursively collect all CSV files under the root, excluding this script's own
# output files so reruns do not re-ingest previous results.
# ==============================================================================
#region SECTION 1: FILE ENUMERATION
$files = Get-ChildItem -Path $Root -Filter *.csv -Recurse -File |
  Where-Object { $_.FullName -notin @($OutSummary, $OutDetail) }

$total = $files.Count
$i = 0
$hits = New-Object System.Collections.Generic.List[object]   # Collects every external IP hit
#endregion SECTION 1: FILE ENUMERATION

# ==============================================================================
# SECTION 2: IP EXTRACTION AND FILTERING
# Scan each CSV line by line for IPv4 matches, drop private/reserved addresses,
# and record the IP, file, line number, and a truncated copy of the line.
# ==============================================================================
#region SECTION 2: IP EXTRACTION AND FILTERING
foreach ($file in $files) {
  $i++
  $path = $file.FullName
  Write-Host ("Parsing file [{0}/{1}]: {2}" -f $i, $total, $path)
  Write-Progress -Activity 'Parsing file' -Status "$i of $total : $($file.Name)" -PercentComplete (($i / $total) * 100)

  # -AllMatches captures multiple IPs per line
  Select-String -Path $path -Pattern $rx -AllMatches | ForEach-Object {
    $line = $_.Line
    $ln   = $_.LineNumber
    foreach ($m in $_.Matches) {
      if ($m.Value -notmatch $priv) {
        $hits.Add([pscustomobject]@{
          IP         = $m.Value
          FullPath   = $path
          LineNumber = $ln
          Line       = $line.Substring(0, [Math]::Min(300, $line.Length))
        })
      }
    }
  }
}
Write-Progress -Activity 'Parsing file' -Completed
#endregion SECTION 2: IP EXTRACTION AND FILTERING

# ==============================================================================
# SECTION 3: SUMMARY AND RESULTS EXPORT
# Group hits by IP, rank by frequency, export the summary and detail CSVs, and
# print the top 25 external IPs to the console.
# ==============================================================================
#region SECTION 3: SUMMARY AND RESULTS EXPORT
# One row per unique IP with hit count and the distinct files it appeared in
$summary = $hits | Group-Object IP | ForEach-Object {
  [pscustomobject]@{
    IP        = $_.Name
    Count     = $_.Count
    FullPaths = ($_.Group.FullPath | Sort-Object -Unique) -join ' | '
  }
} | Sort-Object Count -Descending

$summary | Export-Csv $OutSummary -NoTypeInformation
$hits    | Export-Csv $OutDetail  -NoTypeInformation

Write-Host ("Done. {0} files, {1} matches, {2} unique external IPs." -f $total, $hits.Count, $summary.Count)
$summary | Select-Object IP, Count, FullPaths -First 25 | Format-Table -AutoSize
#endregion SECTION 3: SUMMARY AND RESULTS EXPORT
