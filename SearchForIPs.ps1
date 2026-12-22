function Read-Default {
    param([string]$Prompt, $Default)
    $r = ([string](Read-Host "$Prompt [$Default]")).Trim().Trim('"', "'")
    if ([string]::IsNullOrWhiteSpace($r)) { return $Default }
    if ($Default -is [bool]) { return ($r -match '^(1|true|t|y|yes)$') }
    if ($Default -is [int])  { return [int]$r }
    return $r
}

$DefaultInputDir = 'E:\IR\KAPES'
$DefaultOutDir   = 'E:\IR\out'

$Root   = Read-Default 'INPUT folder; all *.csv files under it are scanned for external IPs' $DefaultInputDir
$OutDir = Read-Default 'OUTPUT folder for external_ips summary, detail, and skipped CSVs'     $DefaultOutDir
$OutSummary = Join-Path $OutDir 'external_ips_summary.csv'
$OutDetail  = Join-Path $OutDir 'external_ips_detail.csv'
$OutSkipped = Join-Path $OutDir 'external_ips_skipped.csv'

[void](New-Item -Path $OutDir -ItemType Directory -Force)
$OutDetail  = Join-Path $OutDir 'external_ips_detail.csv'
$OutSkipped = Join-Path $OutDir 'external_ips_skipped.csv'



# Strict octets (no leading zeros) with boundary guards that reject 5+ octet strings,
# v1.2.3.4, foo-1.2.3.4, and 1.2.3.4.beta
$oct = '(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)'
$rx  = '(?<![\w.\-])' + $oct + '(?:\.' + $oct + '){3}(?![\w\-]|\.\w)'

$priv = '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|0\.|2(2[4-9]|[3-5]\d)\.|255\.)'

# Text immediately before the IP that indicates a version string
$verCtxRe = '(?i)(?:\b(?:v|ver|build|rev|release|rc|patch|sp|kb)|version)[:=#.,"'' ]{0,4}$|[<>=~^]=?\s*$'

function Test-VersionContext([string]$Line, [int]$Index) {
  $start = [Math]::Max(0, $Index - 25)
  $pre   = $Line.Substring($start, $Index - $start)
  return ($pre -match $verCtxRe)
}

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

  Select-String -Path $path -Pattern $rx -AllMatches | ForEach-Object {
    $line = $_.Line
    $ln   = $_.LineNumber
    foreach ($m in $_.Matches) {
      if ($m.Value -match $priv) { continue }
      $row = [pscustomobject]@{
        IP         = $m.Value
        FullPath   = $path
        LineNumber = $ln
        Line       = $line.Substring(0, [Math]::Min(300, $line.Length))
      }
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

$summary = $hits | Group-Object IP | ForEach-Object {
  [pscustomobject]@{
    IP        = $_.Name
    Count     = $_.Count
    FullPaths = ($_.Group.FullPath | Sort-Object -Unique) -join ' | '
  }
} | Sort-Object Count -Descending

$summary | Export-Csv $OutSummary -NoTypeInformation
$hits    | Export-Csv $OutDetail  -NoTypeInformation
if ($skipped.Count) { $skipped | Export-Csv $OutSkipped -NoTypeInformation }

Write-Host ("Done. {0} files, {1} matches, {2} unique external IPs, {3} skipped as version-like." -f $total, $hits.Count, $summary.Count, $skipped.Count)
$summary | Select-Object IP, Count, FullPaths -First 25 | Format-Table -AutoSize
