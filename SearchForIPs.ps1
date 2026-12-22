$Root   = 'C:\IR\KAPES'
$OutDir = 'C:\IR'
$OutSummary = Join-Path $OutDir 'external_ips_summary.csv'
$OutDetail  = Join-Path $OutDir 'external_ips_detail.csv'

[void](New-Item -Path $OutDir -ItemType Directory -Force)

$rx   = '\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b'
$priv = '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|0\.|2(2[4-9]|[3-5]\d)\.|255\.)'

$files = Get-ChildItem -Path $Root -Filter *.csv -Recurse -File |
  Where-Object { $_.FullName -notin @($OutSummary, $OutDetail) }

$total = $files.Count
$i = 0
$hits = New-Object System.Collections.Generic.List[object]

foreach ($file in $files) {
  $i++
  $path = $file.FullName
  Write-Host ("Parsing file [{0}/{1}]: {2}" -f $i, $total, $path)
  Write-Progress -Activity 'Parsing file' -Status "$i of $total : $($file.Name)" -PercentComplete (($i / $total) * 100)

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
