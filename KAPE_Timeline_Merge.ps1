<#
==============================================================================
KAPE_Timeline_Merge.ps1
==============================================================================
.SYNOPSIS
    Merge KAPE-parsed CSVs from one computer or a group into one sorted UTC
    timeline.

.DESCRIPTION
    Reads only CSVs under the input folder. No mounting, no hive loading, and
    no admin rights are required. The script asks for a start and end date
    first, then whether the input is a single computer or a group.
    CSVs are classified by header sniffing:
      - MFTECmd:   Created0x10 column
      - EvtxECmd:  EventId + TimeCreated columns
      - PECmd:     RunTime + ExecutableName (timeline) or LastRun +
                   ExecutableName (main output)
      - LECmd:     SourceCreated + TargetCreated columns
      - Amcache:   any column ending in KeyLastWriteTimestamp
      - Browser:   a URL column plus a visit-time column (Hindsight,
                   SQLECmd-style output)
      - RECmd:     KeyPath + LastWriteTimestamp columns (identity lookup
                   only; not added to the timeline)
    Each timestamp inside the UTC window becomes one timeline row. Output
    columns: UtcTimestamp, Source, TimestampType, Hostname, IP, KapeFolder,
    Summary, Detail, SourceFile. Hostname, IP, and KapeFolder each identify
    the computer a row came from.
    Identity resolution per KAPE folder (best effort; first match wins):
      Hostname: RECmd ComputerName value, EvtxECmd Computer
      IP:       RECmd Tcpip interface IPs, IPv4 in folder name
    KapeFolder is always the folder name and is never modified.
    Numeric browser timestamps (WebKit, PRTime, Unix) are converted to UTC.
    Timestamps with no offset are treated as UTC.
    CSV parsing runs in parallel (one runspace per file; PowerShell 5.1+).
    Files written to the output folder:
      - Merged_Timeline.csv  Sorted timeline
      - Identity_Map.csv     Resolved Hostname/IP per KAPE folder
      - Step.log             Step log
      - Transcript_*.txt     Console transcript

.NOTES
    Input : one KAPE CSV folder, or a folder of per-host KAPE CSV folders (default "$env:USERPROFILE\_IR\KAPES")
    Output: Merged_Timeline.csv, Identity_Map.csv, Step.log, Transcript_*.txt (default "$env:USERPROFILE\_IR\out")
    Admin : not required
    Dates : start is 00:00:00 UTC; end date is inclusive through 23:59:59 UTC
    Limits: PECmd main and timeline CSVs together create duplicate rows;
            browser tools that export local time must be re-exported in UTC;
            RECmd-derived identity depends on the batch file covering the
            ComputerName and Tcpip interface keys
#>

#region SECTION 0: Prompt helpers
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

# Accepted date formats; the 4-digit-year list is reused for year-less input
$FmtYear4 = 'M/d/yyyy','M-d-yyyy','M.d.yyyy','d-MMM-yyyy'
$FmtAll   = $FmtYear4 + 'M/d/yy','M-d-yy','M.d.yy','d-MMM-yy'
$Inv      = [Globalization.CultureInfo]::InvariantCulture
$Today    = [datetime]::UtcNow.Date

# User date text -> UTC midnight datetime, or $null
function ConvertTo-UtcDate([string]$Text) {
    $t = $Text.Trim().Trim('"', "'")
    $d = [datetime]::MinValue
    if ([datetime]::TryParseExact($t, [string[]]$FmtAll, $Inv, 'None', [ref]$d)) {
        return [datetime]::SpecifyKind($d.Date, 'Utc')
    }
    # No year: use the most recent occurrence on or before today (UTC)
    if ($t -match '^\d{1,2}[/.\-](\d{1,2}|[A-Za-z]{3})$') {
        $sep = [regex]::Match($t, '[/.\-]').Value
        # Walk back up to 8 years so 02/29 finds the last leap year
        for ($y = $Today.Year; $y -ge $Today.Year - 8; $y--) {
            if ([datetime]::TryParseExact("$t$sep$y", [string[]]$FmtYear4, $Inv, 'None', [ref]$d) -and $d.Date -le $Today) {
                return [datetime]::SpecifyKind($d.Date, 'Utc')
            }
        }
    }
    $null
}

# Prompt until the answer parses as a date
function Read-UtcDate([string]$Prompt) {
    while ($true) {
        $r = ConvertTo-UtcDate (Read-Host $Prompt)
        if ($r) { return $r }
        Write-Host 'Unrecognized date. Use MM/DD/YYYY, MM-DD-YY, MM.DD.YYYY, DD-MON-YY, or omit the year.' -ForegroundColor Yellow
    }
}
#endregion

#region SECTION 1: DATE WINDOW, SCOPE, AND PATHS
# ==============================================================================
# SECTION 1: DATE WINDOW, SCOPE, AND PATHS
# Prompt for the UTC date window first, then the scope (single computer or
# group) and the input and output folders.
# ==============================================================================
while ($true) {
    $StartUtc = Read-UtcDate 'Start date (UTC, 00:00:00) e.g. 10/18/1986, 18-OCT-86, 10.18'
    $EndDate  = Read-UtcDate 'End date (UTC, inclusive through 23:59:59)'
    if ($EndDate -ge $StartUtc) { break }
    Write-Host 'End date is before start date.' -ForegroundColor Yellow
}
# Exclusive upper bound so the whole end date is included
$EndExclusiveUtc = $EndDate.AddDays(1)

$DefaultInputDir = "$env:USERPROFILE\_IR\KAPES"
$DefaultOutDir   = "$env:USERPROFILE\_IR\out"

$Scope    = Read-Default 'Scope: 1 = single computer (INPUT is one KAPE folder), 2 = group (INPUT holds one KAPE folder per computer)' 2
if ($Scope -ne 1) { $Scope = 2 }
$KapeRoot = Read-Default 'INPUT folder containing KAPE CSV output (MFTECmd/EvtxECmd/PECmd/AmcacheParser/LECmd/browser/RECmd)' $DefaultInputDir
$OutDir   = Read-Default 'OUTPUT folder for Merged_Timeline.csv, Identity_Map.csv, step log, and transcript' $DefaultOutDir
$Use0x30  = Read-Default 'Include MFT $FILE_NAME (0x30) timestamps (y/n)' $false

# Browser column names to match (varies by export tool)
$BrowserTime  = 'LastVisitTime','VisitTime','Visit Time','Last Visit Time','visit_time','last_visit_time','Timestamp','Visit Date','LastVisitDate'
$BrowserUrl   = 'URL','Url','url','Visited URL'
$BrowserTitle = 'Title','title','Page Title'

# Source label written to the Source column for each file type
$SourceLabel = @{ MFT='MFTECmd'; Evtx='EvtxECmd'; PrefetchTimeline='PECmd'; Prefetch='PECmd'; LNK='LECmd'; Amcache='AmcacheParser'; Browser='BrowserHistory' }

# IPv4 pattern for registry values and folder names
$IpRx = '(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])'
#endregion

#region SECTION 2: SETUP AND HELPER FUNCTIONS
# ==============================================================================
# SECTION 2: SETUP AND HELPER FUNCTIONS
# Create the output folder, start the step log and transcript, and define the
# helpers for timestamps, KAPE folder labels, identity records, file typing,
# and row text.
# ==============================================================================
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$StepLog = "$OutDir\Step.log"
# Append a timestamped line to the step log
function Step([string]$m) { Add-Content -LiteralPath $StepLog -Value "$(Get-Date -Format o)  $m" }
Start-Transcript -Path "$OutDir\Transcript_$(Get-Date -Format yyyyMMdd_HHmmss).txt" | Out-Null
# Normalize the root so path substring math in Get-KapeFolder is reliable
$KapeRoot = (Resolve-Path $KapeRoot).Path.TrimEnd('\')
"Window (UTC): $StartUtc -> $($EndExclusiveUtc.AddTicks(-1))"
"Scope: $(if ($Scope -eq 1) { 'single computer' } else { 'group' })"

$Sty = [Globalization.DateTimeStyles]'AssumeUniversal,AdjustToUniversal'
$Epoch = [datetime]::new(1970,1,1,0,0,0,[DateTimeKind]::Utc)

# Timestamp value (text or epoch number) -> UTC datetime, or $null
function ConvertTo-UtcTimestamp([string]$s) {
    if ([string]::IsNullOrWhiteSpace($s)) { return $null }
    $s = $s.Trim()
    # Skip zero and placeholder dates
    if ($s -match '^(0|0001-01-01.*|1601-01-01.*)$') { return $null }
    $n = 0L
    if ([long]::TryParse($s, [ref]$n)) {
        # Classify numeric epochs by magnitude
        try {
            if     ($n -gt 10000000000000000) { return [datetime]::FromFileTimeUtc($n * 10) }   # WebKit microseconds since 1601
            elseif ($n -gt 100000000000000)   { return $Epoch.AddTicks($n * 10) }               # Unix microseconds (Firefox PRTime)
            elseif ($n -gt 100000000000)      { return $Epoch.AddMilliseconds($n) }             # Unix milliseconds
            elseif ($n -gt 100000000)         { return $Epoch.AddSeconds($n) }                  # Unix seconds
        } catch {}   # Out-of-range epoch values are ignored
        return $null
    }
    $d = [datetime]::MinValue
    if ([datetime]::TryParse($s, $Inv, $Sty, [ref]$d)) { $d } else { $null }
}

# KAPE folder label from the CSV path
function Get-KapeFolder([string]$Path) {
    # Single computer: the input folder itself is the KAPE folder
    if ($Scope -eq 1) { return (Split-Path $KapeRoot -Leaf) }
    # Group: the first folder level under the root names the computer's KAPE folder
    $parts = $Path.Substring($KapeRoot.Length).Trim('\') -split '\\'
    if ($parts.Count -le 1) { return '(root)' }
    $parts[0]
}

# Identity record per KAPE folder (created on first use)
$Id = @{}
function Get-Id([string]$kf) {
    if (-not $Id[$kf]) {
        $Id[$kf] = [pscustomobject]@{ KapeFolder=$kf; Hostname=''; HostSource=''; IP=''; IPSource='' }
    }
    $Id[$kf]
}

# First non-empty value among the named columns
function Get-First($Row, [string[]]$Names) {
    foreach ($n in $Names) { $v = $Row.$n; if ($null -ne $v -and "$v" -ne '') { return "$v" } }
    ''
}

# Header columns -> file type, or $null when the layout is not recognized
function Get-FileType([string[]]$H) {
    if ($H -contains 'Created0x10')                                     { return 'MFT' }
    if ($H -contains 'EventId' -and $H -contains 'TimeCreated')         { return 'Evtx' }
    if ($H -contains 'RunTime' -and $H -contains 'ExecutableName')      { return 'PrefetchTimeline' }
    if ($H -contains 'LastRun' -and $H -contains 'ExecutableName')      { return 'Prefetch' }
    if ($H -contains 'SourceCreated' -and $H -contains 'TargetCreated') { return 'LNK' }
    if ($H | Where-Object { $_ -like '*KeyLastWriteTimestamp' })        { return 'Amcache' }
    if (($H | Where-Object { $BrowserUrl -contains $_ }) -and ($H | Where-Object { $BrowserTime -contains $_ })) { return 'Browser' }
    # RECmd output feeds the identity lookup only
    if ($H -contains 'KeyPath' -and $H -contains 'LastWriteTimestamp')  { return 'RECmd' }
    $null
}

# File type + header -> timestamp columns that become timeline rows
function Get-TimeColumns([string]$Type, [string[]]$H) {
    switch ($Type) {
        'MFT' {
            $c = 'Created0x10','LastModified0x10','LastRecordChange0x10','LastAccess0x10'
            # 0x30 ($FILE_NAME) timestamps are optional
            if ($Use0x30) { $c += 'Created0x30','LastModified0x30','LastRecordChange0x30','LastAccess0x30' }
            $c | Where-Object { $H -contains $_ }
        }
        'Evtx'             { 'TimeCreated' }
        'PrefetchTimeline' { 'RunTime' }
        'Prefetch'         { @('LastRun') + (0..6 | ForEach-Object { "PreviousRun$_" }) | Where-Object { $H -contains $_ } }
        'LNK'              { 'SourceCreated','SourceModified','SourceAccessed','TargetCreated','TargetModified','TargetAccessed' | Where-Object { $H -contains $_ } }
        'Amcache'          { $H | Where-Object { $_ -like '*KeyLastWriteTimestamp' } }
        'Browser'          { $H | Where-Object { $BrowserTime -contains $_ } }
    }
}

# File type + row -> @(Summary, Detail)
function Get-Text([string]$Type, $R) {
    switch -Wildcard ($Type) {
        'MFT' {
            $p = if ($R.ParentPath) { "$($R.ParentPath)\$($R.FileName)" } else { $R.FileName }
            return @($R.FileName, $p)
        }
        'Evtx' {
            $det = (@($R.Computer,$R.UserName,$R.RemoteHost,$R.ExecutableInfo,$R.PayloadData1,$R.PayloadData2,$R.PayloadData3) | Where-Object { $_ }) -join ' | '
            return @("EID $($R.EventId) | $($R.Channel) | $($R.MapDescription)", $det)
        }
        'Prefetch*' { return @($R.ExecutableName, (Get-First $R @('SourceFilename','SourceFile'))) }
        'LNK'       { return @((Get-First $R @('SourceFile')), (Get-First $R @('LocalPath','NetworkPath','TargetIDAbsolutePath','RelativePath'))) }
        'Amcache'   { return @((Get-First $R @('Name','ApplicationName','FileName')), (Get-First $R @('FullPath','Path','Name','ApplicationName'))) }
        'Browser'   { return @((Get-First $R $BrowserTitle), (Get-First $R $BrowserUrl)) }
    }
}

# Per-source counters for the summary
$Counts = @{}
#endregion

#region SECTION 3: DISCOVER, CLASSIFY, AND RESOLVE IDENTITY
# ==============================================================================
# SECTION 3: DISCOVER, CLASSIFY, AND RESOLVE IDENTITY
# Walk the input folder, sniff each CSV header to identify the parser that
# produced it, and pull hostname and IP from RECmd output and folder names.
# EvtxECmd hostnames are applied in Section 4.
# ==============================================================================
$OutFile = Join-Path $OutDir 'Merged_Timeline.csv'
$Jobs    = New-Object Collections.Generic.List[object]
$Skipped = New-Object Collections.Generic.List[string]

# Exclude the output file so a re-run does not merge its own results
Get-ChildItem -LiteralPath $KapeRoot -Recurse -Force -File -Filter *.csv -ErrorAction SilentlyContinue |
  Where-Object { $_.FullName -ne $OutFile -and $_.Name -notin 'Identity_Map.csv' } |
  ForEach-Object {
    # Read only the header line to classify the file
    $hdr = Get-Content -LiteralPath $_.FullName -TotalCount 1 -ErrorAction SilentlyContinue
    if (-not $hdr) { return }
    $cols = @($hdr -split ',' | ForEach-Object { $_.Trim().Trim('"') })
    $type = Get-FileType $cols
    if ($type) {
        $kf = Get-KapeFolder $_.FullName
        [void](Get-Id $kf)
        $Jobs.Add([pscustomobject]@{ Path=$_.FullName; Name=$_.Name; Type=$type; Cols=$cols; KapeFolder=$kf })
    }
    else { $Skipped.Add($_.FullName) }
  }
"Recognized CSVs: $($Jobs.Count)   Unrecognized: $($Skipped.Count)   KAPE folders: $($Id.Count)"
Step "FOUND recognized=$($Jobs.Count) unrecognized=$($Skipped.Count) folders=$($Id.Count)"
Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue

# RECmd pass: ComputerName value and Tcpip interface IPs per KAPE folder
foreach ($j in ($Jobs | Where-Object { $_.Type -eq 'RECmd' })) {
    Step "IDENTITY $($j.Path)"
    $e = Get-Id $j.KapeFolder
    Import-Csv -LiteralPath $j.Path |
      Where-Object { $_.KeyPath -match 'ComputerName\\ComputerName$|Services\\Tcpip\\Parameters\\Interfaces' } |
      ForEach-Object {
        if ($_.KeyPath -match 'ComputerName\\ComputerName$' -and $_.ValueName -eq 'ComputerName') {
            # First ComputerName value wins
            if (-not $e.Hostname -and $_.ValueData) { $e.Hostname = $_.ValueData.Trim(); $e.HostSource = 'RECmd' }
        }
        elseif ($_.ValueName -in 'DhcpIPAddress','IPAddress') {
            # Collect every IPv4 except 0.0.0.0, without duplicates
            foreach ($m in [regex]::Matches([string]$_.ValueData, $IpRx)) {
                $cur = @($e.IP -split ';' | Where-Object { $_ })
                if ($m.Value -ne '0.0.0.0' -and $m.Value -notin $cur) { $e.IP = ($cur + $m.Value) -join ';'; $e.IPSource = 'RECmd' }
            }
        }
      }
}

# Folder-name fallback for IP when the registry gave none
foreach ($e in $Id.Values) {
    if (-not $e.IP) {
        $m = [regex]::Match($e.KapeFolder, $IpRx)
        if ($m.Success) { $e.IP = $m.Value; $e.IPSource = 'FolderName' }
    }
}
#endregion

#region SECTION 4: PARSE AND MERGE (runspace pool, PS 5.1+)
# ==============================================================================
# SECTION 4: PARSE AND MERGE
# One runspace per timeline CSV (bounded by $Throttle). Each worker converts
# every timestamp column to UTC, drops values outside the window, and returns
# its rows. Workers touch no shared state; identity, counts, and logging are
# applied on the main thread after collection.
# ==============================================================================
$Throttle = [Math]::Min([Environment]::ProcessorCount, 8)

# Session state: helper functions + read-only variables for workers
$iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()

foreach ($n in 'ConvertTo-UtcTimestamp','Get-First','Get-TimeColumns','Get-Text') {
    $body = (Get-Item "function:$n").ScriptBlock.ToString()
    $iss.Commands.Add((New-Object System.Management.Automation.Runspaces.SessionStateFunctionEntry($n, $body)))
}

$shared = @{
    Inv = $Inv; Sty = $Sty; Epoch = $Epoch; Use0x30 = $Use0x30
    BrowserTime = $BrowserTime; BrowserUrl = $BrowserUrl; BrowserTitle = $BrowserTitle
    StartUtc = $StartUtc; EndExclusiveUtc = $EndExclusiveUtc; SourceLabel = $SourceLabel
}
foreach ($k in $shared.Keys) {
    $iss.Variables.Add((New-Object System.Management.Automation.Runspaces.SessionStateVariableEntry($k, $shared[$k], $null)))
}

# Worker: parse one CSV, return rows
$worker = {
    param($j)
    $label = $SourceLabel[$j.Type]
    $tcols = @(Get-TimeColumns $j.Type $j.Cols)
    $kf    = $j.KapeFolder
    $rows  = New-Object 'System.Collections.Generic.List[object]'
    $host1 = ''

    Import-Csv -LiteralPath $j.Path | ForEach-Object {
        $r = $_
        $text = $null
        if ($j.Type -eq 'Evtx' -and -not $host1 -and $r.Computer) { $host1 = $r.Computer }
        foreach ($c in $tcols) {
            $t = ConvertTo-UtcTimestamp $r.$c
            if (-not $t -or $t -lt $StartUtc -or $t -ge $EndExclusiveUtc) { continue }
            if ($null -eq $text) { $text = Get-Text $j.Type $r }
            $rows.Add([pscustomobject]@{
                UtcTimestamp=$t.ToString('yyyy-MM-dd HH:mm:ss.fffffff', $Inv); Source=$label; TimestampType=$c
                Hostname=$(if ($j.Type -eq 'Evtx') { $r.Computer } else { '' }); IP=''; KapeFolder=$kf
                Summary=$text[0]; Detail=$text[1]; SourceFile=$j.Name })
        }
    }
    [pscustomobject]@{ Path=$j.Path; Label=$label; KapeFolder=$kf; Host=$host1; Rows=$rows }
}

# Dispatch
$pool = [runspacefactory]::CreateRunspacePool(1, $Throttle, $iss, $Host)
$pool.ApartmentState = 'MTA'
$pool.Open()

$todo    = @($Jobs | Where-Object { $SourceLabel.ContainsKey($_.Type) } | Sort-Object Path)
$pending = New-Object 'System.Collections.Generic.List[object]'
foreach ($j in $todo) {
    $ps = [powershell]::Create()
    $ps.RunspacePool = $pool
    [void]$ps.AddScript($worker).AddArgument($j)
    $pending.Add([pscustomobject]@{ PS=$ps; Handle=$ps.BeginInvoke(); Job=$j })
}

# Collect as workers finish
$Results = New-Object 'System.Collections.Generic.List[object]'
$total = $pending.Count; $done = 0
try {
    while ($pending.Count -gt 0) {
        $finished = @($pending | Where-Object { $_.Handle.IsCompleted })
        if (-not $finished) { Start-Sleep -Milliseconds 200; continue }
        foreach ($p in $finished) {
            try {
                $out = $p.PS.EndInvoke($p.Handle)
                foreach ($o in $out) { $Results.Add($o) }
                foreach ($err in $p.PS.Streams.Error) { Write-Warning "$($p.Job.Path): $err" }
            }
            catch { Write-Warning "Worker failed for $($p.Job.Path): $($_.Exception.Message)" }
            finally { $p.PS.Dispose(); [void]$pending.Remove($p) }
            $done++
            Write-Progress -Activity 'Parsing CSVs' -Status "$done / $total" -PercentComplete (100 * $done / $total)
            Write-Host "Parsed [$($p.Job.Type)] $($p.Job.Path)"
        }
    }
}
finally {
    foreach ($p in $pending) { try { $p.PS.Stop(); $p.PS.Dispose() } catch {} }
    $pool.Close(); $pool.Dispose()
    Write-Progress -Activity 'Parsing CSVs' -Completed
}

# Single-threaded merge: rows, Evtx hostname fallback, counts, step log
$Rows = New-Object Collections.Generic.List[object]
foreach ($res in ($Results | Sort-Object Path)) {
    Step "$($res.Label) $($res.Path) rows=$($res.Rows.Count)"
    $e = Get-Id $res.KapeFolder
    if ($res.Host -and -not $e.Hostname) { $e.Hostname = $res.Host; $e.HostSource = 'EvtxECmd' }
    $Rows.AddRange($res.Rows)
    $Counts[$res.Label] = $res.Rows.Count + [int]$Counts[$res.Label]
}
#endregion

#region SECTION 5: IDENTITY, SORT, EXPORT, AND SUMMARY
# ==============================================================================
# SECTION 5: IDENTITY, SORT, EXPORT, AND SUMMARY
# Fill Hostname and IP on every row from the best-effort identity, write
# Identity_Map.csv and Merged_Timeline.csv, show the counts, and close the
# transcript.
# ==============================================================================
# Fill identity on every row; Evtx rows keep their own Computer value
foreach ($row in $Rows) {
    $e = $Id[$row.KapeFolder]
    if (-not $row.Hostname) { $row.Hostname = $e.Hostname }
    $row.IP = $e.IP
}

# Identity map output; flag folders that could not be resolved
$IdOut = $Id.Values | Sort-Object KapeFolder
$IdOut | Export-Csv (Join-Path $OutDir 'Identity_Map.csv') -NoTypeInformation
foreach ($e in $IdOut) {
    if (-not $e.Hostname -or -not $e.IP) { Step "IDENTITY GAP folder=$($e.KapeFolder) hostname='$($e.Hostname)' ip='$($e.IP)'" }
}
$IdOut | Format-Table KapeFolder, Hostname, HostSource, IP, IPSource -AutoSize

if ($Skipped.Count) { Write-Warning "Unrecognized CSV layout, skipped:`n$($Skipped -join "`n")" }

if ($Rows.Count -eq 0) {
    Write-Warning 'No events inside the date window.'
} else {
    Write-Host "Sorting $($Rows.Count) rows..."
    # The fixed-width ISO timestamp string sorts correctly as text
    $Rows | Sort-Object UtcTimestamp, Source | Export-Csv -LiteralPath $OutFile -NoTypeInformation -Encoding UTF8
    $Counts.GetEnumerator() | Sort-Object Name |
        ForEach-Object { [pscustomobject]@{ Source=$_.Name; Rows=$_.Value } } | Format-Table -AutoSize
    "Output: $OutFile"
}
Stop-Transcript | Out-Null
#endregion
