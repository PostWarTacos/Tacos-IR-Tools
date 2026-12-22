<#
==============================================================================
SCRIPT:       KAPE_CSV_Triage.ps1
PURPOSE:      Triage KAPE parsed-CSV output (EvtxECmd + RECmd) for a time window.
DESCRIPTION:  Recursively finds CSVs under $KapeRoot, classifies them by header
              (EvtxECmd event logs vs. RECmd registry output), filters rows to a
              UTC time window, and splits results into focused CSVs: software
              install/uninstall, registry access (Security 4657/4663), Sysmon
              registry events, other watched events, modified registry keys, and
              Uninstall keys changed in the window.
INPUT:        $KapeRoot - parent folder holding per-host KAPE output.
              $StartUtc / $EndUtc - time window (UTC).
OUTPUT:       $OutDir\MsiEvents.csv, Reg4657.csv, SysmonReg.csv, OtherEvents.csv,
              RegKeysModified.csv, UninstallInWindow.csv, Summary.csv,
              Step.log, and a Transcript_<timestamp>.txt.
NOTES:        Reads CSVs only. No mounting, no hive loading, no admin required.
              Existing output CSVs are deleted at the start of each run.
==============================================================================
#>

# ==============================================================================
# VARIABLE BLOCK
# Set the KAPE root, output folder, host-detection depth, UTC time window, and
# the event ID / channel watch lists.
# ==============================================================================
#region VARIABLE BLOCK
$KapeRoot  = 'C:\IR\KAPES'      # Parent folder holding all per-host KAPE output
$OutDir    = 'C:\IR\Out'        # Combined results, summary, step log
$HostDepth = 1                  # Folder levels under $KapeRoot that identify the host (used when a CSV has no Computer column)

# Time window (UTC)
$StartUtc  = [datetime]::SpecifyKind([datetime]'2026-09-01 00:00:00','Utc')
$EndUtc    = [datetime]::SpecifyKind([datetime]'2026-12-08 23:59:59','Utc')

# Dedicated outputs (software install/uninstall, registry access, Sysmon registry)
$MsiIds    = 11707,11708,11724,11725,1033,1034,1022,1035,1036,1040,1042   # Provider MsiInstaller
$RegIds    = 4657,4663                                                    # Channel Security
$SysmonIds = 12,13,14                                                     # Channel Sysmon

# Everything else of interest -> OtherEvents.csv. Channel regex -> event IDs.
$Watch = @(
  @{ Chan='^Security$';                   Ids=4624,4625,4634,4647,4648,4672,4768,4769,4771,4776,4740,4720,4722,4724,4728,4732,4756,4697,4698,4699,4702,4688,4719,5140,5145,1102 }
  @{ Chan='^System$';                     Ids=7045,7040,7036,104,1074,6005,6006,6008 }
  @{ Chan='TaskScheduler/Operational';    Ids=106,140,141,200,201 }
  @{ Chan='PowerShell/Operational';       Ids=4103,4104 }
  @{ Chan='Windows Defender/Operational';Ids=1116,1117,5001,5007,5010,5012 }
  @{ Chan='RemoteConnectionManager';      Ids=1149 }
  @{ Chan='LocalSessionManager';          Ids=21,22,24,25 }
  @{ Chan='WMI-Activity/Operational';     Ids=5857,5860,5861 }
  @{ Chan='Sysmon';                       Ids=1,3,8,10,11,19,20,21,22,23 }
)
#endregion VARIABLE BLOCK

# ==============================================================================
# SECTION 1: SETUP AND LOGGING
# Create the output folder, start the step log and transcript, resolve the KAPE
# root, and define the culture/style settings used for UTC timestamp parsing.
# ==============================================================================
#region SECTION 1: SETUP AND LOGGING
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$StepLog = "$OutDir\Step.log"
# Append a timestamped line to the step log
function Step([string]$m) { Add-Content -LiteralPath $StepLog -Value "$(Get-Date -Format o)  $m" }
Start-Transcript -Path "$OutDir\Transcript_$(Get-Date -Format yyyyMMdd_HHmmss).txt" | Out-Null
$KapeRoot = (Resolve-Path $KapeRoot).Path.TrimEnd('\')
"Window (UTC): $StartUtc -> $EndUtc"

$Inv = [Globalization.CultureInfo]::InvariantCulture
$Sty = [Globalization.DateTimeStyles]'AssumeUniversal,AdjustToUniversal'
#endregion SECTION 1: SETUP AND LOGGING

# ==============================================================================
# SECTION 2: HELPER FUNCTIONS
# Timestamp conversion, host-label extraction from the path, EvtxECmd payload
# JSON parsing, and the per-host counter used for the final summary.
# ==============================================================================
#region SECTION 2: HELPER FUNCTIONS
# Timestamp string -> UTC datetime, or $null
function ConvertTo-Utc([string]$s) {
    $d = [datetime]::MinValue
    if ($s -and [datetime]::TryParse($s, $Inv, $Sty, [ref]$d)) { $d } else { $null }
}

# Host label from the CSV path
function Get-PathHost([string]$Path) {
    $parts = $Path.Substring($KapeRoot.Length).Trim('\') -split '\\'
    if ($parts.Count -le 1) { return '(root)' }
    ($parts[0..([math]::Min($HostDepth,$parts.Count-1)-1)] -join '_')
}

# EvtxECmd Payload JSON (EventData.Data[] with @Name/#text) -> hashtable
function Get-PayloadFields([string]$Payload) {
    $h = @{}
    if (-not $Payload) { return $h }
    try {
        foreach ($x in @(($Payload | ConvertFrom-Json -ErrorAction Stop).EventData.Data)) {
            if ($x.'@Name') { $h[$x.'@Name'] = $x.'#text' }
        }
    } catch {}   # Malformed payload JSON: return what was parsed
    $h
}

# Per-host counters for Summary.csv; creates the host row on first use
$Totals = @{}
function Bump($h,$k) {
    if (-not $Totals[$h]) {
        $Totals[$h] = [pscustomobject]@{Host=$h;Msi=0;Sec4657_4663=0;SysmonReg=0;Other=0;RegKeys=0;UninstallKeys=0}
    }
    $Totals[$h].$k++
}
#endregion SECTION 2: HELPER FUNCTIONS

# ==============================================================================
# SECTION 3: DISCOVER AND CLASSIFY CSVS
# Sniff each CSV header to separate EvtxECmd event CSVs from RECmd registry
# CSVs, then clear previous output files so each run starts clean.
# ==============================================================================
#region SECTION 3: DISCOVER AND CLASSIFY CSVS
$Evtx = New-Object Collections.Generic.List[string]
$Reg  = New-Object Collections.Generic.List[string]
Get-ChildItem -LiteralPath $KapeRoot -Recurse -Force -File -Filter *.csv -ErrorAction SilentlyContinue |
  ForEach-Object {
    $hdr = Get-Content -LiteralPath $_.FullName -TotalCount 1 -ErrorAction SilentlyContinue
    if (-not $hdr) { return }   # Skip empty files
    if     ($hdr -match 'EventId' -and $hdr -match 'PayloadData1')            { $Evtx.Add($_.FullName) }
    elseif ($hdr -match 'KeyPath' -and $hdr -match 'LastWriteTimestamp')      { $Reg.Add($_.FullName) }
  }
"EvtxECmd CSVs: $($Evtx.Count)   RECmd CSVs: $($Reg.Count)"
Step "FOUND evtx=$($Evtx.Count) reg=$($Reg.Count)"

# Fresh outputs per run
'MsiEvents','Reg4657','SysmonReg','OtherEvents','RegKeysModified','UninstallInWindow' |
  ForEach-Object { Remove-Item -LiteralPath "$OutDir\$_.csv" -Force -ErrorAction SilentlyContinue }
#endregion SECTION 3: DISCOVER AND CLASSIFY CSVS

# ==============================================================================
# SECTION 4: EVENT CSV PROCESSING (EvtxECmd)
# Classify each event row (MSI, Security registry, Sysmon registry, other
# watched), apply the UTC window, and append results to per-category CSVs.
# ==============================================================================
#region SECTION 4: EVENT CSV PROCESSING (EvtxECmd)
foreach ($f in $Evtx) {
    Step "EVTX $f"; Write-Host "Parsing $f"
    $pathHost = Get-PathHost $f
    $msi = New-Object Collections.Generic.List[object]
    $sec = New-Object Collections.Generic.List[object]
    $sys = New-Object Collections.Generic.List[object]
    $oth = New-Object Collections.Generic.List[object]

    Import-Csv -LiteralPath $f | ForEach-Object {
        $id = 0; if (-not [int]::TryParse($_.EventId,[ref]$id)) { return }

        # Classify before parsing the timestamp so most rows exit cheaply
        $cat = $null
        if     ($id -in $MsiIds    -and $_.Provider -eq 'MsiInstaller')  { $cat = 'msi' }
        elseif ($id -in $RegIds    -and $_.Channel  -eq 'Security')      { $cat = 'sec' }
        elseif ($id -in $SysmonIds -and $_.Channel  -match 'Sysmon')     { $cat = 'sys' }
        else {
            foreach ($w in $Watch) {
                if ($id -in $w.Ids -and $_.Channel -match $w.Chan) { $cat = 'oth'; break }
            }
        }
        if (-not $cat) { return }

        # Enforce the time window; prefer the Computer column over the path-derived host
        $t = ConvertTo-Utc $_.TimeCreated
        if (-not $t -or $t -lt $StartUtc -or $t -gt $EndUtc) { return }
        $H = if ($_.Computer) { $_.Computer } else { $pathHost }

        switch ($cat) {
            'msi' {
                $msi.Add([pscustomobject]@{
                    Host=$H; TimeUtc=$t; Id=$id; User=$_.UserName; Map=$_.MapDescription
                    Message=(($_.PayloadData1,$_.PayloadData2,$_.PayloadData3 -join ' ') -replace '\s+',' ').Trim()
                    Source=$f }); Bump $H 'Msi'
            }
            'sec' {
                # Keep only registry object access (4657/4663 on \REGISTRY\ paths)
                $d = Get-PayloadFields $_.Payload
                if ($d['ObjectName'] -like '\REGISTRY\*') {
                    $sec.Add([pscustomobject]@{
                        Host=$H; TimeUtc=$t; Id=$id; User="$($d['SubjectDomainName'])\$($d['SubjectUserName'])"
                        Process=$d['ProcessName']; Object=$d['ObjectName']; Value=$d['ObjectValueName']
                        Op=$d['OperationType']; Old=$d['OldValue']; New=$d['NewValue']; Source=$f })
                    Bump $H 'Sec4657_4663'
                }
            }
            'sys' {
                $d = Get-PayloadFields $_.Payload
                $sys.Add([pscustomobject]@{
                    Host=$H; TimeUtc=$t; Id=$id; EventType=$d['EventType']; Image=$d['Image']
                    User=$d['User']; Target=$d['TargetObject']; Details=$d['Details']
                    NewName=$d['NewName']; Source=$f }); Bump $H 'SysmonReg'
            }
            'oth' {
                $d = Get-PayloadFields $_.Payload
                $oth.Add([pscustomobject]@{
                    Host=$H; TimeUtc=$t; Channel=$_.Channel; Provider=$_.Provider; Id=$id; Map=$_.MapDescription
                    User=$_.UserName; Remote=$_.RemoteHost
                    P1=$_.PayloadData1; P2=$_.PayloadData2; P3=$_.PayloadData3
                    P4=$_.PayloadData4; P5=$_.PayloadData5; P6=$_.PayloadData6
                    LogonType=$d['LogonType']; TargetUser=$d['TargetUserName']; IpAddress=$d['IpAddress']
                    Process=$d['NewProcessName']; CmdLine=$d['CommandLine']; Source=$f }); Bump $H 'Other'
            }
        }
    }
    # Append this file's results to the combined per-category CSVs
    if ($msi.Count) { $msi | Export-Csv "$OutDir\MsiEvents.csv"   -NoTypeInformation -Append }
    if ($sec.Count) { $sec | Export-Csv "$OutDir\Reg4657.csv"     -NoTypeInformation -Append }
    if ($sys.Count) { $sys | Export-Csv "$OutDir\SysmonReg.csv"   -NoTypeInformation -Append }
    if ($oth.Count) { $oth | Export-Csv "$OutDir\OtherEvents.csv" -NoTypeInformation -Append }
}
#endregion SECTION 4: EVENT CSV PROCESSING (EvtxECmd)

# ==============================================================================
# SECTION 5: REGISTRY CSV PROCESSING (RECmd)
# Keep registry keys whose last-write time falls in the window, and separately
# extract CurrentVersion\Uninstall keys to show software changes.
# ==============================================================================
#region SECTION 5: REGISTRY CSV PROCESSING (RECmd)
foreach ($f in $Reg) {
    Step "REG $f"; Write-Host "Parsing $f"
    $H = Get-PathHost $f
    $keys = New-Object Collections.Generic.List[object]
    $uns  = New-Object Collections.Generic.List[object]

    Import-Csv -LiteralPath $f | ForEach-Object {
        $t = ConvertTo-Utc $_.LastWriteTimestamp
        if (-not $t -or $t -lt $StartUtc -or $t -gt $EndUtc) { return }
        $row = [pscustomobject]@{
            Host=$H; LastWriteUtc=$t; HiveType=$_.HiveType; Category=$_.Category
            Description=$_.Description; KeyPath=$_.KeyPath; ValueName=$_.ValueName
            ValueData=$_.ValueData; ValueData2=$_.ValueData2; ValueData3=$_.ValueData3
            Deleted=$_.Deleted; HivePath=$_.HivePath; Source=$f }
        $keys.Add($row); Bump $H 'RegKeys'
        if ($_.KeyPath -match 'CurrentVersion\\Uninstall') { $uns.Add($row); Bump $H 'UninstallKeys' }
    }
    if ($keys.Count) { $keys | Export-Csv "$OutDir\RegKeysModified.csv"    -NoTypeInformation -Append }
    if ($uns.Count)  { $uns  | Export-Csv "$OutDir\UninstallInWindow.csv" -NoTypeInformation -Append }
}
#endregion SECTION 5: REGISTRY CSV PROCESSING (RECmd)

# ==============================================================================
# SECTION 6: SUMMARY
# Write the per-host counts to Summary.csv, display them, and stop the
# transcript.
# ==============================================================================
#region SECTION 6: SUMMARY
$Sum = $Totals.Values | Sort-Object Host
$Sum | Export-Csv "$OutDir\Summary.csv" -NoTypeInformation
$Sum | Format-Table -AutoSize
"Output: $OutDir"
Stop-Transcript | Out-Null
#endregion SECTION 6: SUMMARY
