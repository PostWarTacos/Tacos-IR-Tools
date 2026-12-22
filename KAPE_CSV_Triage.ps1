<#
==============================================================================
KAPE_CSV_Triage.ps1
==============================================================================
.SYNOPSIS
    Offline triage of KAPE-parsed CSV output (EvtxECmd and RECmd).

.DESCRIPTION
    Reads only CSVs under the input folder. No mounting, no hive loading, and
    no admin rights are required. CSVs are classified by header sniffing:
      - EvtxECmd: EventId + PayloadData1 columns
      - RECmd:    KeyPath + LastWriteTimestamp columns
    Rows inside the UTC time window are written to these files:
      - MsiEvents.csv          MSI install/uninstall events
      - Reg4657.csv            Security 4657/4663 registry access
      - SysmonReg.csv          Sysmon 12/13/14 registry events
      - OtherEvents.csv        Watch-list events (logon, services, tasks, etc.)
      - RegKeysModified.csv    Registry keys written inside the window
      - UninstallInWindow.csv  Uninstall keys written inside the window
      - KAPE_Triage_Summary.csv  Per-host counts
    A step log and a transcript are also written to the output folder.

.NOTES
    Input : per-host KAPE CSV folders (default "$env:USERPROFILE\_IR\KAPES")
    Output: triage CSVs, Step.log, Transcript_*.txt (default "$env:USERPROFILE\_IR\out")
    Admin : not required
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

$DefaultInputDir = "$env:USERPROFILE\_IR\KAPES"
$DefaultOutDir   = "$env:USERPROFILE\_IR\out"
#endregion

#region SECTION 1: VARIABLES AND EVENT FILTERS
# ==============================================================================
# SECTION 1: VARIABLES AND EVENT FILTERS
# Prompt for paths and the UTC time window, then define the event IDs that
# route to dedicated outputs and the watch list that feeds OtherEvents.csv.
# ==============================================================================
$KapeRoot  = Read-Default 'INPUT folder containing per-host KAPE CSV output (EvtxECmd/RECmd)'   $DefaultInputDir
$OutDir    = Read-Default 'OUTPUT folder for triage CSVs, step log, and transcript'             $DefaultOutDir
$HostDepth = Read-Default 'Host depth: folder levels under input that name the host (used when a CSV lacks a Computer column)' 1
# Window bounds are forced to UTC so comparisons against parsed timestamps are exact
$StartUtc  = [datetime]::SpecifyKind([datetime](Read-Default 'Time window START (UTC, yyyy-MM-dd HH:mm:ss)' '2026-09-01 00:00:00'), 'Utc')
$EndUtc    = [datetime]::SpecifyKind([datetime](Read-Default 'Time window END (UTC, yyyy-MM-dd HH:mm:ss)'   '2026-12-08 23:59:59'), 'Utc')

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
#endregion

#region SECTION 2: SETUP AND HELPER FUNCTIONS
# ==============================================================================
# SECTION 2: SETUP AND HELPER FUNCTIONS
# Create the output folder, start the step log and transcript, and define the
# helpers for timestamps, host labels, payload parsing, and per-host counters.
# ==============================================================================
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$StepLog = "$OutDir\Step.log"
# Append a timestamped line to the step log
function Step([string]$m) { Add-Content -LiteralPath $StepLog -Value "$(Get-Date -Format o)  $m" }
Start-Transcript -Path "$OutDir\Transcript_$(Get-Date -Format yyyyMMdd_HHmmss).txt" | Out-Null
# Normalize the root so path substring math in Get-PathHost is reliable
$KapeRoot = (Resolve-Path $KapeRoot).Path.TrimEnd('\')
"Window (UTC): $StartUtc -> $EndUtc"

$Inv = [Globalization.CultureInfo]::InvariantCulture
$Sty = [Globalization.DateTimeStyles]'AssumeUniversal,AdjustToUniversal'

# Timestamp string -> UTC datetime, or $null
function ConvertTo-Utc([string]$s) {
    $d = [datetime]::MinValue
    if ($s -and [datetime]::TryParse($s, $Inv, $Sty, [ref]$d)) { $d } else { $null }
}

# Host label from the CSV path
function Get-PathHost([string]$Path) {
    # Take the first $HostDepth folder levels under the root as the host name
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
    } catch {}   # Malformed payload JSON is ignored; fields stay empty
    $h
}

# Per-host counters for the summary CSV
$Totals = @{}
function Bump($h,$k) {
    # Create the host row on first use, then increment the named counter
    if (-not $Totals[$h]) {
        $Totals[$h] = [pscustomobject]@{Host=$h;Msi=0;Sec4657_4663=0;SysmonReg=0;Other=0;RegKeys=0;UninstallKeys=0}
    }
    $Totals[$h].$k++
}
#endregion

#region SECTION 3: DISCOVER AND CLASSIFY CSVS
# ==============================================================================
# SECTION 3: DISCOVER AND CLASSIFY CSVS
# Walk the input folder, sniff each CSV header to separate EvtxECmd output
# from RECmd output, and clear prior outputs so each run starts fresh.
# ==============================================================================
$Evtx = New-Object Collections.Generic.List[string]
$Reg  = New-Object Collections.Generic.List[string]
Get-ChildItem -LiteralPath $KapeRoot -Recurse -Force -File -Filter *.csv -ErrorAction SilentlyContinue |
  ForEach-Object {
    # Read only the header line to classify the file
    $hdr = Get-Content -LiteralPath $_.FullName -TotalCount 1 -ErrorAction SilentlyContinue
    if (-not $hdr) { return }
    if     ($hdr -match 'EventId' -and $hdr -match 'PayloadData1')            { $Evtx.Add($_.FullName) }
    elseif ($hdr -match 'KeyPath' -and $hdr -match 'LastWriteTimestamp')      { $Reg.Add($_.FullName) }
  }
"EvtxECmd CSVs: $($Evtx.Count)   RECmd CSVs: $($Reg.Count)"
Step "FOUND evtx=$($Evtx.Count) reg=$($Reg.Count)"

# Fresh outputs per run (outputs are written with -Append below)
'MsiEvents','Reg4657','SysmonReg','OtherEvents','RegKeysModified','UninstallInWindow' |
  ForEach-Object { Remove-Item -LiteralPath "$OutDir\$_.csv" -Force -ErrorAction SilentlyContinue }
#endregion

#region SECTION 4: EVENT CSV PARSING (EVTXECMD)
# ==============================================================================
# SECTION 4: EVENT CSV PARSING (EVTXECMD)
# Classify each event by ID and channel, filter to the time window, expand the
# JSON payload where needed, and append rows to the matching output CSV.
# ==============================================================================
foreach ($f in $Evtx) {
    Step "EVTX $f"; Write-Host "Parsing $f"
    $pathHost = Get-PathHost $f
    $msi = New-Object Collections.Generic.List[object]
    $sec = New-Object Collections.Generic.List[object]
    $sys = New-Object Collections.Generic.List[object]
    $oth = New-Object Collections.Generic.List[object]

    Import-Csv -LiteralPath $f | ForEach-Object {
        # Skip rows with a non-numeric EventId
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

        # Drop events outside the UTC window
        $t = ConvertTo-Utc $_.TimeCreated
        if (-not $t -or $t -lt $StartUtc -or $t -gt $EndUtc) { return }
        # Prefer the Computer column; fall back to the folder-derived host
        $H = if ($_.Computer) { $_.Computer } else { $pathHost }

        switch ($cat) {
            'msi' {
                $msi.Add([pscustomobject]@{
                    Host=$H; TimeUtc=$t; Id=$id; User=$_.UserName; Map=$_.MapDescription
                    Message=(($_.PayloadData1,$_.PayloadData2,$_.PayloadData3 -join ' ') -replace '\s+',' ').Trim()
                    Source=$f }); Bump $H 'Msi'
            }
            'sec' {
                $d = Get-PayloadFields $_.Payload
                # Keep only registry object access, not file or other object types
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
    # Flush this file's rows to the output CSVs
    if ($msi.Count) { $msi | Export-Csv "$OutDir\MsiEvents.csv"   -NoTypeInformation -Append }
    if ($sec.Count) { $sec | Export-Csv "$OutDir\Reg4657.csv"     -NoTypeInformation -Append }
    if ($sys.Count) { $sys | Export-Csv "$OutDir\SysmonReg.csv"   -NoTypeInformation -Append }
    if ($oth.Count) { $oth | Export-Csv "$OutDir\OtherEvents.csv" -NoTypeInformation -Append }
}
#endregion

#region SECTION 5: REGISTRY CSV PARSING (RECMD)
# ==============================================================================
# SECTION 5: REGISTRY CSV PARSING (RECMD)
# Keep registry keys last written inside the time window and split out
# CurrentVersion\Uninstall keys into their own output.
# ==============================================================================
foreach ($f in $Reg) {
    Step "REG $f"; Write-Host "Parsing $f"
    $H = Get-PathHost $f
    $keys = New-Object Collections.Generic.List[object]
    $uns  = New-Object Collections.Generic.List[object]

    Import-Csv -LiteralPath $f | ForEach-Object {
        # Drop keys last written outside the UTC window
        $t = ConvertTo-Utc $_.LastWriteTimestamp
        if (-not $t -or $t -lt $StartUtc -or $t -gt $EndUtc) { return }
        $row = [pscustomobject]@{
            Host=$H; LastWriteUtc=$t; HiveType=$_.HiveType; Category=$_.Category
            Description=$_.Description; KeyPath=$_.KeyPath; ValueName=$_.ValueName
            ValueData=$_.ValueData; ValueData2=$_.ValueData2; ValueData3=$_.ValueData3
            Deleted=$_.Deleted; HivePath=$_.HivePath; Source=$f }
        $keys.Add($row); Bump $H 'RegKeys'
        # Uninstall keys also go to a dedicated list for software-change review
        if ($_.KeyPath -match 'CurrentVersion\\Uninstall') { $uns.Add($row); Bump $H 'UninstallKeys' }
    }
    if ($keys.Count) { $keys | Export-Csv "$OutDir\RegKeysModified.csv"    -NoTypeInformation -Append }
    if ($uns.Count)  { $uns  | Export-Csv "$OutDir\UninstallInWindow.csv" -NoTypeInformation -Append }
}
#endregion

#region SECTION 6: SUMMARY
# ==============================================================================
# SECTION 6: SUMMARY
# Write the per-host counts to KAPE_Triage_Summary.csv, show them on screen,
# and close the transcript.
# ==============================================================================
$Sum = $Totals.Values | Sort-Object Host
$Sum | Export-Csv "$OutDir\KAPE_Triage_Summary.csv" -NoTypeInformation
$Sum | Format-Table -AutoSize
"Output: $OutDir"
Stop-Transcript | Out-Null
#endregion
