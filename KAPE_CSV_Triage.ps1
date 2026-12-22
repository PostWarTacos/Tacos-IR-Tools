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
      - OtherEvents.csv        Watch-list events; DefenderTamper=True marks Defender disable/exclusion changes
      - RegKeysModified.csv    Registry keys written inside the window
      - UninstallInWindow.csv  Uninstall keys written inside the window
      - KAPE_Triage_Summary.csv  Per-host counts
    A step log and a transcript are also written to the output folder.

.NOTES
    Input : per-host KAPE CSV folders (default E:\IR\KAPES)
    Output: triage CSVs, Step.log, Transcript_*.txt (default E:\IR\out)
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

$DefaultInputDir = 'E:\IR\KAPES'
$DefaultOutDir   = 'E:\IR\out'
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
# First matching entry wins. Channel regexes are matched against the EvtxECmd Channel column.
$Watch = @(
  # Security: logon, Kerberos/NTLM, account and group changes, tasks, services, firewall, AD, devices
  @{ Chan='^Security$';                   Ids=4624,4625,4634,4647,4648,4672,4768,4769,4771,4776,4740,4720,4722,4724,4728,4732,4756,4697,4698,4699,4702,4688,4719,5140,5145,1102,
                                              4700,4701,4723,4725,4726,4738,4767,4729,4733,4757,4727,4731,4735,4737,
                                              4616,4703,4673,4674,4778,4779,4946,4947,4948,4950,
                                              4662,5136,4741,4742,4964,4649,4765,4766,4794,6416,4798,4799 }
  # System: service control, crashes, shutdown, unexpected reboot
  @{ Chan='^System$';                     Ids=7045,7040,7036,104,1074,6005,6006,6008,7034,7031,7030,7023,7024,41,1001 }
  @{ Chan='TaskScheduler/Operational';    Ids=106,140,141,200,201,100,102,129,142 }
  @{ Chan='PowerShell/Operational';       Ids=4100,4103,4104,4105,4106 }
  # Classic Windows PowerShell log (catches PowerShell v2 downgrade); anchored to avoid matching the Operational log
  @{ Chan='^Windows PowerShell$';         Ids=400,403,600,800 }
  # 1151 = periodic health report; emitted only when RTP/OA/IOAV/BM state changes (see Section 4)
  @{ Chan='Windows Defender/Operational';Ids=1116,1117,5001,5007,5010,5012,1006,1007,1008,1015,1118,1119,5004,5008,1121,1122,1151 }
  @{ Chan='RemoteConnectionManager';      Ids=1149 }
  @{ Chan='RdpCoreTS';                    Ids=98,131,148 }
  @{ Chan='TerminalServices-RDPClient/Operational'; Ids=1024,1102 }
  @{ Chan='LocalSessionManager';          Ids=21,22,23,24,25,39,40 }
  @{ Chan='WMI-Activity/Operational';     Ids=5857,5858,5860,5861 }
  @{ Chan='WinRM/Operational';            Ids=6,91,168 }
  @{ Chan='Windows Firewall With Advanced Security'; Ids=2004,2005,2006,2033 }
  @{ Chan='Bits-Client/Operational';      Ids=3,59,60,61 }
  @{ Chan='AppLocker';                    Ids=8003,8004,8006,8007 }
  @{ Chan='CodeIntegrity/Operational';   Ids=3033,3034,3077 }
  @{ Chan='DriverFrameworks-UserMode/Operational'; Ids=2003,2100,2101 }
  @{ Chan='OpenSSH/Operational';          Ids=4 }
  @{ Chan='^Application$';                Ids=1000,1002 }
  # Sysmon 7 (image load) intentionally omitted: very high volume
  @{ Chan='Sysmon';                       Ids=1,2,3,5,6,8,9,10,11,15,17,18,19,20,21,22,23,25,26 }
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

# Last-seen Defender protection state per host, used to emit 1151 rows only on change
$DefState = @{}

# Defender Task Scheduler noise: built-in Defender tasks launching MpCmdRun from the Platform folder
function Test-DefenderTaskNoise($d) {
    $task = [string]$d['TaskName']
    if ($task -notlike '\Microsoft\Windows\Windows Defender\*') { return $false }
    $p = [string]($d['Path'] + $d['ActionName'])
    (-not $p) -or ($p -like 'C:\ProgramData\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe*')
}

# Registry-style 5007 values that matter for tamper review
$DefTamperRx = 'Exclusions\\(Paths|Processes|Extensions|IpAddresses)|DisableRealtimeMonitoring|DisableAntiSpyware|DisableAntiVirus|DisableBehaviorMonitoring|DisableIOAVProtection|DisableOnAccessProtection|DisableScanOnRealtimeEnable|\\Real-Time Protection\\|TamperProtection|Windows Defender\\Features\\|ASR\\Rules'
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
                        Op=$d['OperationType']; Old=$d['OldValue']; New=$d['NewValue']; Source=$f
                        RecordId=$_.EventRecordId; SourceFile=$_.SourceFile })
                    Bump $H 'Sec4657_4663'
                }
            }
            'sys' {
                $d = Get-PayloadFields $_.Payload
                $sys.Add([pscustomobject]@{
                    Host=$H; TimeUtc=$t; Id=$id; EventType=$d['EventType']; Image=$d['Image']
                    User=$d['User']; Target=$d['TargetObject']; Details=$d['Details']
                    NewName=$d['NewName']; Source=$f
                    RecordId=$_.EventRecordId; SourceFile=$_.SourceFile }); Bump $H 'SysmonReg'
            }
            'oth' {
                $d = Get-PayloadFields $_.Payload

                # Drop built-in Defender maintenance tasks
                if ($_.Channel -match 'TaskScheduler' -and (Test-DefenderTaskNoise $d)) { return }

                # 1151: keep only when the RTP/OA/IOAV/BM state differs from the last report for this host
                if ($id -eq 1151 -and $_.Channel -match 'Defender') {
                    $st = "$($d['RTP state'])|$($d['OA state'])|$($d['IOAV state'])|$($d['BM state'])"
                    if ($DefState[$H] -eq $st) { return }
                    $DefState[$H] = $st
                }

                $ov = $d['Old Value']; $nv = $d['New Value']
                $oth.Add([pscustomobject]@{
                    Host=$H; TimeUtc=$t; Channel=$_.Channel; Provider=$_.Provider; Id=$id; Map=$_.MapDescription
                    RecordId=$_.EventRecordId; UserSid=$_.UserId; Keywords=$_.Keywords
                    ProcId=$_.ProcessId; Hidden=$_.HiddenRecord
                    User=$_.UserName; Remote=$_.RemoteHost; ExeInfo=$_.ExecutableInfo
                    P1=$_.PayloadData1; P2=$_.PayloadData2; P3=$_.PayloadData3
                    P4=$_.PayloadData4; P5=$_.PayloadData5; P6=$_.PayloadData6
                    LogonType=$d['LogonType']; TargetUser=$d['TargetUserName']; IpAddress=$d['IpAddress']
                    Process=$d['NewProcessName']; CmdLine=$d['CommandLine']
                    SubjectUser=$d['SubjectUserName']; WorkstationName=$d['WorkstationName']; ProcessName=$d['ProcessName']
                    ServiceName=$d['ServiceName']; ImagePath=$d['ImagePath']; TaskName=$d['TaskName']; ShareName=$d['ShareName']
                    ThreatName=$d['Threat Name']; ScriptBlock=$d['ScriptBlockText']; TargetFilename=$d['TargetFilename']
                    OldValue=$ov; NewValue=$nv
                    DefenderTamper=[bool](($id -in 5001,5004,5007,5010,5012) -and $_.Channel -match 'Defender' -and ("$ov $nv" -match $DefTamperRx -or $id -ne 5007))
                    RtpState=$d['RTP state']; OaState=$d['OA state']; IoavState=$d['IOAV state']; BmState=$d['BM state']
                    FullScanAge=$d['Last full scan age']
                    SourceFile=$_.SourceFile; Source=$f }); Bump $H 'Other'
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
