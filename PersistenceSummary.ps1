<#
==============================================================================
PersistenceSummary.ps1
==============================================================================
.SYNOPSIS
    Offline persistence and execution-evidence summary from the raw files of a
    Windows volume (KAPE collection, mounted FTK image, or a C:\ copy).

.DESCRIPTION
    Works on the collected files themselves, not on parsed CSVs. The input
    folder is searched (up to the chosen depth) for volume roots, meaning any
    folder that holds Windows\System32\config\SYSTEM. Each root is one host.
    For every host the script combines these artifacts into one table:
      - Run keys and related autoruns (RunKey, RegAutorun): Run, RunOnce,
        Policies\Explorer\Run, Winlogon, AppInit_DLLs, IFEO Debugger, Active
        Setup, Command Processor AutoRun, BootExecute (RECmd batch run)
      - Services and drivers (Service): ImagePath, ServiceDll, start type
      - Scheduled tasks (ScheduledTask): Windows\System32\Tasks XML files
      - Startup folders (StartupFolder): per-user and all-users, .lnk resolved
      - WMI subscriptions (WmiSubscription): strings carved from OBJECTS.DATA
      - AppData (AppData): executables and scripts under each user's AppData
        (Roaming, Local, LocalLow) that are unsigned, recent, hidden, or use a
        double extension; DLLs and scripts are only checked when in the window
      - Amcache (Amcache): file entries from Amcache.hve (AmcacheParser)
      - Shimcache (Shimcache): AppCompatCache from SYSTEM (AppCompatCacheParser)
    Each row is checked and flagged:
      - Unsigned, UnsignedInOsPath, SigNotValid: Authenticode status of the
        binary, when the binary exists inside the collection
      - UserWritablePath: Users, ProgramData, Windows\Temp, Windows\Tasks, etc.
      - RecentFileCreated: binary created inside the UTC window
      - RecentEntry: artifact timestamp inside the UTC window
      - LOLBin, EncodedCmd, RemoteContent: proxy binaries, encoded PowerShell,
        http(s) or UNC references in the command line
      - FileNotInCollection: binary is referenced but was not collected
      - InAmcache / InShimcache columns show cross-artifact corroboration
    Registry hives are copied (with their .LOG files) to a work folder first,
    so transaction-log replay never touches the evidence.
    Outputs:
      - Persistence_Summary.csv  All persistence rows plus flagged Amcache and
                                 Shimcache rows, highest score first
      - Persistence_Flagged.csv  Rows with Score above zero
      - Persistence_Counts.csv   Per-host counts by source
    A step log and a transcript are also written to the output folder.

.NOTES
    Input : folder holding one or more Windows volume roots (default
            "$env:USERPROFILE\_IR\KAPES"); a mounted image root such as E:\ works
    Tools : RECmd.exe, AmcacheParser.exe, AppCompatCacheParser.exe from the
            Zimmerman folder (default "$env:USERPROFILE\_IR-Tools\Zimmerman")
    Output: summary CSVs, Step.log, Transcript_*.txt (default "$env:USERPROFILE\_IR\out")
    Admin : not required
    Safety: read-only against evidence; files are opened with shared read access
    Option: 'Keep every Amcache/Shimcache row' disables the Score filter on them
            'Scan AppData' walks every user profile and can be slow on large images
    Limits: WMI rows are carved strings, not a parsed repository. Catalog-signed
            OS files can read as NotSigned off the source host. File creation
            times are only as good as the collection method preserved them.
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
$DefaultToolsDir = "$env:USERPROFILE\_IR-Tools\Zimmerman"
#endregion

#region SECTION 1: VARIABLES AND DETECTION RULES
# ==============================================================================
# SECTION 1: VARIABLES AND DETECTION RULES
# Prompt for paths and the UTC window, then define the registry autorun rules,
# user-writable path pattern, proxy binaries, and flag weights.
# ==============================================================================
$EvidenceRoot   = Read-Default 'INPUT folder: KAPE output, mounted image (for example E:\), or C:\ copy' $DefaultInputDir
$OutDir         = Read-Default 'OUTPUT folder for summary CSVs, step log, and transcript'                 $DefaultOutDir
$ToolsDir       = Read-Default 'Zimmerman tools folder (RECmd, AmcacheParser, AppCompatCacheParser)'      $DefaultToolsDir
$MaxDepth       = Read-Default 'Search depth: folder levels under input that may hold Windows\System32'   3
# Window bounds are forced to UTC so comparisons against parsed timestamps are exact
$StartUtc       = [datetime]::SpecifyKind([datetime](Read-Default 'Recent window START (UTC, yyyy-MM-dd HH:mm:ss)' '2026-09-01 00:00:00'), 'Utc')
$EndUtc         = [datetime]::SpecifyKind([datetime](Read-Default 'Recent window END (UTC, yyyy-MM-dd HH:mm:ss)'   '2026-12-08 23:59:59'), 'Utc')
$IncludeAllExec = Read-Default 'Keep every Amcache/Shimcache row? (false = only rows scoring 2 or more)' $false
$HashFiles      = Read-Default 'SHA256 collected binaries? (true/false)'                                  $true
$ScanAppData    = Read-Default 'Scan each user AppData for executables and scripts? (true/false)'        $true
$KeepWork       = Read-Default 'Keep staged hive copies and tool CSVs under OUTPUT\_work? (true/false)'   $false

# Rows from Amcache/Shimcache need at least this score to be kept (unless all are kept)
$ExecMinScore = 2
# WMI repository files larger than this are skipped (read into memory for carving)
$WmiMaxMB     = 1024

# Registry autorun rules: Name matches the RECmd Description column.
# ValueRegex limits which values count; Benign drops known-default values.
$RegRules = @(
    @{ Name='HKCU Run';                Hive='NTUSER';   Key='Software\Microsoft\Windows\CurrentVersion\Run';                    Rec=$false; Source='RunKey';     ValueRegex=$null; Benign=$false }
    @{ Name='HKCU RunOnce';            Hive='NTUSER';   Key='Software\Microsoft\Windows\CurrentVersion\RunOnce';               Rec=$false; Source='RunKey';     ValueRegex=$null; Benign=$false }
    @{ Name='HKCU Policies Run';       Hive='NTUSER';   Key='Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'; Rec=$false; Source='RunKey';     ValueRegex=$null; Benign=$false }
    @{ Name='HKCU Windows Load/Run';   Hive='NTUSER';   Key='Software\Microsoft\Windows NT\CurrentVersion\Windows';            Rec=$false; Source='RegAutorun'; ValueRegex='^(Load|Run)$'; Benign=$true }
    @{ Name='HKCU Winlogon';           Hive='NTUSER';   Key='Software\Microsoft\Windows NT\CurrentVersion\Winlogon';           Rec=$false; Source='RegAutorun'; ValueRegex='^(Shell|Userinit)$'; Benign=$true }
    @{ Name='HKCU Logon Script';       Hive='NTUSER';   Key='Environment';                                                     Rec=$false; Source='RegAutorun'; ValueRegex='^UserInitMprLogonScript$'; Benign=$true }
    @{ Name='HKCU Command Processor';  Hive='NTUSER';   Key='Software\Microsoft\Command Processor';                            Rec=$false; Source='RegAutorun'; ValueRegex='^AutoRun$'; Benign=$true }
    @{ Name='HKLM Run';                Hive='SOFTWARE'; Key='Microsoft\Windows\CurrentVersion\Run';                            Rec=$false; Source='RunKey';     ValueRegex=$null; Benign=$false }
    @{ Name='HKLM RunOnce';            Hive='SOFTWARE'; Key='Microsoft\Windows\CurrentVersion\RunOnce';                        Rec=$false; Source='RunKey';     ValueRegex=$null; Benign=$false }
    @{ Name='HKLM Policies Run';       Hive='SOFTWARE'; Key='Microsoft\Windows\CurrentVersion\Policies\Explorer\Run';          Rec=$false; Source='RunKey';     ValueRegex=$null; Benign=$false }
    @{ Name='HKLM Run (WOW64)';        Hive='SOFTWARE'; Key='Wow6432Node\Microsoft\Windows\CurrentVersion\Run';                Rec=$false; Source='RunKey';     ValueRegex=$null; Benign=$false }
    @{ Name='HKLM RunOnce (WOW64)';    Hive='SOFTWARE'; Key='Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce';            Rec=$false; Source='RunKey';     ValueRegex=$null; Benign=$false }
    @{ Name='HKLM Winlogon';           Hive='SOFTWARE'; Key='Microsoft\Windows NT\CurrentVersion\Winlogon';                    Rec=$false; Source='RegAutorun'; ValueRegex='^(Shell|Userinit|Taskman|AppSetup|GinaDLL|VmApplet)$'; Benign=$true }
    @{ Name='HKLM AppInit';            Hive='SOFTWARE'; Key='Microsoft\Windows NT\CurrentVersion\Windows';                     Rec=$false; Source='RegAutorun'; ValueRegex='^(AppInit_DLLs|Load|Run)$'; Benign=$true }
    @{ Name='HKLM AppInit (WOW64)';    Hive='SOFTWARE'; Key='Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows';         Rec=$false; Source='RegAutorun'; ValueRegex='^(AppInit_DLLs|Load|Run)$'; Benign=$true }
    @{ Name='HKLM IFEO';               Hive='SOFTWARE'; Key='Microsoft\Windows NT\CurrentVersion\Image File Execution Options'; Rec=$true;  Source='RegAutorun'; ValueRegex='^(Debugger|VerifierDlls)$'; Benign=$true }
    @{ Name='HKLM Active Setup';       Hive='SOFTWARE'; Key='Microsoft\Active Setup\Installed Components';                     Rec=$true;  Source='RegAutorun'; ValueRegex='^StubPath$'; Benign=$true }
    @{ Name='HKLM Command Processor';  Hive='SOFTWARE'; Key='Microsoft\Command Processor';                                     Rec=$false; Source='RegAutorun'; ValueRegex='^AutoRun$'; Benign=$true }
    @{ Name='Session Manager';         Hive='SYSTEM';   Key='ControlSet00*\Control\Session Manager';                           Rec=$false; Source='RegAutorun'; ValueRegex='^(BootExecute|SetupExecute|Execute|S0InitialCommand)$'; Benign=$true }
    @{ Name='Services';                Hive='SYSTEM';   Key='ControlSet00*\Services';                                          Rec=$true;  Source='Service';    ValueRegex=$null; Benign=$false }
)
$RuleByName = @{}
foreach ($Rule in $RegRules) { $RuleByName[$Rule.Name] = $Rule }

# Paths that standard users (or any local process) can normally write to
$UserWritableRegex = '(?i)^(?:[A-Za-z]:\\(?:Users\\|ProgramData\\(?!Microsoft\\Windows Defender\\)|Windows\\Temp\\|Windows\\Tasks\\|Windows\\Tracing\\|Windows\\debug\\|Windows\\Registration\\CRMLog\\|Windows\\System32\\spool\\drivers\\color\\|\$Recycle\.Bin\\|PerfLogs\\|Temp\\|Intel\\))'
# Rooted file path (drive or UNC) ending in an executable or script extension
$RootedPathRegex   = '(?i)(?:[A-Za-z]:\\|\\\\[^\\\s"]+\\)[^"'',;|<>*?\r\n]+?\.(?:exe|dll|sys|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|scr|com|cpl|msi|sct|lnk)\b'
# Signed Windows binaries that proxy execution of another payload
$LolBins           = 'rundll32','regsvr32','mshta','wscript','cscript','powershell','pwsh','cmd','msiexec','bitsadmin','certutil','installutil','regasm','regsvcs','msbuild','forfiles','schtasks','wmic'
# Extensions checked with Get-AuthenticodeSignature
$SignableExt       = '.exe','.dll','.sys','.scr','.cpl','.ocx','.drv','.msi'

# Flag weights summed into Score
$FlagWeight = @{
    UserWritablePath=2; Unsigned=2; UnsignedInOsPath=1; SigNotValid=3
    RecentFileCreated=1; RecentEntry=1; LOLBin=1; EncodedCmd=3; RemoteContent=2
    WmiSubscriptionCarved=3; FileNotInCollection=0
    HiddenFile=1; DoubleExtension=2; ShallowAppDataExe=0
}
#endregion

#region SECTION 2: SETUP AND HELPER FUNCTIONS
# ==============================================================================
# SECTION 2: SETUP AND HELPER FUNCTIONS
# Create the output and work folders, start the step log and transcript, locate
# the Zimmerman tools, and define helpers for timestamps, command-line parsing,
# file evidence (signature, hash, times), and per-host counters.
# ==============================================================================
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$WorkDir = Join-Path $OutDir '_work'
New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
$StepLog = "$OutDir\Step.log"
# Append a timestamped line to the step log
function Step([string]$m) { Add-Content -LiteralPath $StepLog -Value "$(Get-Date -Format o)  $m" }
Start-Transcript -Path "$OutDir\Transcript_$(Get-Date -Format yyyyMMdd_HHmmss).txt" | Out-Null

if (-not (Test-Path -LiteralPath $EvidenceRoot -PathType Container)) { throw "Input folder not found: '$EvidenceRoot'" }
# Normalize the root; keep the trailing slash on a bare drive root so Join-Path stays absolute
$EvidenceRoot = (Resolve-Path -LiteralPath $EvidenceRoot).ProviderPath
if ($EvidenceRoot.Length -gt 3) { $EvidenceRoot = $EvidenceRoot.TrimEnd('\') }
"Window (UTC): $StartUtc -> $EndUtc"

$Inv = [Globalization.CultureInfo]::InvariantCulture
$Sty = [Globalization.DateTimeStyles]'AssumeUniversal,AdjustToUniversal'

# Timestamp string -> UTC datetime, or $null
function ConvertTo-Utc([string]$s) {
    $d = [datetime]::MinValue
    if ($s -and [datetime]::TryParse($s, $Inv, $Sty, [ref]$d)) { $d } else { $null }
}

# Format a UTC datetime for CSV output, or an empty string
function Format-Utc($d) {
    if ($d -is [datetime]) { $d.ToString('yyyy-MM-dd HH:mm:ss') } else { '' }
}

# True when a timestamp falls inside the recent window
function Test-InWindow($d) {
    ($d -is [datetime]) -and $d -ge $StartUtc -and $d -le $EndUtc
}

# Find a Zimmerman tool by file name; prefer the last path in sort order (newest .NET folder)
function Find-Tool([string]$Name) {
    $hit = Get-ChildItem -LiteralPath $ToolsDir -Recurse -File -Filter $Name -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | Select-Object -First 1
    if ($hit) { $hit.FullName } else { $null }
}
$RECmd     = Find-Tool 'RECmd.exe'
$AmcacheP  = Find-Tool 'AmcacheParser.exe'
$ShimP     = Find-Tool 'AppCompatCacheParser.exe'
foreach ($t in @(@('RECmd',$RECmd),@('AmcacheParser',$AmcacheP),@('AppCompatCacheParser',$ShimP))) {
    if ($t[1]) { Step "TOOL $($t[0]) = $($t[1])" } else { Write-Warning "$($t[0]) not found under '$ToolsDir'; its artifacts will be skipped."; Step "TOOL $($t[0]) MISSING" }
}

# Run a tool, log its last lines, and return $true on exit code 0
function Invoke-Tool {
    param([string]$Exe, [string[]]$Arguments, [string]$Label)
    Step "RUN $Label : $Exe $($Arguments -join ' ')"
    $out = & $Exe @Arguments 2>&1
    $out | Select-Object -Last 5 | ForEach-Object { Step "  $_" }
    if ($LASTEXITCODE -ne 0) { Write-Warning "$Label exited with code $LASTEXITCODE"; return $false }
    $true
}

# Copy a hive and its transaction logs to a staging folder; return the copied hive path
function Copy-HiveToWork {
    param([string]$SourceHive, [string]$StageDir)
    if (-not [System.IO.File]::Exists($SourceHive)) { return $null }
    [void][System.IO.Directory]::CreateDirectory($StageDir)
    $Leaf = Split-Path -Path $SourceHive -Leaf
    try {
        Copy-Item -LiteralPath $SourceHive -Destination $StageDir -Force -ErrorAction Stop
        # Logs sit next to the hive (.LOG, .LOG1, .LOG2); the parsers replay them on the copy
        Get-ChildItem -LiteralPath (Split-Path -Path $SourceHive -Parent) -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -like "$Leaf.LOG*" } |
            ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination $StageDir -Force -ErrorAction SilentlyContinue }
        return (Join-Path $StageDir $Leaf)
    }
    catch {
        $script:HiveErrors++
        Write-Warning "Could not stage '$SourceHive': $($_.Exception.Message)"
        return $null
    }
}

# Expand environment variables to their default endpoint values (user-relative ones need a user)
function Expand-EndpointVars([string]$s, [string]$User) {
    if (-not $s) { return '' }
    $map = [ordered]@{
        'SystemRoot'='C:\Windows'; 'windir'='C:\Windows'; 'SystemDrive'='C:'
        'ProgramFiles'='C:\Program Files'; 'ProgramFiles(x86)'='C:\Program Files (x86)'; 'ProgramW6432'='C:\Program Files'
        'CommonProgramFiles'='C:\Program Files\Common Files'; 'ProgramData'='C:\ProgramData'
        'ALLUSERSPROFILE'='C:\ProgramData'; 'PUBLIC'='C:\Users\Public'
    }
    if ($User) {
        $up = "C:\Users\$User"
        $map['USERPROFILE'] = $up
        $map['APPDATA']     = "$up\AppData\Roaming"
        $map['LOCALAPPDATA']= "$up\AppData\Local"
        $map['TEMP']        = "$up\AppData\Local\Temp"
        $map['TMP']         = "$up\AppData\Local\Temp"
    }
    foreach ($k in $map.Keys) {
        $s = $s -ireplace [regex]::Escape("%$k%"), $map[$k].Replace('$','$$')
    }
    $s
}

# Split a command line into executable, arguments, and a proxied payload path, plus risk markers
function Get-CommandParts {
    param([string]$Command, [string]$User)
    $c = (Expand-EndpointVars $Command $User).Trim()
    # Normalize NT-style and relative OS paths used by services and boot entries
    $c = $c -replace '^\\\?\?\\', ''
    $c = $c -replace '(?i)^\\SystemRoot\\', 'C:\Windows\'
    $c = $c -replace '(?i)^(system32|syswow64)\\', 'C:\Windows\$1\'

    $exe = ''; $cmdArgs = ''
    if ($c -match '^"([^"]+)"\s*(.*)$') { $exe = $Matches[1]; $cmdArgs = $Matches[2] }
    elseif ($c -match '(?i)^(.+?\.(?:exe|dll|sys|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|scr|com|cpl|msi|lnk))(?=$|[\s,"])[\s,]*(.*)$') { $exe = $Matches[1]; $cmdArgs = $Matches[2] }
    elseif ($c) { $p = $c -split '\s+', 2; $exe = $p[0]; if ($p.Count -gt 1) { $cmdArgs = $p[1] } }

    # Proxy binaries and bare names hide the payload in the arguments
    $leaf = (($exe -split '[\\/]')[-1]) -replace '\.[^.]+$', ''
    $isProxy = $LolBins -contains $leaf.ToLowerInvariant()
    $target = ''
    if ($isProxy -or $exe -notmatch '^(?:[A-Za-z]:\\|\\\\)') {
        $m = [regex]::Match($(if ($isProxy) { $cmdArgs } else { $c }), $RootedPathRegex)
        if ($m.Success) { $target = $m.Value }
    }
    [pscustomobject]@{
        Exe     = $exe
        Args    = $cmdArgs
        Target  = $target
        LolBin  = $isProxy
        Encoded = ($c -match '(?i)\s-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}')
        Remote  = ($c -match '(?i)https?://|\\\\[^\\\s"]+\\')
    }
}

# Lowercase path without drive letter, used to match the same file across artifacts
function ConvertTo-PathKey([string]$p) {
    if (-not $p) { return '' }
    (($p -replace '^\\\?\?\\', '') -replace '^[A-Za-z]:', '').ToLowerInvariant().TrimEnd('\')
}

# Convert a full path inside a volume root to its endpoint form (C:\...)
function ConvertTo-EndpointPath([string]$VolRoot, [string]$FullPath) {
    $rel = $FullPath.Substring($VolRoot.Length).TrimStart('\')
    "C:\$rel"
}

# Resolve an endpoint path to the collected file; cache signature, hash, and times per file
$FileCache = @{}
function Get-FileEvidence {
    param([string]$VolRoot, [string]$EndpointPath)
    $Empty = [pscustomobject]@{ Found=$false; CreatedUtc=$null; ModifiedUtc=$null; SigStatus=''; Signer=''; SHA256='' }
    if ($EndpointPath -match '(?i)^[A-Za-z]:\\(.+)$') { $Rel = $Matches[1] } else { return $Empty }
    # Reject traversal so a crafted path cannot leave the volume root
    if ($Rel -match '(^|\\)\.\.(\\|$)') { return $Empty }
    $Key = "$VolRoot|$($Rel.ToLowerInvariant())"
    if ($FileCache.ContainsKey($Key)) { return $FileCache[$Key] }

    $Full = Join-Path $VolRoot $Rel
    $Ev = $Empty
    if ([System.IO.File]::Exists($Full)) {
        $Fi = [System.IO.FileInfo]::new($Full)
        $Sig = 'NotChecked'; $Signer = ''; $Hash = ''
        if ($SignableExt -contains $Fi.Extension.ToLowerInvariant()) {
            try {
                $s = Get-AuthenticodeSignature -LiteralPath $Full -ErrorAction Stop
                $Sig = [string]$s.Status
                if ($s.SignerCertificate) { $Signer = $s.SignerCertificate.Subject }
            }
            catch { $script:SigErrors++; $Sig = 'UnknownError' }
        }
        if ($HashFiles) {
            try { $Hash = (Get-FileHash -LiteralPath $Full -Algorithm SHA256 -ErrorAction Stop).Hash }
            catch { $script:HashErrors++ }
        }
        $Ev = [pscustomobject]@{
            Found=$true; CreatedUtc=$Fi.CreationTimeUtc; ModifiedUtc=$Fi.LastWriteTimeUtc
            SigStatus=$Sig; Signer=$Signer; SHA256=$Hash
        }
    }
    $FileCache[$Key] = $Ev
    $Ev
}

# Build one analyzed row: parse the command, check the binary, and set flags and score
function New-Finding {
    param(
        [string]$VolRoot, [string]$HostLabel, [string]$Source, [string]$User, [string]$Name,
        [string]$ArtifactPath, [string]$Command, $ArtifactTime, [string]$TimeKind,
        [string]$Extra, [string]$SourceFile, [string[]]$ExtraFlags = @(), [string]$KnownSha1 = ''
    )
    $Parts = Get-CommandParts -Command $Command -User $User
    $Flags = New-Object Collections.Generic.List[string]
    foreach ($f in $ExtraFlags) { if ($f) { $Flags.Add($f) } }

    # The proxied payload is the file of interest when the command runs through a proxy binary
    $Primary = if ($Parts.Target) { $Parts.Target } else { $Parts.Exe }
    $IsRooted = $Primary -match '(?i)^(?:[A-Za-z]:\\|\\\\)'

    if (($Parts.Exe -match $UserWritableRegex) -or ($Parts.Target -match $UserWritableRegex)) { $Flags.Add('UserWritablePath') }
    if ($Parts.LolBin)  { $Flags.Add('LOLBin') }
    if ($Parts.Encoded) { $Flags.Add('EncodedCmd') }
    if ($Parts.Remote)  { $Flags.Add('RemoteContent') }

    $Ev = Get-FileEvidence -VolRoot $VolRoot -EndpointPath $Primary
    if ($Ev.Found) {
        switch ($Ev.SigStatus) {
            'NotSigned' { if ($Primary -match '(?i)^[A-Za-z]:\\Windows\\') { $Flags.Add('UnsignedInOsPath') } else { $Flags.Add('Unsigned') } }
            { $_ -in 'HashMismatch','NotTrusted','UnknownError','Incompatible' } { $Flags.Add('SigNotValid') }
        }
        if (Test-InWindow $Ev.CreatedUtc) { $Flags.Add('RecentFileCreated') }
    }
    elseif ($IsRooted) { $Flags.Add('FileNotInCollection') }
    if (Test-InWindow $ArtifactTime) { $Flags.Add('RecentEntry') }

    $Score = 0
    foreach ($f in $Flags) { if ($FlagWeight.ContainsKey($f)) { $Score += $FlagWeight[$f] } }
    $Key = ConvertTo-PathKey $Primary

    [pscustomobject]@{
        Host            = $HostLabel
        Source          = $Source
        Score           = $Score
        Flags           = ($Flags -join ';')
        User            = $User
        Name            = $Name
        Command         = $Command
        ExePath         = $Parts.Exe
        PayloadPath     = $Parts.Target
        ArtifactTimeUtc = Format-Utc $ArtifactTime
        TimeKind        = $TimeKind
        FileFound       = $Ev.Found
        FileCreatedUtc  = Format-Utc $Ev.CreatedUtc
        FileModifiedUtc = Format-Utc $Ev.ModifiedUtc
        SigStatus       = $Ev.SigStatus
        Signer          = $Ev.Signer
        SHA256          = $Ev.SHA256
        SHA1            = $KnownSha1
        InAmcache       = [bool]($Key -and $AmIdx.ContainsKey("$HostLabel|$Key"))
        InShimcache     = [bool]($Key -and $ShIdx.ContainsKey("$HostLabel|$Key"))
        ArtifactPath    = $ArtifactPath
        Extra           = $Extra
        SourceFile      = $SourceFile
    }
}

# Per-host counters for the counts CSV
$Totals = @{}
function Bump($h, $k) {
    # Create the host row on first use, then increment the named counter
    if (-not $Totals[$h]) {
        $Totals[$h] = [pscustomobject]@{Host=$h;RunKey=0;RegAutorun=0;Service=0;ScheduledTask=0;StartupFolder=0;WmiSubscription=0;AppData=0;Amcache=0;Shimcache=0;Flagged=0}
    }
    $Totals[$h].$k++
}

$Findings   = New-Object Collections.Generic.List[object]
$AmIdx      = @{}
$ShIdx      = @{}
$HiveErrors = 0
$SigErrors  = 0
$HashErrors = 0
#endregion

#region SECTION 3: DISCOVER VOLUME ROOTS
# ==============================================================================
# SECTION 3: DISCOVER VOLUME ROOTS
# Find every folder holding Windows\System32\config\SYSTEM within the search
# depth (KAPE <host>\C, mounted image root, or a C:\ copy) and label each host.
# ==============================================================================
$VolRoots = New-Object Collections.Generic.List[string]
for ($d = 0; $d -le $MaxDepth; $d++) {
    $segs = @('*') * $d
    $segs += 'Windows\System32\config\SYSTEM'
    $pattern = Join-Path $EvidenceRoot ($segs -join '\')
    Get-Item -Path $pattern -Force -ErrorAction SilentlyContinue | ForEach-Object {
        # SYSTEM -> config -> System32 -> Windows -> volume root
        $root = Split-Path -Path (Split-Path -Path (Split-Path -Path (Split-Path -Path $_.FullName -Parent) -Parent) -Parent) -Parent
        if (-not $VolRoots.Contains($root)) { $VolRoots.Add($root) }
    }
}
if ($VolRoots.Count -eq 0) {
    Write-Warning "No Windows volume root found under '$EvidenceRoot' within $MaxDepth level(s)."
    Stop-Transcript | Out-Null
    return
}

# Host label = folder path under the input, minus a trailing drive-letter folder
function Get-HostLabel([string]$VolRoot) {
    $rel = ''
    if ($VolRoot.Length -gt $EvidenceRoot.Length) { $rel = $VolRoot.Substring($EvidenceRoot.Length).Trim('\') }
    $parts = @($rel -split '\\' | Where-Object { $_ })
    if ($parts.Count -gt 1 -and $parts[-1] -match '^[A-Za-z]$') { $parts = $parts[0..($parts.Count - 2)] }
    elseif ($parts.Count -eq 1 -and $parts[0] -match '^[A-Za-z]$') { $parts = @() }
    if ($parts.Count -eq 0) {
        $leaf = Split-Path -Path $EvidenceRoot -Leaf
        if (-not $leaf) { $leaf = $EvidenceRoot -replace '[:\\]', '' }
        return $leaf
    }
    ($parts -join '_')
}

"Volume roots found: $($VolRoots.Count)"
foreach ($r in $VolRoots) { Step "ROOT $r  host=$(Get-HostLabel $r)" }
#endregion

#region SECTION 4: ARTIFACT COLLECTORS
# ==============================================================================
# SECTION 4: ARTIFACT COLLECTORS
# One function per artifact family. Each stages what it needs, parses it, and
# adds analyzed rows to $Findings. Execution evidence (Amcache, Shimcache) is
# returned raw so its path index exists before the persistence rows are built.
# ==============================================================================

# Write the RECmd batch file generated from $RegRules
$BatchFile = Join-Path $WorkDir 'PersistenceSummary.reb'
$Yaml = New-Object Collections.Generic.List[string]
$Yaml.Add('Description: Persistence autoruns (generated by PersistenceSummary.ps1)')
$Yaml.Add('Author: PersistenceSummary')
$Yaml.Add('Version: 1')
$Yaml.Add("Id: $([guid]::NewGuid())")
$Yaml.Add('Keys:')
foreach ($Rule in $RegRules) {
    $Yaml.Add('    -')
    $Yaml.Add("        Description: $($Rule.Name)")
    $Yaml.Add("        HiveType: $($Rule.Hive)")
    $Yaml.Add('        Category: Persistence')
    $Yaml.Add("        KeyPath: $($Rule.Key)")
    $Yaml.Add("        Recursive: $(([string]$Rule.Rec).ToLowerInvariant())")
    $Yaml.Add('        Comment: Generated autorun rule')
}
Set-Content -LiteralPath $BatchFile -Value $Yaml -Encoding ASCII

# True for registry values that hold the OS default (not worth a row)
function Test-BenignRegValue([string]$ValueName, [string]$ValueData) {
    if ([string]::IsNullOrWhiteSpace($ValueData)) { return $true }
    $v = $ValueData.Trim()
    switch -regex ($ValueName) {
        '^Shell$'       { return ($v -ieq 'explorer.exe') }
        '^Userinit$'    { return ($v -match '(?i)^(?:C:\\Windows\\system32\\)?userinit\.exe,?$') }
        '^BootExecute$' { return ($v -match '(?i)^autocheck autochk \*$') }
    }
    $false
}

# Run RECmd with the generated batch against one staged hive and return its CSV rows
function Invoke-RegistryBatch {
    param([string]$StagedHive, [string]$CsvDir, [string]$Label)
    if (-not $RECmd -or -not $StagedHive) { return @() }
    [void][System.IO.Directory]::CreateDirectory($CsvDir)
    $ok = Invoke-Tool -Exe $RECmd -Label "RECmd $Label" -Arguments @('--bn', $BatchFile, '-f', $StagedHive, '--csv', $CsvDir, '--csvf', "$Label.csv")
    if (-not $ok) { return @() }
    $rows = New-Object Collections.Generic.List[object]
    Get-ChildItem -LiteralPath $CsvDir -Filter *.csv -File -ErrorAction SilentlyContinue | ForEach-Object {
        # Only RECmd output with a KeyPath column carries rule hits
        $hdr = Get-Content -LiteralPath $_.FullName -TotalCount 1 -ErrorAction SilentlyContinue
        if ($hdr -and $hdr -match 'KeyPath') { foreach ($r in (Import-Csv -LiteralPath $_.FullName)) { $rows.Add($r) } }
    }
    $rows
}

# Registry autoruns and services from SOFTWARE, SYSTEM, and every NTUSER.DAT
function Get-RegistryFindings {
    param([string]$VolRoot, [string]$HostLabel)
    $Stage = Join-Path $WorkDir "hives\$HostLabel"
    $Hives = New-Object Collections.Generic.List[object]
    $Hives.Add(@{ Tag='SOFTWARE'; User='';  Path=(Join-Path $VolRoot 'Windows\System32\config\SOFTWARE') })
    $Hives.Add(@{ Tag='SYSTEM';   User='';  Path=(Join-Path $VolRoot 'Windows\System32\config\SYSTEM') })

    # Interactive profiles, skipping junctions such as 'All Users' and 'Default User'
    $UsersDir = Join-Path $VolRoot 'Users'
    if (Test-Path -LiteralPath $UsersDir -PathType Container) {
        Get-ChildItem -LiteralPath $UsersDir -Directory -Force -ErrorAction SilentlyContinue |
            Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
            ForEach-Object { $Hives.Add(@{ Tag="NTUSER_$($_.Name)"; User=$_.Name; Path=(Join-Path $_.FullName 'NTUSER.DAT') }) }
    }
    # Service accounts keep their own Run keys
    foreach ($sp in 'LocalService','NetworkService') {
        $Hives.Add(@{ Tag="NTUSER_$sp"; User=$sp; Path=(Join-Path $VolRoot "Windows\ServiceProfiles\$sp\NTUSER.DAT") })
    }

    foreach ($h in $Hives) {
        if (-not [System.IO.File]::Exists($h.Path)) { continue }
        $Staged = Copy-HiveToWork -SourceHive $h.Path -StageDir (Join-Path $Stage $h.Tag)
        $Rows = Invoke-RegistryBatch -StagedHive $Staged -CsvDir (Join-Path $WorkDir "recmd\$HostLabel\$($h.Tag)") -Label $h.Tag
        Step "REG $HostLabel $($h.Tag) rows=$(@($Rows).Count)"
        $Svc = @{}

        foreach ($r in $Rows) {
            $Rule = $RuleByName[$r.Description]
            if (-not $Rule) { continue }
            $t = ConvertTo-Utc $r.LastWriteTimestamp

            if ($Rule.Source -eq 'Service') {
                # Group service values per control set and service name
                if ($r.KeyPath -match '(?i)(ControlSet\d+)\\Services\\([^\\]+)(\\.*)?$') {
                    $cs = $Matches[1]; $sn = $Matches[2]; $sub = $Matches[3]
                    $k = "$cs|$sn"
                    if (-not $Svc.ContainsKey($k)) {
                        $Svc[$k] = [pscustomobject]@{ CS=$cs; Name=$sn; ImagePath=''; ServiceDll=''; Start=''; Type=''; Account=''; Display=''; Time=$null; KeyPath='' }
                    }
                    $o = $Svc[$k]
                    switch ($r.ValueName) {
                        'ImagePath'   { if (-not $sub) { $o.ImagePath = $r.ValueData; $o.KeyPath = $r.KeyPath } }
                        'ServiceDll'  { $o.ServiceDll = $r.ValueData }
                        'Start'       { if (-not $sub) { $o.Start = $r.ValueData } }
                        'Type'        { if (-not $sub) { $o.Type = $r.ValueData } }
                        'ObjectName'  { if (-not $sub) { $o.Account = $r.ValueData } }
                        'DisplayName' { if (-not $sub) { $o.Display = $r.ValueData } }
                    }
                    # The service key's own write time wins; a subkey time is the fallback
                    if ($t -and (-not $sub -or -not $o.Time) -and (-not $o.Time -or $t -gt $o.Time)) { $o.Time = $t }
                }
                continue
            }

            if ($Rule.ValueRegex -and $r.ValueName -notmatch $Rule.ValueRegex) { continue }
            if ([string]::IsNullOrWhiteSpace($r.ValueName) -and [string]::IsNullOrWhiteSpace($r.ValueData)) { continue }
            if ($Rule.Benign -and (Test-BenignRegValue $r.ValueName $r.ValueData)) { continue }

            $Name = if ($r.ValueName) { $r.ValueName } else { '(Default)' }
            # Recursive rules (IFEO, Active Setup) cover many subkeys; keep the subkey name in the row name
            if ($Rule.Rec) { $Name = "$((($r.KeyPath -split '\\')[-1]))\$Name" }
            $f = New-Finding -VolRoot $VolRoot -HostLabel $HostLabel -Source $Rule.Source -User $h.User -Name $Name `
                -ArtifactPath $r.KeyPath -Command $r.ValueData -ArtifactTime $t -TimeKind 'RegKeyLastWrite' `
                -Extra $Rule.Name -SourceFile $h.Path
            $Findings.Add($f); Bump $HostLabel $Rule.Source
        }

        # Emit one row per distinct service command across control sets
        if ($Svc.Count) {
            $Seen = @{}
            foreach ($o in ($Svc.Values | Sort-Object CS, Name)) {
                if (-not $o.ImagePath -and -not $o.ServiceDll) { continue }
                # svchost-hosted services run the ServiceDll; the ImagePath is only the host
                $Cmd = if ($o.ServiceDll) { $o.ServiceDll } else { $o.ImagePath }
                $dk = "$($o.Name)|$Cmd".ToLowerInvariant()
                if ($Seen.ContainsKey($dk)) { $Seen[$dk].Extra += " $($o.CS)"; continue }
                $StartName = switch ($o.Start) { '0' {'Boot'} '1' {'System'} '2' {'Auto'} '3' {'Manual'} '4' {'Disabled'} default { $o.Start } }
                $f = New-Finding -VolRoot $VolRoot -HostLabel $HostLabel -Source 'Service' -User '' -Name $o.Name `
                    -ArtifactPath $o.KeyPath -Command $Cmd -ArtifactTime $o.Time -TimeKind 'RegKeyLastWrite' `
                    -Extra "Start=$StartName; Type=$($o.Type); Account=$($o.Account); ImagePath=$($o.ImagePath); Display=$($o.Display); ControlSets: $($o.CS)" `
                    -SourceFile $h.Path
                $Seen[$dk] = $f
                $Findings.Add($f); Bump $HostLabel 'Service'
            }
        }
    }
}

# Scheduled task definitions (XML) under Windows\System32\Tasks
function Get-TaskFindings {
    param([string]$VolRoot, [string]$HostLabel)
    $TasksDir = Join-Path $VolRoot 'Windows\System32\Tasks'
    if (-not (Test-Path -LiteralPath $TasksDir -PathType Container)) { return }
    Get-ChildItem -LiteralPath $TasksDir -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $Fi = $_
        $Xml = New-Object System.Xml.XmlDocument
        try { $Xml.Load($Fi.FullName) } catch { Step "TASK unreadable $($Fi.FullName): $($_.Exception.Message)"; return }
        $Task = $Xml.Task
        if (-not $Task) { return }
        $Rel   = $Fi.FullName.Substring($TasksDir.Length).TrimStart('\')
        $Execs = @($Task.Actions.Exec | Where-Object { $_ })
        $Com   = @($Task.Actions.ComHandler | Where-Object { $_ })
        $Trig  = if ($Task.Triggers) { (@($Task.Triggers.ChildNodes | ForEach-Object { $_.Name }) -join ',') } else { '' }
        $RunAs = "$($Task.Principals.Principal.UserId)$($Task.Principals.Principal.GroupId)"
        $Extra = "Author=$($Task.RegistrationInfo.Author); RegDate=$($Task.RegistrationInfo.Date); RunAs=$RunAs; RunLevel=$($Task.Principals.Principal.RunLevel); Triggers=$Trig; Hidden=$($Task.Settings.Hidden); Enabled=$($Task.Settings.Enabled)"
        $Created = $Fi.CreationTimeUtc

        # One row per Exec action; COM-handler tasks keep their class ID
        $Cmds = New-Object Collections.Generic.List[string]
        foreach ($e in $Execs) { $Cmds.Add((("$($e.Command) $($e.Arguments)").Trim())) }
        foreach ($c in $Com)   { $Cmds.Add('') ; $Extra += "; ComHandler=$($c.ClassId)" }
        if ($Cmds.Count -eq 0) { $Cmds.Add('') }
        foreach ($cmd in $Cmds) {
            $f = New-Finding -VolRoot $VolRoot -HostLabel $HostLabel -Source 'ScheduledTask' -User $RunAs -Name $Rel `
                -ArtifactPath $Fi.FullName -Command $cmd -ArtifactTime $Created -TimeKind 'TaskFileCreated' `
                -Extra $Extra -SourceFile $Fi.FullName
            $Findings.Add($f); Bump $HostLabel 'ScheduledTask'
        }
    }
}

# Startup folder items for every user and for all users
function Get-StartupFindings {
    param([string]$VolRoot, [string]$HostLabel)
    $Dirs = New-Object Collections.Generic.List[object]
    $Dirs.Add(@{ User='(AllUsers)'; Path=(Join-Path $VolRoot 'ProgramData\Microsoft\Windows\Start Menu\Programs\Startup') })
    $UsersDir = Join-Path $VolRoot 'Users'
    if (Test-Path -LiteralPath $UsersDir -PathType Container) {
        Get-ChildItem -LiteralPath $UsersDir -Directory -Force -ErrorAction SilentlyContinue |
            Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
            ForEach-Object { $Dirs.Add(@{ User=$_.Name; Path=(Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup') }) }
    }
    $Shell = $null
    foreach ($d in $Dirs) {
        if (-not (Test-Path -LiteralPath $d.Path -PathType Container)) { continue }
        Get-ChildItem -LiteralPath $d.Path -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object {
            $Fi  = $_
            $Cmd = ConvertTo-EndpointPath $VolRoot $Fi.FullName
            $Extra = "StartupFolder=$($d.Path)"
            # Resolve the shortcut target so the payload (not the .lnk) is checked
            if ($Fi.Extension -ieq '.lnk') {
                try {
                    if (-not $Shell) { $Shell = New-Object -ComObject WScript.Shell }
                    $Lnk = $Shell.CreateShortcut($Fi.FullName)
                    if ($Lnk.TargetPath) { $Cmd = ('"{0}" {1}' -f $Lnk.TargetPath, $Lnk.Arguments).Trim(); $Extra += "; Lnk=$($Fi.Name)" }
                }
                catch { Step "STARTUP lnk unreadable $($Fi.FullName): $($_.Exception.Message)" }
            }
            $f = New-Finding -VolRoot $VolRoot -HostLabel $HostLabel -Source 'StartupFolder' -User $d.User -Name $Fi.Name `
                -ArtifactPath $Fi.FullName -Command $Cmd -ArtifactTime $Fi.CreationTimeUtc -TimeKind 'ItemCreated' `
                -Extra $Extra -SourceFile $Fi.FullName
            $Findings.Add($f); Bump $HostLabel 'StartupFolder'
        }
    }
}

# Carve WMI event-subscription strings from OBJECTS.DATA (class definitions are filtered out)
function Get-WmiFindings {
    param([string]$VolRoot, [string]$HostLabel)
    $Repo = Join-Path $VolRoot 'Windows\System32\wbem\Repository\OBJECTS.DATA'
    if (-not [System.IO.File]::Exists($Repo)) { return }
    $Fi = [System.IO.FileInfo]::new($Repo)
    if ($Fi.Length -gt ($WmiMaxMB * 1MB)) { Write-Warning "OBJECTS.DATA is $([int]($Fi.Length/1MB)) MB; skipped."; return }
    try {
        $Fs = [System.IO.File]::Open($Repo, 'Open', 'Read', 'ReadWrite')
        try { $Bytes = New-Object byte[] ([int]$Fs.Length); $Got = 0; while ($Got -lt $Bytes.Length) { $n = $Fs.Read($Bytes, $Got, $Bytes.Length - $Got); if ($n -le 0) { break }; $Got += $n } } finally { $Fs.Dispose() }
    }
    catch { Write-Warning "Could not read '$Repo': $($_.Exception.Message)"; return }
    # ISO-8859-1 maps bytes 1:1 to characters, so string offsets equal file offsets
    $Text = [System.Text.Encoding]::GetEncoding(28591).GetString($Bytes)
    $Bytes = $null
    $Markers = '(?:CommandLineEventConsumer|ActiveScriptEventConsumer|NTEventLogEventConsumer|LogFileEventConsumer|SMTPEventConsumer|__FilterToConsumerBinding|__EventFilter)'
    $Interesting = '(?i)\.(?:exe|dll|bat|cmd|ps1|vbs|js|hta)\b|powershell|cmd\s*/c|wscript|cscript|mshta|rundll32|https?://|select\s+\*\s+from|__instance(?:creation|modification)event|win32_'
    $Seen = @{}
    foreach ($m in [regex]::Matches($Text, $Markers)) {
        $from = [Math]::Max(0, $m.Index - 500)
        $len  = [Math]::Min($Text.Length - $from, 2000)
        $ctx  = $Text.Substring($from, $len)
        # Printable ASCII runs around the marker; keep only command-like or query-like ones
        $runs = @([regex]::Matches($ctx, '[\x20-\x7E]{6,}') | ForEach-Object { $_.Value.Trim() } |
            Where-Object { $_ -match $Interesting } | Select-Object -Unique -First 5)
        if ($runs.Count -eq 0) { continue }
        # The default SCM Event Log subscription is part of every Windows install
        if ($ctx -match 'SCM Event Log') { continue }
        $cmdText = ($runs -join ' | ')
        if ($Seen.ContainsKey($cmdText)) { continue }
        $Seen[$cmdText] = $true
        $f = New-Finding -VolRoot $VolRoot -HostLabel $HostLabel -Source 'WmiSubscription' -User '' -Name $m.Value `
            -ArtifactPath $Repo -Command $cmdText -ArtifactTime $Fi.LastWriteTimeUtc -TimeKind 'RepositoryModified' `
            -Extra "Carved near offset $($m.Index); confirm with a WMI repository parser" -SourceFile $Repo `
            -ExtraFlags @('WmiSubscriptionCarved')
        $Findings.Add($f); Bump $HostLabel 'WmiSubscription'
    }
    $Text = $null
}

# Executables and scripts under each user's AppData, a common drop and persistence location
function Get-AppDataFindings {
    param([string]$VolRoot, [string]$HostLabel)
    $UsersDir = Join-Path $VolRoot 'Users'
    if (-not (Test-Path -LiteralPath $UsersDir -PathType Container)) { return }
    $BinExt    = '.exe','.scr','.cpl','.msi','.com','.jar'
    $ScriptExt = '.bat','.cmd','.ps1','.vbs','.vbe','.js','.jse','.wsf','.hta'
    # Vendor folders that hold thousands of benign files
    $Skip = '(?i)\\(?:Microsoft\\WindowsApps|Packages|INetCache|CrashDumps|node_modules)\\'
    $DblExt = '(?i)\.(?:pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|gif|zip|rar|7z)\.(?:exe|scr|bat|cmd|com|vbs|js|hta|lnk)$'

    Get-ChildItem -LiteralPath $UsersDir -Directory -Force -ErrorAction SilentlyContinue |
        Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | ForEach-Object {
        $User = $_.Name
        $AppData = Join-Path $_.FullName 'AppData'
        if (-not (Test-Path -LiteralPath $AppData -PathType Container)) { return }
        Get-ChildItem -LiteralPath $AppData -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $Fi  = $_
            $Ext = $Fi.Extension.ToLowerInvariant()
            $IsBin = $BinExt -contains $Ext; $IsScr = $ScriptExt -contains $Ext; $IsDll = ($Ext -eq '.dll')
            if (-not ($IsBin -or $IsScr -or $IsDll)) { return }
            if ($Fi.FullName -match $Skip) { return }

            $Recent = (Test-InWindow $Fi.CreationTimeUtc) -or (Test-InWindow $Fi.LastWriteTimeUtc)
            # Rel parts: Roaming\<folder>\file means one folder below Roaming or Local
            $Rel   = $Fi.FullName.Substring($AppData.Length).TrimStart('\')
            $Depth = @($Rel -split '\\').Count
            # DLLs and scripts are too common to list unless recent (scripts also when near the top)
            if ($IsDll -and -not $Recent) { return }
            if ($IsScr -and -not ($Recent -or $Depth -le 3)) { return }

            $Flags = New-Object Collections.Generic.List[string]
            if ($Fi.Attributes -band [IO.FileAttributes]::Hidden) { $Flags.Add('HiddenFile') }
            if ($Fi.Name -match $DblExt) { $Flags.Add('DoubleExtension') }
            if ($IsBin -and $Depth -le 3) { $Flags.Add('ShallowAppDataExe') }

            $Endpoint = ConvertTo-EndpointPath $VolRoot $Fi.FullName
            $f = New-Finding -VolRoot $VolRoot -HostLabel $HostLabel -Source 'AppData' -User $User -Name $Rel `
                -ArtifactPath $Fi.FullName -Command ('"{0}"' -f $Endpoint) -ArtifactTime $Fi.CreationTimeUtc -TimeKind 'FileCreated' `
                -Extra "Size=$($Fi.Length); Modified=$(Format-Utc $Fi.LastWriteTimeUtc); Attributes=$($Fi.Attributes)" `
                -SourceFile $Fi.FullName -ExtraFlags $Flags.ToArray()
            # Every row here scores 2 for the path alone; a second signal is required
            if ($Recent -and $IsDll -or $f.Score -gt 2 -or ($IsScr -and $Recent)) { $Findings.Add($f); Bump $HostLabel 'AppData' }
        }
    }
}

# Parse Amcache and Shimcache; return raw entries and fill the per-host path indexes
function Get-ExecEvidence {
    param([string]$VolRoot, [string]$HostLabel)
    $Raw = New-Object Collections.Generic.List[object]

    # Amcache: file entries (associated and unassociated)
    $AmHive = Join-Path $VolRoot 'Windows\AppCompat\Programs\Amcache.hve'
    if ($AmcacheP -and [System.IO.File]::Exists($AmHive)) {
        $Staged = Copy-HiveToWork -SourceHive $AmHive -StageDir (Join-Path $WorkDir "hives\$HostLabel\Amcache")
        $CsvDir = Join-Path $WorkDir "amcache\$HostLabel"
        [void][System.IO.Directory]::CreateDirectory($CsvDir)
        if ($Staged -and (Invoke-Tool -Exe $AmcacheP -Label "AmcacheParser $HostLabel" -Arguments @('-f', $Staged, '--csv', $CsvDir))) {
            Get-ChildItem -LiteralPath $CsvDir -Filter '*FileEntries.csv' -File -ErrorAction SilentlyContinue | ForEach-Object {
                $Src = $_.FullName
                foreach ($r in (Import-Csv -LiteralPath $Src)) {
                    if (-not $r.FullPath) { continue }
                    $Raw.Add([pscustomobject]@{
                        Source='Amcache'; Path=$r.FullPath; Time=(ConvertTo-Utc $r.FileKeyLastWriteTimestamp); Kind='AmcacheKeyLastWrite'
                        Sha1=$r.SHA1; Extra="IsOsComponent=$($r.IsOsComponent); Product=$($r.ProductName); Version=$($r.Version)"; SourceFile=$Src })
                    $AmIdx["$HostLabel|$(ConvertTo-PathKey $r.FullPath)"] = $true
                }
            }
        }
    }

    # Shimcache: all control sets; duplicates are dropped and the newest entry per path kept
    $SysHive = Join-Path $VolRoot 'Windows\System32\config\SYSTEM'
    if ($ShimP -and [System.IO.File]::Exists($SysHive)) {
        $Staged = Copy-HiveToWork -SourceHive $SysHive -StageDir (Join-Path $WorkDir "hives\$HostLabel\SYSTEM_shim")
        $CsvDir = Join-Path $WorkDir "shimcache\$HostLabel"
        [void][System.IO.Directory]::CreateDirectory($CsvDir)
        if ($Staged -and (Invoke-Tool -Exe $ShimP -Label "AppCompatCacheParser $HostLabel" -Arguments @('-f', $Staged, '--csv', $CsvDir))) {
            $Best = @{}
            Get-ChildItem -LiteralPath $CsvDir -Filter '*AppCompatCache.csv' -File -ErrorAction SilentlyContinue | ForEach-Object {
                $Src = $_.FullName
                foreach ($r in (Import-Csv -LiteralPath $Src)) {
                    if (-not $r.Path) { continue }
                    $k = ConvertTo-PathKey $r.Path
                    $t = ConvertTo-Utc $r.LastModifiedTimeUTC
                    if ($Best.ContainsKey($k) -and $Best[$k].Time -and $t -and $Best[$k].Time -ge $t) { continue }
                    $Best[$k] = [pscustomobject]@{
                        Source='Shimcache'; Path=$r.Path; Time=$t; Kind='ShimFileModified'; Sha1=''
                        Extra="Executed=$($r.Executed); ControlSet=$($r.ControlSet); Position=$($r.CacheEntryPosition)"; SourceFile=$Src }
                    $ShIdx["$HostLabel|$k"] = $true
                }
            }
            foreach ($b in $Best.Values) { $Raw.Add($b) }
        }
    }
    $Raw
}
#endregion

#region SECTION 5: PER-HOST PROCESSING
# ==============================================================================
# SECTION 5: PER-HOST PROCESSING
# For each volume root: index execution evidence, collect persistence rows, then
# analyze the Amcache and Shimcache rows and keep those that meet the score cut.
# ==============================================================================
$HostIndex = 0
foreach ($VolRoot in $VolRoots) {
    $HostIndex++
    $HostLabel = Get-HostLabel $VolRoot
    Write-Host "[$HostIndex/$($VolRoots.Count)] $HostLabel  ($VolRoot)"
    Step "HOST $HostLabel $VolRoot"
    Bump $HostLabel 'RunKey'; $Totals[$HostLabel].RunKey = 0   # create the counter row

    $ExecRaw = Get-ExecEvidence -VolRoot $VolRoot -HostLabel $HostLabel
    Get-RegistryFindings -VolRoot $VolRoot -HostLabel $HostLabel
    Get-TaskFindings     -VolRoot $VolRoot -HostLabel $HostLabel
    Get-StartupFindings  -VolRoot $VolRoot -HostLabel $HostLabel
    Get-WmiFindings      -VolRoot $VolRoot -HostLabel $HostLabel
    if ($ScanAppData) { Get-AppDataFindings -VolRoot $VolRoot -HostLabel $HostLabel }

    foreach ($e in $ExecRaw) {
        $f = New-Finding -VolRoot $VolRoot -HostLabel $HostLabel -Source $e.Source -User '' -Name (($e.Path -split '[\\/]')[-1]) `
            -ArtifactPath $e.Path -Command ('"{0}"' -f $e.Path) -ArtifactTime $e.Time -TimeKind $e.Kind `
            -Extra $e.Extra -SourceFile $e.SourceFile -KnownSha1 $e.Sha1
        # Execution evidence is bulk data: keep rows that score high enough, or all on request
        if ($IncludeAllExec -or $f.Score -ge $ExecMinScore) { $Findings.Add($f); Bump $HostLabel $e.Source }
    }
}
#endregion

#region SECTION 6: SUMMARY
# ==============================================================================
# SECTION 6: SUMMARY
# Write the combined and flagged CSVs and the per-host counts, show the counts
# and the top-scoring rows, and close the transcript.
# ==============================================================================
$Sorted = @($Findings | Sort-Object @{Expression='Score';Descending=$true}, Host, Source, @{Expression='ArtifactTimeUtc';Descending=$true})
foreach ($f in $Sorted) { if ($f.Score -gt 0) { Bump $f.Host 'Flagged' } }

$SummaryCsv = "$OutDir\Persistence_Summary.csv"
$FlaggedCsv = "$OutDir\Persistence_Flagged.csv"
$CountsCsv  = "$OutDir\Persistence_Counts.csv"
Remove-Item -LiteralPath $SummaryCsv, $FlaggedCsv, $CountsCsv -Force -ErrorAction SilentlyContinue

if ($Sorted.Count) {
    $Sorted | Export-Csv -LiteralPath $SummaryCsv -NoTypeInformation -Encoding UTF8
    $Flagged = @($Sorted | Where-Object { $_.Score -gt 0 })
    if ($Flagged.Count) { $Flagged | Export-Csv -LiteralPath $FlaggedCsv -NoTypeInformation -Encoding UTF8 }
}
$Counts = $Totals.Values | Sort-Object Host
$Counts | Export-Csv -LiteralPath $CountsCsv -NoTypeInformation -Encoding UTF8
$Counts | Format-Table -AutoSize

"Rows: $($Sorted.Count)   Hive stage errors: $HiveErrors   Signature errors: $SigErrors   Hash errors: $HashErrors"
if ($Sorted.Count) {
    "Top rows by score:"
    $Sorted | Select-Object -First 20 Host, Source, Score, Flags, Name, Command | Format-Table -AutoSize -Wrap
}
"Output: $OutDir"

# Remove staged hive copies and tool CSVs unless asked to keep them
if (-not $KeepWork) { Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction SilentlyContinue }
Stop-Transcript | Out-Null
#endregion
