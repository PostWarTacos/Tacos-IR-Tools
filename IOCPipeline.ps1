<#
==============================================================================
IOCPipeline.ps1
==============================================================================
.SYNOPSIS
    Fan one mixed IOC file out to the existing search scripts and produce one
    consolidated hit report.

.DESCRIPTION
    Loads a text file of IOCs (one per line, '#' = comment) and sorts each
    line by type:
      - IPv4      -> SearchForIPs.ps1 (run once; hits filtered to the IOC list)
      - Hash      -> MultiHashSearch.ps1 (MD5/SHA1/SHA256/SHA384/SHA512 by length)
      - Filename  -> MultiFileSearch.ps1 (one run per filename)
      - Domain    -> MultiStringSearch.ps1 (one run per domain, file contents)
      - String    -> MultiStringSearch.ps1 (one run per string, file contents)
    A line can be forced to a type with a prefix: ip: hash: file: domain: string:
    Defanged IOCs (1[.]2[.]3[.]4, evil[.]com) are refanged before use.
    The existing scripts are prompt-driven, so each one is launched in a child
    PowerShell process and its Read-Host prompts are answered from stdin. The
    existing scripts are not modified. Every run writes to its own staging
    folder so output files never collide.
    Outputs (in <output folder>\ioc_pipeline_<timestamp>):
      - ioc_hits.csv     One row per hit, with the IOC that produced it
      - ioc_summary.csv  One row per IOC: type, tool, hit count
      - logs\            Console output of each child script
      - <tool>\          Raw CSVs from each child script

.NOTES
    Input : IOC file + folder to search (default "$env:USERPROFILE\_IR\KAPES")
    Output: consolidated CSVs (default "$env:USERPROFILE\_IR\out")
    Admin : not required
    Limits: SearchForIPs only reads *.csv files; set the IP string-search option
            to also look for IPs inside every other file type. A private or
            reserved IP in the IOC file can never hit through SearchForIPs.
            IOCs that contain a line break cannot be searched.
    Safety: read-only against the evidence folder
#>

#region VARIABLE BLOCK
# ==============================================================================
# VARIABLE BLOCK
# Configure default paths and shared search behavior, then prompt for overrides
# via Read-Host. The same values are passed to every child script.
# ==============================================================================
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

$DefaultInputDir   = "$env:USERPROFILE\_IR\KAPES"
$DefaultOutDir     = "$env:USERPROFILE\_IR\out"
$DefaultScriptsDir = $PSScriptRoot

$IocListPath       = Read-Default 'IOC file (one IOC per line, # = comment)'                              'C:\Users\APSCNLAN\_IR\iocs.txt'
$SearchRoot        = Read-Default 'INPUT folder to search recursively'                                    $DefaultInputDir
$OutDir            = Read-Default 'OUTPUT folder for the consolidated report'                             $DefaultOutDir
$ScriptsDir        = Read-Default 'Folder containing the Tacos-IR-Tools scripts'                          $DefaultScriptsDir
$StringSearchIPs   = Read-Default 'Also string-search IPs in all file types, not just CSVs? (slower)'     $false
$SkipBinaryFiles   = Read-Default 'String search: skip binary files? (false = also scan binaries)'        $false
$MaxThreads        = Read-Default 'Worker threads (default = CPU core count)'                             ([Environment]::ProcessorCount)
$SkipReparsePoints = Read-Default 'Skip junctions/symlinks (reparse points) to avoid loops? (true recommended)' $true
$MaxFileSizeMB     = Read-Default 'Skip files larger than N MB (0 = no limit)'                            0
$SnippetChars      = Read-Default 'Snippet length: characters of context saved around each string match'  240

# Child scripts take booleans as text answers
$SkipBinaryText   = "$SkipBinaryFiles".ToLowerInvariant()
$SkipReparseText  = "$SkipReparsePoints".ToLowerInvariant()

$RunStamp   = Get-Date -Format 'yyyyMMdd_HHmmss'
$RunDir     = Join-Path $OutDir "ioc_pipeline_$RunStamp"
$LogDir     = Join-Path $RunDir 'logs'
$OutHits    = Join-Path $RunDir 'ioc_hits.csv'
$OutSummary = Join-Path $RunDir 'ioc_summary.csv'

# Script file names as they appear in the repo
$ScriptIPs    = Join-Path $ScriptsDir 'SearchForIPs.ps1'
$ScriptHash   = Join-Path $ScriptsDir 'MultiHashSearch.ps1'
$ScriptFile   = Join-Path $ScriptsDir 'MultiFileSearch.ps1'
$ScriptString = Join-Path $ScriptsDir 'MultiStringSearch.ps1'
#endregion

#region SECTION 1: PATH VALIDATION
# ==============================================================================
# SECTION 1: PATH VALIDATION
# Verify the IOC file, search root, and all four child scripts exist, confirm
# the target drive or share is mounted, and create the run folders.
# ==============================================================================
if (-not (Test-Path -LiteralPath $IocListPath -PathType Leaf)) {
    throw "IOC file not found: '$IocListPath'"
}

foreach ($Script in @($ScriptIPs, $ScriptHash, $ScriptFile, $ScriptString)) {
    if (-not (Test-Path -LiteralPath $Script -PathType Leaf)) {
        throw "Required script not found: '$Script'"
    }
}

# Fail fast if the drive letter or UNC share is offline
$RootDrive = [System.IO.Path]::GetPathRoot($SearchRoot)
if ($RootDrive -and -not (Test-Path -LiteralPath $RootDrive)) {
    throw "Target volume or share is not mounted or reachable: '$RootDrive'"
}

if (-not (Test-Path -LiteralPath $SearchRoot -PathType Container)) {
    throw "Search root folder does not exist: '$SearchRoot'"
}

[void](New-Item -Path $LogDir -ItemType Directory -Force)

# Child scripts run in the same PowerShell edition as this one
$PowerShellExe = (Get-Process -Id $PID).Path
#endregion

#region SECTION 2: LOAD AND CLASSIFY IOCS
# ==============================================================================
# SECTION 2: LOAD AND CLASSIFY IOCS
# Read the IOC file, ignore blank lines and '#' comments, refang defanged
# values, honor type prefixes, and sort every IOC into IP, Hash, Filename,
# Domain, or String. Duplicates are dropped.
# ==============================================================================
# Extensions that mark a dotted token as a filename instead of a domain
$FileExtensions = @(
    'exe','dll','sys','bat','cmd','ps1','vbs','vbe','js','jar','lnk','tmp','dat','bin',
    'zip','rar','7z','iso','img','msi','scr','hta','doc','docx','docm','xls','xlsx',
    'xlsm','ppt','pdf','txt','log','cfg','ini','py','sh','elf','php','asp','aspx','jsp'
)

# Remove defanging so the IOC matches what is actually on disk
function ConvertTo-Refanged {
    param([string]$Value)
    $v = $Value -replace '\[\.\]|\(\.\)|\[dot\]', '.'
    $v = $v -replace '^hxxp', 'http'
    return $v -replace '\[:\]', ':'
}

# Return the IOC type for one cleaned value
function Get-IocType {
    param([string]$Value)
    $Octet = '(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)'
    if ($Value -match ('^' + $Octet + '(?:\.' + $Octet + '){3}$')) { return 'IP' }
    if ($Value -match '^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{96}|[0-9a-fA-F]{128})$') { return 'Hash' }

    $Ext = [System.IO.Path]::GetExtension($Value).TrimStart('.').ToLowerInvariant()
    # Filenames: no path separators, a known extension (wildcards allowed)
    if ($Value -notmatch '[\\/:"<>|]' -and $Value -notmatch '\s' -and $Ext -and ($FileExtensions -contains $Ext)) { return 'Filename' }
    if ($Value -match '^(?=.{4,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$') { return 'Domain' }
    return 'String'
}

# Prefix tag -> IOC type
$TypeTags = @{ ip = 'IP'; hash = 'Hash'; file = 'Filename'; filename = 'Filename'; domain = 'Domain'; string = 'String' }

$Iocs        = [System.Collections.Generic.List[object]]::new()
$SeenIocs    = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$IgnoredLines = 0

foreach ($RawLine in (Get-Content -LiteralPath $IocListPath)) {
    $Clean = $RawLine.Trim()
    # Skip blanks and comment lines
    if ([string]::IsNullOrWhiteSpace($Clean) -or $Clean.StartsWith('#')) { continue }

    $ForcedType = $null
    if ($Clean -match '^(ip|hash|file|filename|domain|string)\s*[:=]\s*(.+)$') {
        $ForcedType = $TypeTags[$Matches[1].ToLowerInvariant()]
        $Clean      = $Matches[2].Trim()
    }

    # Strings are searched as written; everything else is refanged and unquoted
    if ($ForcedType -ne 'String') {
        $Clean = (ConvertTo-Refanged $Clean).Trim('"', "'")
    }
    if ([string]::IsNullOrWhiteSpace($Clean)) { $IgnoredLines++; continue }

    $Type = if ($ForcedType) { $ForcedType } else { Get-IocType $Clean }
    # Same value under two types is kept once per type
    if (-not $SeenIocs.Add("$Type|$Clean")) { continue }

    $Iocs.Add([pscustomobject]@{ Type = $Type; Value = $Clean })
}

if ($Iocs.Count -eq 0) { throw "No usable IOCs were loaded from '$IocListPath'." }

$IpIocs       = @($Iocs | Where-Object Type -eq 'IP'       | ForEach-Object Value)
$HashIocs     = @($Iocs | Where-Object Type -eq 'Hash'     | ForEach-Object Value)
$FileIocs     = @($Iocs | Where-Object Type -eq 'Filename' | ForEach-Object Value)
$StringIocs   = @($Iocs | Where-Object { $_.Type -in 'Domain', 'String' })

Write-Host ("Loaded {0:N0} IOC(s) from '{1}': IP {2}, Hash {3}, Filename {4}, Domain {5}, String {6}. Ignored lines: {7:N0}." -f `
    $Iocs.Count, $IocListPath, $IpIocs.Count, $HashIocs.Count, $FileIocs.Count,
    @($Iocs | Where-Object Type -eq 'Domain').Count, @($Iocs | Where-Object Type -eq 'String').Count, $IgnoredLines)
#endregion

#region SECTION 3: CHILD SCRIPT AND HIT HELPERS
# ==============================================================================
# SECTION 3: CHILD SCRIPT AND HIT HELPERS
# Launch a search script in its own process with its prompts answered from
# stdin, and collect normalized hit rows (IOC, type, tool, host, path,
# location, detail) in one list.
# ==============================================================================
$AllHits   = [System.Collections.Generic.List[object]]::new()
$RunStatus = [System.Collections.Generic.List[object]]::new()

# Run one script with a fixed list of answers; return the log path
function Invoke-ChildScript {
    param([string]$ScriptPath, [string[]]$Answers, [string]$LogName)
    $LogPath = Join-Path $LogDir "$LogName.log"
    Write-Host ("Running {0} [{1}]..." -f (Split-Path $ScriptPath -Leaf), $LogName) -ForegroundColor Cyan
    # Answers arrive in prompt order; the child has no console to read from
    $Answers | & $PowerShellExe -NoProfile -ExecutionPolicy Bypass -File $ScriptPath *> $LogPath
    return $LogPath
}

# Make a staging folder for one run, with a safe name
function New-StageDir {
    param([string]$Tool, [string]$Label)
    $Safe = ([regex]::Replace($Label, '[^\w\.\-]+', '_')).Trim('_', '.')
    if ($Safe.Length -gt 40) { $Safe = $Safe.Substring(0, 40) }
    $Dir = Join-Path $RunDir (Join-Path $Tool $Safe)
    [void](New-Item -Path $Dir -ItemType Directory -Force)
    return $Dir
}

# Host label = first folder under the input root (same rule as MultiHashSearch)
function Get-HostLabel {
    param([string]$FullPath)
    $Root = (Resolve-Path -LiteralPath $SearchRoot).ProviderPath
    if (-not $FullPath.StartsWith($Root, [System.StringComparison]::OrdinalIgnoreCase)) { return '' }
    $Parts = $FullPath.Substring($Root.Length).TrimStart('\') -split '\\'
    return $(if ($Parts.Count -gt 1) { $Parts[0] } else { '(root)' })
}

function Add-Hit {
    param([string]$IocType, [string]$Ioc, [string]$Tool, [string]$FullPath, [string]$Location, [string]$Detail)
    $AllHits.Add([pscustomobject]@{
        IocType  = $IocType
        Ioc      = $Ioc
        Tool     = $Tool
        Host     = (Get-HostLabel $FullPath)
        FullPath = $FullPath
        Location = $Location
        Detail   = $Detail
    })
}

# Run MultiStringSearch for one string and fold its CSV into the hit list
function Invoke-StringSearch {
    param([string]$IocType, [string]$Value, [string]$Tool)
    $Stage = New-StageDir 'string' $Value
    # Answers follow the MultiStringSearch prompt order
    $Answers = @(
        $Value, $SearchRoot, $Stage, '*', '', 'false', $SkipBinaryText, '0',
        '0', "$SnippetChars", "$MaxThreads", $SkipReparseText, "$MaxFileSizeMB"
    )
    [void](Invoke-ChildScript $ScriptString $Answers ("string_" + (Split-Path $Stage -Leaf)))

    $Csv = Get-ChildItem -Path $Stage -Filter 'findstr_matches_*.csv' -File -ErrorAction SilentlyContinue | Select-Object -First 1
    $Count = 0
    if ($Csv) {
        foreach ($Row in (Import-Csv -LiteralPath $Csv.FullName)) {
            Add-Hit $IocType $Value $Tool $Row.FullName $Row.Location ("{0}: {1}" -f $Row.MatchType, $Row.MatchedText)
            $Count++
        }
    }
    $RunStatus.Add([pscustomobject]@{ IocType = $IocType; Ioc = $Value; Tool = $Tool; Hits = $Count })
}
#endregion

#region SECTION 4: IP SEARCH
# ==============================================================================
# SECTION 4: IP SEARCH
# Run SearchForIPs once over the whole tree, then keep only detail rows whose
# IP is in the IOC list. Optionally string-search each IP in all file types.
# ==============================================================================
if ($IpIocs.Count -gt 0) {
    $Stage = New-StageDir 'ips' 'all'
    [void](Invoke-ChildScript $ScriptIPs @($SearchRoot, $Stage) 'ips_all')

    $DetailCsv = Join-Path $Stage 'external_ips_detail.csv'
    $IpDetail  = if (Test-Path -LiteralPath $DetailCsv) { @(Import-Csv -LiteralPath $DetailCsv) } else { @() }

    foreach ($Ip in $IpIocs) {
        $Count = 0
        foreach ($Row in ($IpDetail | Where-Object { $_.IP -eq $Ip })) {
            Add-Hit 'IP' $Ip 'SearchForIPs' $Row.FullPath ("Line {0}" -f $Row.LineNumber) $Row.Line
            $Count++
        }
        $RunStatus.Add([pscustomobject]@{ IocType = 'IP'; Ioc = $Ip; Tool = 'SearchForIPs'; Hits = $Count })
    }

    # Optional second pass catches IPs in logs, scripts, and binaries
    if ($StringSearchIPs) {
        foreach ($Ip in $IpIocs) { Invoke-StringSearch 'IP' $Ip 'MultiStringSearch' }
    }
}
#endregion

#region SECTION 5: HASH SEARCH
# ==============================================================================
# SECTION 5: HASH SEARCH
# Write all hash IOCs to one list file and run MultiHashSearch once in Auto
# mode. Each match is tied back to the hash that produced it.
# ==============================================================================
if ($HashIocs.Count -gt 0) {
    $Stage    = New-StageDir 'hash' 'all'
    $HashList = Join-Path $Stage 'ioc_hashes.txt'
    Set-Content -LiteralPath $HashList -Value $HashIocs -Encoding ASCII

    # Answers follow the MultiHashSearch prompt order
    $Answers = @($HashList, $SearchRoot, $Stage, 'Auto', "$MaxThreads", $SkipReparseText, "$MaxFileSizeMB")
    [void](Invoke-ChildScript $ScriptHash $Answers 'hash_all')

    $MatchCsv   = Join-Path $Stage 'hash_matches.csv'
    $HashMatches = if (Test-Path -LiteralPath $MatchCsv) { @(Import-Csv -LiteralPath $MatchCsv) } else { @() }

    foreach ($Hash in $HashIocs) {
        $Count = 0
        # Case-insensitive: the child script reports upper-case hex
        foreach ($Row in ($HashMatches | Where-Object { $_.MatchedHash -ieq $Hash })) {
            Add-Hit 'Hash' $Hash 'MultiHashSearch' $Row.FullName ("{0}; {1:N0} bytes" -f $Row.Algorithm, [int64]$Row.SizeBytes) ("LastWriteUtc: {0}" -f $Row.LastWriteUtc)
            $Count++
        }
        $RunStatus.Add([pscustomobject]@{ IocType = 'Hash'; Ioc = $Hash; Tool = 'MultiHashSearch'; Hits = $Count })
    }
}
#endregion

#region SECTION 6: FILENAME SEARCH
# ==============================================================================
# SECTION 6: FILENAME SEARCH
# Run MultiFileSearch once per filename IOC. Plain names use exact matching;
# names with * or ? use wildcard matching automatically.
# ==============================================================================
foreach ($Name in $FileIocs) {
    $Stage = New-StageDir 'filename' $Name
    # Answers follow the MultiFileSearch prompt order (exact match = true)
    $Answers = @(
        $Name, $SearchRoot, $Stage, 'true', 'false', 'false', 'true',
        'true', '0', "$MaxThreads", '0', $SkipReparseText
    )
    [void](Invoke-ChildScript $ScriptFile $Answers ("filename_" + (Split-Path $Stage -Leaf)))

    $Csv = Get-ChildItem -Path $Stage -Filter 'filename_matches_*.csv' -File -ErrorAction SilentlyContinue | Select-Object -First 1
    $Count = 0
    if ($Csv) {
        foreach ($Row in (Import-Csv -LiteralPath $Csv.FullName)) {
            $Detail = "{0}; SHA256: {1}; LastWriteUtc: {2}" -f $Row.EntryType, $Row.SHA256, $Row.LastWriteUtc
            Add-Hit 'Filename' $Name 'MultiFileSearch' $Row.FullName $Row.EntryType $Detail
            $Count++
        }
    }
    $RunStatus.Add([pscustomobject]@{ IocType = 'Filename'; Ioc = $Name; Tool = 'MultiFileSearch'; Hits = $Count })
}
#endregion

#region SECTION 7: DOMAIN AND STRING SEARCH
# ==============================================================================
# SECTION 7: DOMAIN AND STRING SEARCH
# Run MultiStringSearch once per domain and string IOC. Domains are searched
# as literal text in file contents, so a hit means the domain appears inside
# a file, not that a host contacted it.
# ==============================================================================
foreach ($Ioc in $StringIocs) {
    Invoke-StringSearch $Ioc.Type $Ioc.Value 'MultiStringSearch'
}
#endregion

#region SECTION 8: SUMMARY AND RESULTS EXPORT
# ==============================================================================
# SECTION 8: SUMMARY AND RESULTS EXPORT
# Export every hit (with its source IOC) and a per-IOC summary, including
# IOCs with zero hits, then print the totals.
# ==============================================================================
# Merge repeat runs of the same IOC (an IP can be searched twice)
$Summary = $RunStatus | Group-Object IocType, Ioc | ForEach-Object {
    [pscustomobject]@{
        IocType = $_.Group[0].IocType
        Ioc     = $_.Group[0].Ioc
        Tools   = ($_.Group.Tool | Sort-Object -Unique) -join ' | '
        Hits    = ($_.Group | Measure-Object Hits -Sum).Sum
    }
} | Sort-Object Hits -Descending

$Summary | Export-Csv -LiteralPath $OutSummary -NoTypeInformation -Encoding UTF8

if ($AllHits.Count -gt 0) {
    $AllHits | Sort-Object IocType, Ioc, FullPath |
        Export-Csv -LiteralPath $OutHits -NoTypeInformation -Encoding UTF8
    Write-Host "Consolidated hits exported to: $OutHits"
}
Write-Host "IOC summary exported to: $OutSummary"

$HitIocs = @($Summary | Where-Object Hits -gt 0).Count
Write-Host ("Done. {0:N0} IOC(s) searched | {1:N0} with hits | {2:N0} total hits." -f $Summary.Count, $HitIocs, $AllHits.Count)
$Summary | Format-Table IocType, Ioc, Tools, Hits -AutoSize | Out-Host

# Return the raw hit records to the pipeline
$AllHits
#endregion
