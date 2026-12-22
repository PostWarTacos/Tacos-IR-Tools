<#
==============================================================================
ReadRegistryPol.ps1
==============================================================================
.SYNOPSIS
    Read-only forensic parser for Group Policy Registry.pol (PReg) files.

.DESCRIPTION
    Accepts a single Registry.pol file or a folder to search recursively for
    *.pol. Each file is hashed (SHA256), opened read-only, and parsed record
    by record from the PReg binary format (header 'PReg', version 1, then
    [key;value;type;size;data] entries in UTF-16LE).
    Every record is tagged with a triage flag when its key or value matches a
    high-signal DFIR pattern (Defender tampering, WDAC/CI, firewall,
    persistence, remote access, credential/UAC, logon banner, GPO delete
    directives). Results are exported to RegistryPol_Forensics.csv and can
    optionally be opened in Out-GridView.

.NOTES
    Input : a Registry.pol file or a folder (default "$env:USERPROFILE\_IR\KAPES")
    Output: RegistryPol_Forensics.csv (default "$env:USERPROFILE\_IR\out")
    Admin : not required
    Safety: files are opened with FileAccess.Read and never modified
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

#region SECTION 1: VARIABLE BLOCK
# ==============================================================================
# SECTION 1: VARIABLE BLOCK
# Prompt for the evidence path, output folder, and whether to open the results
# in Out-GridView, then build the output CSV path.
# ==============================================================================
$EvidencePath = Read-Default 'INPUT: a single Registry.pol file, or a folder to search recursively for *.pol' $DefaultInputDir
$OutDir       = Read-Default 'OUTPUT folder for RegistryPol_Forensics.csv'                       $DefaultOutDir
$ShowGridView = Read-Default 'Open results in Out-GridView when finished?'    $true
$OutputCsvPath = Join-Path $OutDir 'RegistryPol_Forensics.csv'
#endregion

#region SECTION 2: LOOKUP TABLES
# ==============================================================================
# SECTION 2: LOOKUP TABLES
# Map numeric registry type codes found in PReg records to their REG_* names.
# ==============================================================================
$RegTypeMap = @{
    [uint32]0  = 'REG_NONE'
    [uint32]1  = 'REG_SZ'
    [uint32]2  = 'REG_EXPAND_SZ'
    [uint32]3  = 'REG_BINARY'
    [uint32]4  = 'REG_DWORD'
    [uint32]5  = 'REG_DWORD_BIG_ENDIAN'
    [uint32]6  = 'REG_LINK'
    [uint32]7  = 'REG_MULTI_SZ'
    [uint32]8  = 'REG_RESOURCE_LIST'
    [uint32]9  = 'REG_FULL_RESOURCE_DESCRIPTOR'
    [uint32]10 = 'REG_RESOURCE_REQUIREMENTS_LIST'
    [uint32]11 = 'REG_QWORD'
}
#endregion

#region SECTION 3: DISCOVER TARGET EVIDENCE FILES
# ==============================================================================
# SECTION 3: DISCOVER TARGET EVIDENCE FILES
# Confirm the evidence path exists, then build the list of .pol files from a
# single file or a recursive folder search.
# ==============================================================================
if (-not (Test-Path -LiteralPath $EvidencePath)) {
    throw "Evidence path not found: $EvidencePath"
}

# Folder -> recurse for *.pol; single file -> use it as-is
$PolFiles = if (Test-Path -LiteralPath $EvidencePath -PathType Container) {
    Get-ChildItem -LiteralPath $EvidencePath -Include '*.pol' -Recurse -File -Force -ErrorAction SilentlyContinue
} else {
    Get-Item -LiteralPath $EvidencePath -Force
}
#endregion

#region SECTION 4: READ-ONLY BINARY PARSE AND INDICATOR TAGGING
# ==============================================================================
# SECTION 4: READ-ONLY BINARY PARSE AND INDICATOR TAGGING
# Hash each file, read it into memory without modifying it, validate the PReg
# header, walk every [key;value;type;size;data] record, decode the data by
# registry type, and tag records that match DFIR / ransomware indicators.
# ==============================================================================
$Results   = [System.Collections.Generic.List[psobject]]::new()
$Total     = @($PolFiles).Count
$FileIndex = 0

foreach ($File in $PolFiles) {
    $FileIndex++
    $Percent = if ($Total -gt 0) { [int](($FileIndex / $Total) * 100) } else { 100 }
    Write-Progress -Activity "Forensic Registry.pol Triage" -Status "$FileIndex of $Total : $($File.FullName)" -PercentComplete $Percent

    # Hash the original file for evidence integrity
    $Sha256  = (Get-FileHash -LiteralPath $File.FullName -Algorithm SHA256).Hash
    # GPO GUID and Machine/User scope are inferred from the folder path
    $GpoGuid = if ($File.FullName -match '\{[0-9A-Fa-f\-]{36}\}') { $Matches[0] } else { '' }
    $Scope   = switch -Regex ($File.FullName) {
        '\\Machine\\' { 'Machine'; break }
        '\\User\\'    { 'User'; break }
        default       { 'Unknown' }
    }

    # Open strictly read-only without modifying file access locks
    $Stream = [System.IO.File]::Open(
        $File.FullName,
        [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::Read,
        [System.IO.FileShare]::ReadWrite
    )
    try {
        $Bytes = New-Object byte[] $Stream.Length
        [void]$Stream.Read($Bytes, 0, $Bytes.Length)
    } finally {
        $Stream.Dispose()
    }

    # A valid PReg file has at least an 8-byte header
    if ($Bytes.Length -lt 8) {
        Write-Warning "Skipping $($File.FullName): Smaller than 8-byte PReg header."
        continue
    }

    # Header: signature 'PReg' (0x67655250 little-endian) + version 1
    $Signature = [System.BitConverter]::ToUInt32($Bytes, 0)
    $Version   = [System.BitConverter]::ToUInt32($Bytes, 4)
    if ($Signature -ne 0x67655250 -or $Version -ne 1) {
        Write-Warning "Skipping $($File.FullName): Invalid PReg header or version ($Version)."
        continue
    }

    $Offset      = 8
    $RecordIndex = 0

    while ($Offset -lt $Bytes.Length) {
        $RecordOffset = $Offset
        # Every record must start with a UTF-16 '['
        if ([System.BitConverter]::ToChar($Bytes, $Offset) -ne '[') {
            Write-Warning "Corrupt record in $($File.FullName) at byte offset $Offset."
            break
        }
        $Offset += 2
        $RecordIndex++

        # Key (UTF-16LE null-terminated + ';')
        $EndKey = $Offset
        while ($EndKey -lt ($Bytes.Length - 1) -and [System.BitConverter]::ToUInt16($Bytes, $EndKey) -ne 0) {
            $EndKey += 2
        }
        $KeyName = [System.Text.Encoding]::Unicode.GetString($Bytes, $Offset, $EndKey - $Offset)
        # Skip the null terminator (2) and the ';' separator (2)
        $Offset  = $EndKey + 4

        # ValueName (UTF-16LE null-terminated + ';')
        $EndVal = $Offset
        while ($EndVal -lt ($Bytes.Length - 1) -and [System.BitConverter]::ToUInt16($Bytes, $EndVal) -ne 0) {
            $EndVal += 2
        }
        $ValueName = [System.Text.Encoding]::Unicode.GetString($Bytes, $Offset, $EndVal - $Offset)
        $Offset    = $EndVal + 4

        # Type (4B) + ';' (2B) and Size (4B) + ';' (2B)
        $TypeCode = [System.BitConverter]::ToUInt32($Bytes, $Offset)
        $Offset  += 6
        $DataSize = [System.BitConverter]::ToUInt32($Bytes, $Offset)
        $Offset  += 6

        # Data Payload: decode according to the registry type
        $DataValue = $null
        if ($DataSize -gt 0) {
            switch ($TypeCode) {
                { $_ -in 1, 2 } {
                    # REG_SZ / REG_EXPAND_SZ: UTF-16 string
                    $DataValue = [System.Text.Encoding]::Unicode.GetString($Bytes, $Offset, [int]$DataSize).TrimEnd([char]0)
                }
                7 {
                    # REG_MULTI_SZ: null-separated strings, joined with '; '
                    $RawMulti  = [System.Text.Encoding]::Unicode.GetString($Bytes, $Offset, [int]$DataSize).TrimEnd([char]0)
                    $DataValue = ($RawMulti -split [char]0) -join '; '
                }
                4 {
                    # REG_DWORD (little-endian)
                    if ($DataSize -ge 4) { $DataValue = [System.BitConverter]::ToUInt32($Bytes, $Offset) }
                }
                5 {
                    # REG_DWORD_BIG_ENDIAN: reverse bytes before converting
                    if ($DataSize -ge 4) {
                        $Rev = $Bytes[$Offset..($Offset + 3)]
                        [Array]::Reverse($Rev)
                        $DataValue = [System.BitConverter]::ToUInt32($Rev, 0)
                    }
                }
                11 {
                    # REG_QWORD
                    if ($DataSize -ge 8) { $DataValue = [System.BitConverter]::ToUInt64($Bytes, $Offset) }
                }
                default {
                    # Anything else is shown as a hex string
                    $DataValue = [System.BitConverter]::ToString($Bytes, $Offset, [int]$DataSize)
                }
            }
            $Offset += [int]$DataSize
        }

        # Consume the closing ']' if present
        if ($Offset -le ($Bytes.Length - 2) -and [System.BitConverter]::ToChar($Bytes, $Offset) -eq ']') {
            $Offset += 2
        }

        $TypeName = if ($RegTypeMap.ContainsKey($TypeCode)) { $RegTypeMap[$TypeCode] } else { "UNKNOWN_$TypeCode" }

        # Flag high-signal DFIR / ransomware policy paths
        $FullKeyVal = "$KeyName\$ValueName"
        $Flags = switch -Regex ($FullKeyVal) {
            'Windows Defender|MpEngine|Real-Time Protection|DisableAntiSpyware|Exclusions' { 'DEFENDER_TAMPER' }
            'DeviceGuard|CodeIntegrity|HypervisorEnforcedCodeIntegrity'                    { 'WDAC_CI_POLICY' }
            'WindowsFirewall|FirewallPolicy'                                               { 'FIREWALL_POLICY' }
            'CurrentVersion\\(Policies\\Explorer\\)?Run|Winlogon|Image File Execution'     { 'PERSISTENCE_EXEC' }
            'Terminal Services|fDenyTSConnections|WinRM'                                   { 'REMOTE_ACCESS' }
            'WDigest|Lsa|EnableLUA|LocalAccountTokenFilterPolicy'                          { 'CRED_UAC_POLICY' }
            'legalnoticecaption|legalnoticetext'                                           { 'LOGON_BANNER_NOTE' }
            '\\(\*\*Del\.|\*\*DelVals|\*\*DeleteValues|\*\*DeleteKeys|\*\*SecureKey)'      { 'GPO_DIRECTIVE' }
        }

        # One output row per PReg record, with file metadata for chain of custody
        $Results.Add([pscustomobject]@{
            TriageFlag   = ($Flags -join ',')
            Scope        = $Scope
            GpoGuid      = $GpoGuid
            RecordNumber = $RecordIndex
            ByteOffset   = ("0x{0:X6}" -f $RecordOffset)
            Key          = $KeyName
            ValueName    = $ValueName
            Type         = $TypeName
            Size         = $DataSize
            Data         = $DataValue
            LastWriteUtc = $File.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm:ssZ')
            CreationUtc  = $File.CreationTimeUtc.ToString('yyyy-MM-dd HH:mm:ssZ')
            SHA256       = $Sha256
            SourceFile   = $File.FullName
        })
    }
}
Write-Progress -Activity "Forensic Registry.pol Triage" -Completed
#endregion

#region SECTION 5: EXPORT AND REVIEW
# ==============================================================================
# SECTION 5: EXPORT AND REVIEW
# Create the output folder if needed, write the results to CSV, optionally
# open them in Out-GridView, and print a summary table to the console.
# ==============================================================================
if ($OutputCsvPath) {
    # Re-derive the folder from the CSV path so a custom path still works
    $OutDir = Split-Path -Path $OutputCsvPath -Parent
    if ($OutDir -and -not (Test-Path -LiteralPath $OutDir)) {
        New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
    }
    $Results | Export-Csv -LiteralPath $OutputCsvPath -NoTypeInformation -Encoding UTF8
}

# Out-GridView is unavailable on Server Core and some PowerShell hosts
if ($ShowGridView -and (Get-Command -Name Out-GridView -ErrorAction SilentlyContinue)) {
    $Results | Out-GridView -Title "Forensic Registry.pol Entries ($($Results.Count) records)"
}

$Results | Format-Table TriageFlag, Scope, Key, ValueName, Type, Data -AutoSize
#endregion
