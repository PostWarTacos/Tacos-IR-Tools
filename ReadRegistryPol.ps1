<#
==============================================================================
SCRIPT:       ReadRegistryPol.ps1
PURPOSE:      Forensic, read-only parser for Group Policy Registry.pol files.
DESCRIPTION:  Opens one Registry.pol file (or every *.pol under a KAPE root),
              validates the PReg header, decodes each [key;value;type;size;data]
              record, hashes the source file, and tags records matching known
              DFIR / ransomware / persistence policy paths.
INPUT:        $EvidencePath  - a Registry.pol file or a folder to search.
OUTPUT:       $OutputCsvPath - one row per policy record (CSV, UTF-8).
              Optional Out-GridView window and console table.
NOTES:        Files are opened FileAccess.Read with FileShare.ReadWrite so the
              evidence is never modified. SHA256 is recorded per source file.
              Scope (Machine/User) and GPO GUID are inferred from the path.
==============================================================================
#>

# ==============================================================================
# VARIABLE BLOCK
# Set the evidence path, CSV output path, and whether to show a grid view.
# ==============================================================================
#region VARIABLE BLOCK
$EvidencePath  = "C:\Cases\Evidence\Registry.pol" # File path or KAPE root folder
$OutputCsvPath = "C:\Cases\Output\RegistryPol_Forensics.csv"
$ShowGridView  = $true
#endregion VARIABLE BLOCK

# ==============================================================================
# SECTION 1: LOOKUP TABLES
# Map numeric registry type codes (REG_SZ, REG_DWORD, etc.) to their names for
# readable output.
# ==============================================================================
#region SECTION 1: LOOKUP TABLES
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
#endregion SECTION 1: LOOKUP TABLES

# ==============================================================================
# SECTION 2: DISCOVER TARGET EVIDENCE FILES
# Validate the evidence path and resolve it to a list of .pol files, either the
# single file given or every *.pol found recursively under a folder.
# ==============================================================================
#region SECTION 2: DISCOVER TARGET EVIDENCE FILES
if (-not (Test-Path -LiteralPath $EvidencePath)) {
    throw "Evidence path not found: $EvidencePath"
}

# Folder = recurse for *.pol; file = use as-is
$PolFiles = if (Test-Path -LiteralPath $EvidencePath -PathType Container) {
    Get-ChildItem -LiteralPath $EvidencePath -Include '*.pol' -Recurse -File -Force -ErrorAction SilentlyContinue
} else {
    Get-Item -LiteralPath $EvidencePath -Force
}
#endregion SECTION 2: DISCOVER TARGET EVIDENCE FILES

# ==============================================================================
# SECTION 3: READ-ONLY BINARY PARSE AND INDICATOR TAGGING
# For each file: hash it, read it into memory without locking, validate the PReg
# header, decode every record (key, value name, type, size, data), and tag
# records that match high-signal DFIR policy paths.
# ==============================================================================
#region SECTION 3: READ-ONLY BINARY PARSE AND INDICATOR TAGGING
$Results   = [System.Collections.Generic.List[psobject]]::new()
$Total     = @($PolFiles).Count
$FileIndex = 0

foreach ($File in $PolFiles) {
    $FileIndex++
    $Percent = if ($Total -gt 0) { [int](($FileIndex / $Total) * 100) } else { 100 }
    Write-Progress -Activity "Forensic Registry.pol Triage" -Status "$FileIndex of $Total : $($File.FullName)" -PercentComplete $Percent

    #region Per-file metadata and read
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
    #endregion Per-file metadata and read

    #region PReg header validation
    if ($Bytes.Length -lt 8) {
        Write-Warning "Skipping $($File.FullName): Smaller than 8-byte PReg header."
        continue
    }

    # Header = 'PReg' signature (0x67655250) + version 1
    $Signature = [System.BitConverter]::ToUInt32($Bytes, 0)
    $Version   = [System.BitConverter]::ToUInt32($Bytes, 4)
    if ($Signature -ne 0x67655250 -or $Version -ne 1) {
        Write-Warning "Skipping $($File.FullName): Invalid PReg header or version ($Version)."
        continue
    }
    #endregion PReg header validation

    $Offset      = 8
    $RecordIndex = 0

    #region Record parsing loop
    while ($Offset -lt $Bytes.Length) {
        $RecordOffset = $Offset
        # Every record starts with '[' (UTF-16LE)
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

        # Data Payload (decoded per registry type)
        $DataValue = $null
        if ($DataSize -gt 0) {
            switch ($TypeCode) {
                { $_ -in 1, 2 } {
                    $DataValue = [System.Text.Encoding]::Unicode.GetString($Bytes, $Offset, [int]$DataSize).TrimEnd([char]0)
                }
                7 {
                    $RawMulti  = [System.Text.Encoding]::Unicode.GetString($Bytes, $Offset, [int]$DataSize).TrimEnd([char]0)
                    $DataValue = ($RawMulti -split [char]0) -join '; '
                }
                4 {
                    if ($DataSize -ge 4) { $DataValue = [System.BitConverter]::ToUInt32($Bytes, $Offset) }
                }
                5 {
                    # Big-endian DWORD: reverse bytes before converting
                    if ($DataSize -ge 4) {
                        $Rev = $Bytes[$Offset..($Offset + 3)]
                        [Array]::Reverse($Rev)
                        $DataValue = [System.BitConverter]::ToUInt32($Rev, 0)
                    }
                }
                11 {
                    if ($DataSize -ge 8) { $DataValue = [System.BitConverter]::ToUInt64($Bytes, $Offset) }
                }
                default {
                    # Binary / unknown types rendered as hex
                    $DataValue = [System.BitConverter]::ToString($Bytes, $Offset, [int]$DataSize)
                }
            }
            $Offset += [int]$DataSize
        }

        # Consume the closing ']' terminator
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
    #endregion Record parsing loop
}
Write-Progress -Activity "Forensic Registry.pol Triage" -Completed
#endregion SECTION 3: READ-ONLY BINARY PARSE AND INDICATOR TAGGING

# ==============================================================================
# SECTION 4: EXPORT AND REVIEW
# Write parsed records to CSV (creating the output folder if needed), optionally
# open an Out-GridView window, and print a summary table to the console.
# ==============================================================================
#region SECTION 4: EXPORT AND REVIEW
if ($OutputCsvPath) {
    $OutDir = Split-Path -Path $OutputCsvPath -Parent
    if ($OutDir -and -not (Test-Path -LiteralPath $OutDir)) {
        New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
    }
    $Results | Export-Csv -LiteralPath $OutputCsvPath -NoTypeInformation -Encoding UTF8
}

# Out-GridView is unavailable on Server Core / non-interactive hosts
if ($ShowGridView -and (Get-Command -Name Out-GridView -ErrorAction SilentlyContinue)) {
    $Results | Out-GridView -Title "Forensic Registry.pol Entries ($($Results.Count) records)"
}

$Results | Format-Table TriageFlag, Scope, Key, ValueName, Type, Data -AutoSize
#endregion SECTION 4: EXPORT AND REVIEW
