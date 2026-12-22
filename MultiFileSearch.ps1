<#
==============================================================================
SCRIPT:       MultiFileSearch.ps1
PURPOSE:      Fast, multi-threaded filename search across a folder tree.
DESCRIPTION:  Matches file (and optionally directory) names against a pattern
              using one of four strategies chosen automatically: Substring,
              Exact, Wildcard (* and ?), or Regex. Workers share a directory
              queue so subfolders fan out across threads. Optionally computes
              SHA256 on matched files only.
INPUT:        Read-Host prompts:
                - Filename pattern (case-insensitive, required)
                - Folder to scan   (default C:\IR\KAPES)
                - CSV output path  (default C:\IR\filename_matches_<term>.csv,
                                    'none' = emit objects to the pipeline)
              Behavior switches are set in the VARIABLE BLOCK.
OUTPUT:       CSV (Name, FullName, DirectoryName, EntryType, Extension,
              SizeBytes, SHA256, Attributes, Creation/LastWrite/LastAccess UTC).
              The sanitized search term is appended to the CSV filename.
NOTES:        Read-only. Files opened with shared access. Reparse points are
              skipped by default. Console [MATCH] output is capped by
              $MaxConsoleHits; all matches are still exported.
==============================================================================
#>

# ==============================================================================
# VARIABLE BLOCK
# Configure default paths, filename matching behavior, optional hashing, and
# thread count, then prompt via Read-Host and append the sanitized search term
# to the CSV output filename.
# ==============================================================================
#region VARIABLE BLOCK
$DefaultSearchRoot    = "C:\IR\KAPES"
$DefaultOutputCsvPath = "C:\IR\filename_matches.csv"

$ExactMatchOnly       = $false   # $false = substring match when no */? wildcards given; $true = exact Name match
$UseRegex             = $false   # $false = wildcard/literal matching; $true = case-insensitive regex
$MatchFullPath        = $false   # $false = match against file/folder Name only; $true = match against FullName
$IncludeDirectories   = $false   # $false = match files only; $true = also match directory names
$ComputeSha256        = $false   # $true = compute SHA256 hash on matched files only
$MaxConsoleHits       = 200      # Cap live console [MATCH] lines to prevent terminal scroll lag (0 = unlimited)
$MaxThreads           = [Environment]::ProcessorCount
$SkipReparsePoints    = $true    # Skip NTFS junctions/symlinks to prevent recursion loops

# Prompt for the search pattern (required)
$SearchPattern = ([string](Read-Host "Enter filename or wildcard pattern (case-insensitive)")).Trim().Trim('"')
if ([string]::IsNullOrWhiteSpace($SearchPattern)) {
    throw "Filename search pattern cannot be empty."
}

# Sanitize the search term for safe inclusion in a Windows CSV filename
$InvalidCharsRegex = '[{0}\s]+' -f [regex]::Escape((-join [System.IO.Path]::GetInvalidFileNameChars()))
$SafeSearchTerm    = ([regex]::Replace($SearchPattern, $InvalidCharsRegex, '_')).Trim('_', '.')
if ($SafeSearchTerm.Length -gt 60) {
    $SafeSearchTerm = $SafeSearchTerm.Substring(0, 60).TrimEnd('_', '.')
}
if ([string]::IsNullOrWhiteSpace($SafeSearchTerm)) {
    $SafeSearchTerm = 'wildcard'
}

# Build the default CSV path with the search term appended to the base name
$DefaultCsvDir  = Split-Path -Path $DefaultOutputCsvPath -Parent
$DefaultCsvBase = [System.IO.Path]::GetFileNameWithoutExtension($DefaultOutputCsvPath)
$DefaultCsvExt  = [System.IO.Path]::GetExtension($DefaultOutputCsvPath)
if ([string]::IsNullOrEmpty($DefaultCsvExt)) { $DefaultCsvExt = '.csv' }

$TaggedDefaultName    = "{0}_{1}{2}" -f $DefaultCsvBase, $SafeSearchTerm, $DefaultCsvExt
$TaggedDefaultCsvPath = if ($DefaultCsvDir) {
    Join-Path -Path $DefaultCsvDir -ChildPath $TaggedDefaultName
}
else {
    $TaggedDefaultName
}

$InputSearchRoot = ([string](Read-Host "Enter target folder to scan [$DefaultSearchRoot]")).Trim().Trim('"', "'")
$SearchRoot      = if ([string]::IsNullOrWhiteSpace($InputSearchRoot)) { $DefaultSearchRoot } else { $InputSearchRoot }

# Resolve the CSV path: default, 'none', a folder, or a custom file (term appended once)
$InputOutputCsv = ([string](Read-Host "Enter CSV output path, or 'none' to disable [$TaggedDefaultCsvPath]")).Trim().Trim('"', "'")
$OutputCsvPath  = if ([string]::IsNullOrWhiteSpace($InputOutputCsv)) {
    $TaggedDefaultCsvPath
}
elseif ($InputOutputCsv -ieq 'none') {
    ""   # Empty path disables CSV export
}
elseif ($InputOutputCsv.EndsWith('\') -or $InputOutputCsv.EndsWith('/') -or (Test-Path -LiteralPath $InputOutputCsv -PathType Container)) {
    # Folder supplied: use the tagged default filename inside it
    Join-Path -Path $InputOutputCsv -ChildPath $TaggedDefaultName
}
else {
    $CustomDir  = Split-Path -Path $InputOutputCsv -Parent
    $CustomBase = [System.IO.Path]::GetFileNameWithoutExtension($InputOutputCsv)
    $CustomExt  = [System.IO.Path]::GetExtension($InputOutputCsv)
    if ([string]::IsNullOrEmpty($CustomExt)) { $CustomExt = '.csv' }

    # Avoid appending the term twice if the user already included it
    $TaggedCustomName = if ($CustomBase.EndsWith("_$SafeSearchTerm", [System.StringComparison]::OrdinalIgnoreCase)) {
        "{0}{1}" -f $CustomBase, $CustomExt
    }
    else {
        "{0}_{1}{2}" -f $CustomBase, $SafeSearchTerm, $CustomExt
    }

    if ($CustomDir) { Join-Path -Path $CustomDir -ChildPath $TaggedCustomName } else { $TaggedCustomName }
}
#endregion VARIABLE BLOCK

# ==============================================================================
# SECTION 1: INPUT, PATTERN, AND MOUNT VALIDATION
# Select and validate the matching strategy up front, then confirm the target
# drive or network share is mounted and reachable before starting workers.
# ==============================================================================
#region SECTION 1: INPUT, PATTERN, AND MOUNT VALIDATION
# Strategy precedence: Regex > Wildcard (* or ?) > Exact > Substring (default)
$MatchStrategy = 'Substring'
$WildcardExpr  = $SearchPattern

if ($UseRegex) {
    $MatchStrategy = 'Regex'
    # Fail early on a bad regex rather than inside every worker
    try {
        [void][regex]::new($SearchPattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    }
    catch {
        throw "Invalid regular expression '$SearchPattern': $($_.Exception.Message)"
    }
}
elseif ($SearchPattern.IndexOfAny([char[]]@('*', '?')) -ge 0) {
    $MatchStrategy = 'Wildcard'
    # Escape literal backticks and square brackets (e.g., payload[1].exe) while keeping * and ? active
    $WildcardExpr = $SearchPattern.Replace('`', '``').Replace('[', '`[').Replace(']', '`]')
    try {
        [void][System.Management.Automation.WildcardPattern]::new(
            $WildcardExpr,
            [System.Management.Automation.WildcardOptions]::IgnoreCase
        )
    }
    catch {
        throw "Invalid wildcard pattern '$SearchPattern': $($_.Exception.Message)"
    }
}
elseif ($ExactMatchOnly) {
    $MatchStrategy = 'Exact'
}

# Confirm the drive/share root is reachable before starting workers
$RootDrive = [System.IO.Path]::GetPathRoot($SearchRoot)
if ($RootDrive -and -not (Test-Path -LiteralPath $RootDrive)) {
    throw "Target volume or share is not mounted or reachable: '$RootDrive'"
}

if (-not (Test-Path -LiteralPath $SearchRoot -PathType Container)) {
    throw "Search root folder does not exist: '$SearchRoot'"
}

# Create the output folder if it does not exist
if ($OutputCsvPath) {
    $OutputDir = Split-Path -Path $OutputCsvPath -Parent
    if ($OutputDir -and -not (Test-Path -LiteralPath $OutputDir -PathType Container)) {
        [void](New-Item -Path $OutputDir -ItemType Directory -Force)
    }
}
#endregion SECTION 1: INPUT, PATTERN, AND MOUNT VALIDATION

# ==============================================================================
# SECTION 2: MULTI-THREADED DIRECTORY TRAVERSAL AND FILENAME SEARCH
# Dispatch RunspacePool workers that pull directories from a shared queue, push
# discovered subdirectories back for parallel fan-out, and report live progress.
# ==============================================================================
#region SECTION 2: MULTI-THREADED DIRECTORY TRAVERSAL AND FILENAME SEARCH

#region Worker script
$WorkerScript = {
    param(
        [int]$WorkerId,
        [System.Collections.Concurrent.ConcurrentQueue[string]]$DirQueue,
        [System.Threading.CountdownEvent]$PendingDirs,
        [string]$SearchPattern,
        [string]$WildcardExpr,
        [string]$MatchStrategy,
        [bool]$MatchFullPath,
        [bool]$IncludeDirectories,
        [bool]$SkipReparsePoints,
        [bool]$ComputeSha256,
        [System.Collections.Concurrent.ConcurrentQueue[object]]$MatchQueue,
        [System.Collections.Concurrent.ConcurrentDictionary[int, int64]]$WorkerDirs,
        [System.Collections.Concurrent.ConcurrentDictionary[int, int64]]$WorkerFiles,
        [System.Collections.Concurrent.ConcurrentDictionary[int, int64]]$WorkerErrors
    )

    # Pre-compile the matcher once per worker
    $CompiledRegex    = $null
    $CompiledWildcard = $null
    $Sha256Hasher     = $null

    if ($MatchStrategy -eq 'Regex') {
        [System.Text.RegularExpressions.RegexOptions]$RegexOpts = `
            [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor `
            [System.Text.RegularExpressions.RegexOptions]::Compiled
        $CompiledRegex = [regex]::new($SearchPattern, $RegexOpts)
    }
    elseif ($MatchStrategy -eq 'Wildcard') {
        [System.Management.Automation.WildcardOptions]$WildcardOpts = `
            [System.Management.Automation.WildcardOptions]::IgnoreCase -bor `
            [System.Management.Automation.WildcardOptions]::Compiled
        $CompiledWildcard = [System.Management.Automation.WildcardPattern]::new($WildcardExpr, $WildcardOpts)
    }

    [System.IO.FileShare]$ShareMode = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
    [int64]$LocalDirs   = 0
    [int64]$LocalFiles  = 0
    [int64]$LocalErrors = 0
    [string]$CurrentDir = $null

    try {
        if ($ComputeSha256) {
            $Sha256Hasher = [System.Security.Cryptography.SHA256]::Create()
        }

        # Run until PendingDirs reaches zero (all queued directories fully processed)
        while (-not $PendingDirs.IsSet) {
            if (-not $DirQueue.TryDequeue([ref]$CurrentDir)) {
                [void]$PendingDirs.Wait(10)   # Queue empty: brief wait for other workers to add subdirectories
                continue
            }

            try {
                $DirInfo = [System.IO.DirectoryInfo]::new($CurrentDir)

                foreach ($Entry in $DirInfo.EnumerateFileSystemInfos()) {
                    $Attrs = $Entry.Attributes
                    $IsDir = ($Attrs -band [System.IO.FileAttributes]::Directory) -ne 0

                    if ($IsDir) {
                        # Fan out: register the subdirectory before enqueueing it
                        $IsReparse = ($Attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0
                        if (-not ($SkipReparsePoints -and $IsReparse)) {
                            $SubDirPath = $Entry.FullName
                            $PendingDirs.AddCount(1)
                            $DirQueue.Enqueue($SubDirPath)
                        }

                        if (-not $IncludeDirectories) {
                            continue
                        }
                    }
                    else {
                        $LocalFiles++
                    }

                    # Apply the selected match strategy to the name or full path
                    $Candidate = if ($MatchFullPath) { $Entry.FullName } else { $Entry.Name }
                    $IsMatch   = switch ($MatchStrategy) {
                        'Substring' { $Candidate.IndexOf($SearchPattern, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 }
                        'Exact'     { $Candidate.Equals($SearchPattern, [System.StringComparison]::OrdinalIgnoreCase) }
                        'Wildcard'  { $CompiledWildcard.IsMatch($Candidate) }
                        'Regex'     { $CompiledRegex.IsMatch($Candidate) }
                    }

                    if ($IsMatch) {
                        if ($IsDir) {
                            # Directory match record (no size or hash)
                            $DirEntry   = [System.IO.DirectoryInfo]$Entry
                            $ParentName = if ($null -ne $DirEntry.Parent) { $DirEntry.Parent.FullName } else { "" }

                            $MatchQueue.Enqueue([pscustomobject]@{
                                Name            = $DirEntry.Name
                                FullName        = $DirEntry.FullName
                                DirectoryName   = $ParentName
                                EntryType       = 'Directory'
                                Extension       = $DirEntry.Extension
                                SizeBytes       = $null
                                SHA256          = $null
                                Attributes      = $Attrs.ToString()
                                CreationTimeUtc = $DirEntry.CreationTimeUtc
                                LastWriteUtc    = $DirEntry.LastWriteTimeUtc
                                LastAccessUtc   = $DirEntry.LastAccessTimeUtc
                            })
                        }
                        else {
                            # File match record (optional SHA256)
                            $FileEntry   = [System.IO.FileInfo]$Entry
                            $Sha256Value = $null

                            if ($ComputeSha256) {
                                $Stream = $null
                                try {
                                    $Stream = [System.IO.FileStream]::new(
                                        $FileEntry.FullName,
                                        [System.IO.FileMode]::Open,
                                        [System.IO.FileAccess]::Read,
                                        $ShareMode,
                                        65536,
                                        [System.IO.FileOptions]::SequentialScan
                                    )
                                    $HashBytes   = $Sha256Hasher.ComputeHash($Stream)
                                    $Sha256Value = [System.BitConverter]::ToString($HashBytes).Replace('-', '')
                                }
                                catch {
                                    $Sha256Value = 'UNREADABLE'   # Locked or access denied
                                }
                                finally {
                                    if ($null -ne $Stream) {
                                        $Stream.Dispose()
                                    }
                                }
                            }

                            $MatchQueue.Enqueue([pscustomobject]@{
                                Name            = $FileEntry.Name
                                FullName        = $FileEntry.FullName
                                DirectoryName   = $FileEntry.DirectoryName
                                EntryType       = 'File'
                                Extension       = $FileEntry.Extension
                                SizeBytes       = $FileEntry.Length
                                SHA256          = $Sha256Value
                                Attributes      = $Attrs.ToString()
                                CreationTimeUtc = $FileEntry.CreationTimeUtc
                                LastWriteUtc    = $FileEntry.LastWriteTimeUtc
                                LastAccessUtc   = $FileEntry.LastAccessTimeUtc
                            })
                        }
                    }
                }
            }
            catch {
                # Directory unreadable (denied/vanished): count it and continue
                $LocalErrors++
                $WorkerErrors[$WorkerId] = $LocalErrors
            }
            finally {
                # Always publish counters and signal completion so the pending count reaches zero
                $LocalDirs++
                $WorkerDirs[$WorkerId]  = $LocalDirs
                $WorkerFiles[$WorkerId] = $LocalFiles
                [void]$PendingDirs.Signal()
            }
        }
    }
    finally {
        if ($null -ne $Sha256Hasher) {
            $Sha256Hasher.Dispose()
        }
    }
}
#endregion Worker script

#region Runspace pool setup
$Stopwatch          = [System.Diagnostics.Stopwatch]::StartNew()
$ResolvedRoot       = (Resolve-Path -LiteralPath $SearchRoot).ProviderPath
$WorkerCount        = [Math]::Max(1, $MaxThreads)
$DirQueue           = [System.Collections.Concurrent.ConcurrentQueue[string]]::new()
$PendingDirs        = [System.Threading.CountdownEvent]::new(1)   # Starts at 1 for the root directory
$MatchQueue         = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
$WorkerDirs         = [System.Collections.Concurrent.ConcurrentDictionary[int, int64]]::new()
$WorkerFiles        = [System.Collections.Concurrent.ConcurrentDictionary[int, int64]]::new()
$WorkerErrors       = [System.Collections.Concurrent.ConcurrentDictionary[int, int64]]::new()
$AllMatches         = [System.Collections.Generic.List[object]]::new()
$Workers            = [System.Collections.Generic.List[object]]::new()
$ConsoleHitsPrinted = 0
$CapNoticeShown     = $false

$DirQueue.Enqueue($ResolvedRoot)
Write-Host ("Starting {0}-thread filename search [{1}: '{2}'] under '{3}'..." -f `
    $WorkerCount, $MatchStrategy, $SearchPattern, $ResolvedRoot)

$RunspacePool = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspacePool(1, $WorkerCount)
$RunspacePool.Open()
#endregion Runspace pool setup

try {
    #region Launch workers
    for ($i = 0; $i -lt $WorkerCount; $i++) {
        $WorkerDirs[$i]   = 0
        $WorkerFiles[$i]  = 0
        $WorkerErrors[$i] = 0

        $PSInstance = [powershell]::Create()
        $PSInstance.RunspacePool = $RunspacePool
        [void]$PSInstance.AddScript($WorkerScript).
            AddArgument($i).
            AddArgument($DirQueue).
            AddArgument($PendingDirs).
            AddArgument($SearchPattern).
            AddArgument($WildcardExpr).
            AddArgument($MatchStrategy).
            AddArgument($MatchFullPath).
            AddArgument($IncludeDirectories).
            AddArgument($SkipReparsePoints).
            AddArgument($ComputeSha256).
            AddArgument($MatchQueue).
            AddArgument($WorkerDirs).
            AddArgument($WorkerFiles).
            AddArgument($WorkerErrors)

        $Workers.Add([pscustomobject]@{
            PowerShell  = $PSInstance
            AsyncResult = $PSInstance.BeginInvoke()
        })
    }
    #endregion Launch workers

    #region Progress and match monitor loop
    $QueuedMatch = $null
    while ($true) {
        # Print matches as workers report them (capped to avoid console lag)
        while ($MatchQueue.TryDequeue([ref]$QueuedMatch)) {
            $AllMatches.Add($QueuedMatch)
            if ($MaxConsoleHits -le 0 -or $ConsoleHitsPrinted -lt $MaxConsoleHits) {
                $SizeDisplay = if ($null -ne $QueuedMatch.SizeBytes) { "{0:N0} B" -f $QueuedMatch.SizeBytes } else { "DIR" }
                Write-Host ("[MATCH] {0} | {1} | LastWriteUtc: {2:yyyy-MM-dd HH:mm:ss}" -f `
                    $QueuedMatch.FullName, $SizeDisplay, $QueuedMatch.LastWriteUtc) -ForegroundColor Yellow
                $ConsoleHitsPrinted++
            }
            elseif (-not $CapNoticeShown) {
                Write-Host ("[INFO] Console output capped at {0:N0} matches; remaining hits are still recorded." -f $MaxConsoleHits) -ForegroundColor Cyan
                $CapNoticeShown = $true
            }
        }

        # Aggregate per-worker counters
        [int64]$ScannedDirs = 0
        foreach ($Count in $WorkerDirs.Values) { $ScannedDirs += $Count }

        [int64]$CheckedFiles = 0
        foreach ($Count in $WorkerFiles.Values) { $CheckedFiles += $Count }

        [int64]$DirErrors = 0
        foreach ($Err in $WorkerErrors.Values) { $DirErrors += $Err }

        # Percent is scanned / (scanned + pending); capped at 99 until all workers exit
        $PendingCount = $PendingDirs.CurrentCount
        $KnownDirs    = $ScannedDirs + $PendingCount
        $Percent      = if ($KnownDirs -gt 0) { [Math]::Min(99, [int](($ScannedDirs / $KnownDirs) * 100)) } else { 0 }
        $ElapsedSec   = [Math]::Max(0.1, $Stopwatch.Elapsed.TotalSeconds)
        $Rate         = [int64]($CheckedFiles / $ElapsedSec)

        Write-Progress -Id 1 -Activity ("Searching Filenames ({0} Threads)" -f $WorkerCount) `
            -Status ("Dirs: {0:N0} (Pending: {1:N0}) | Files: {2:N0} | {3:N0} files/sec | Matches: {4:N0} | Errors: {5:N0}" -f `
                $ScannedDirs, $PendingCount, $CheckedFiles, $Rate, $AllMatches.Count, $DirErrors) `
            -PercentComplete $Percent

        # Exit once every worker has finished
        $ActiveWorkers = 0
        foreach ($Worker in $Workers) {
            if (-not $Worker.AsyncResult.IsCompleted) {
                $ActiveWorkers++
            }
        }

        if ($ActiveWorkers -eq 0) {
            break
        }

        Start-Sleep -Milliseconds 200
    }

    # Drain any matches queued after the last loop pass
    while ($MatchQueue.TryDequeue([ref]$QueuedMatch)) {
        $AllMatches.Add($QueuedMatch)
        if ($MaxConsoleHits -le 0 -or $ConsoleHitsPrinted -lt $MaxConsoleHits) {
            $SizeDisplay = if ($null -ne $QueuedMatch.SizeBytes) { "{0:N0} B" -f $QueuedMatch.SizeBytes } else { "DIR" }
            Write-Host ("[MATCH] {0} | {1} | LastWriteUtc: {2:yyyy-MM-dd HH:mm:ss}" -f `
                $QueuedMatch.FullName, $SizeDisplay, $QueuedMatch.LastWriteUtc) -ForegroundColor Yellow
            $ConsoleHitsPrinted++
        }
    }
    #endregion Progress and match monitor loop

    # Collect worker results and surface any terminating errors
    foreach ($Worker in $Workers) {
        [void]$Worker.PowerShell.EndInvoke($Worker.AsyncResult)
    }
}
finally {
    # Always clean up runspaces, even on Ctrl+C or error
    Write-Progress -Id 1 -Activity "Searching Filenames" -Completed
    foreach ($Worker in $Workers) {
        if ($null -ne $Worker.PowerShell) {
            $Worker.PowerShell.Dispose()
        }
    }
    if ($null -ne $RunspacePool) {
        $RunspacePool.Close()
        $RunspacePool.Dispose()
    }
    if ($null -ne $PendingDirs) {
        $PendingDirs.Dispose()
    }
}
#endregion SECTION 2: MULTI-THREADED DIRECTORY TRAVERSAL AND FILENAME SEARCH

# ==============================================================================
# SECTION 3: SUMMARY AND RESULTS EXPORT
# Aggregate worker totals, export matched metadata to CSV when configured, or
# emit match objects to the pipeline if CSV export was disabled.
# ==============================================================================
#region SECTION 3: SUMMARY AND RESULTS EXPORT
$Stopwatch.Stop()

[int64]$FinalDirs   = 0
foreach ($Count in $WorkerDirs.Values) { $FinalDirs += $Count }

[int64]$FinalFiles  = 0
foreach ($Count in $WorkerFiles.Values) { $FinalFiles += $Count }

[int64]$FinalErrors = 0
foreach ($Err in $WorkerErrors.Values) { $FinalErrors += $Err }

Write-Host ("Search finished in {0:hh\:mm\:ss}. Directories scanned: {1:N0} | Files checked: {2:N0} | Matches: {3:N0} | Directory errors: {4:N0}" -f `
    $Stopwatch.Elapsed, $FinalDirs, $FinalFiles, $AllMatches.Count, $FinalErrors)

if ($OutputCsvPath -and $AllMatches.Count -gt 0) {
    $AllMatches | Export-Csv -LiteralPath $OutputCsvPath -NoTypeInformation -Encoding UTF8
    Write-Host "Matches exported to: $OutputCsvPath"
}
elseif (-not $OutputCsvPath -and $AllMatches.Count -gt 0) {
    # CSV disabled: emit objects to the pipeline
    $AllMatches
}
#endregion SECTION 3: SUMMARY AND RESULTS EXPORT
