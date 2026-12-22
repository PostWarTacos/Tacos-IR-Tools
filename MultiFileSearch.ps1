<#
==============================================================================
MultiFileSearch.ps1
==============================================================================
.SYNOPSIS
    Multi-threaded filename search across a folder tree or evidence share.

.DESCRIPTION
    Prompts for a filename pattern and search options, then walks the input
    folder with a pool of worker runspaces. Matching strategies:
      - Substring (default)  literal text anywhere in the name
      - Exact                full name equality (Exact match = true)
      - Wildcard             used automatically when the pattern has * or ?
      - Regex                when "Treat the pattern as a regex" = true
    Matching is case-insensitive and can target the file/folder name or the
    full path. Folders can be matched too. Optional SHA256 hashing of matched
    files runs after traversal. Results are written to
    filename_matches_<sanitized pattern>.csv or returned to the pipeline.

.NOTES
    Input : folder to search (default "$env:USERPROFILE\_IR\KAPES")
    Output: filename_matches_*.csv (default "$env:USERPROFILE\_IR\out"; 'none' = console only)
    Admin : not required (unreadable folders are counted, not fatal)
    Safety: read-only; files are opened with FileAccess.Read only for hashing
#>

#region VARIABLE BLOCK
# ==============================================================================
# VARIABLE BLOCK
# Configure default paths, filename matching behavior, optional hashing, and
# thread count, then prompt via Read-Host and append the sanitized search term
# to the CSV output filename.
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

$DefaultInputDir = "$env:USERPROFILE\_IR\KAPES"
$DefaultOutDir   = "$env:USERPROFILE\_IR\out"

$SearchPattern = ([string](Read-Host "Enter filename or wildcard pattern (case-insensitive)")).Trim().Trim('"')
if ([string]::IsNullOrWhiteSpace($SearchPattern)) { throw "Filename search pattern cannot be empty." }

$SearchRoot         = Read-Default 'INPUT folder to search recursively'                                   $DefaultInputDir
$OutDir             = Read-Default "OUTPUT folder for the results CSV ('none' = print to console only)"   $DefaultOutDir
$ExactMatchOnly     = Read-Default 'Exact name match only? (false = substring match when no * or ? used)' $false
$UseRegex           = Read-Default 'Treat the pattern as a regex? (true = regex, false = literal/wildcard)' $false
$MatchFullPath      = Read-Default 'Match against the full path instead of just the file/folder name?'     $false
$IncludeDirectories = Read-Default 'Also match folder names, not just files?'                              $false
$ComputeSha256      = Read-Default 'Compute SHA256 for matched files?'                                     $false
$MaxConsoleHits     = Read-Default 'Max matches printed to console (0 = unlimited; CSV still gets all)'    200
$MaxThreads         = Read-Default 'Worker threads (default = CPU core count)'                             ([Environment]::ProcessorCount)
$MaxDepth           = Read-Default 'Max folder depth below input folder (0 = unlimited)'                   0
$SkipReparsePoints  = Read-Default 'Skip junctions/symlinks (reparse points) to avoid loops? (true recommended)' $true

# Turn the pattern into a safe, length-limited string for the output filename
$InvalidCharsRegex = '[{0}\s]+' -f [regex]::Escape((-join [System.IO.Path]::GetInvalidFileNameChars()))
$SafeSearchTerm    = ([regex]::Replace($SearchPattern, $InvalidCharsRegex, '_')).Trim('_', '.')
if ($SafeSearchTerm.Length -gt 60) { $SafeSearchTerm = $SafeSearchTerm.Substring(0, 60).TrimEnd('_', '.') }
if ([string]::IsNullOrWhiteSpace($SafeSearchTerm)) { $SafeSearchTerm = 'wildcard' }

# An empty path means "no CSV"; later sections test for that
$OutputCsvPath = if ($OutDir -ieq 'none') { '' } else { Join-Path $OutDir "filename_matches_$SafeSearchTerm.csv" }
#endregion

#region SECTION 1: INPUT, PATTERN, AND MOUNT VALIDATION
# ==============================================================================
# SECTION 1: INPUT, PATTERN, AND MOUNT VALIDATION
# Select and validate the matching strategy up front, then confirm the target
# drive or network share is mounted and reachable before starting workers.
# ==============================================================================
$MatchStrategy = 'Substring'
$WildcardExpr  = $SearchPattern

if ($UseRegex) {
    $MatchStrategy = 'Regex'
    # Compile once here so a bad pattern fails before any worker starts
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

# Fail fast if the drive letter or UNC share is offline
$RootDrive = [System.IO.Path]::GetPathRoot($SearchRoot)
if ($RootDrive -and -not (Test-Path -LiteralPath $RootDrive)) {
    throw "Target volume or share is not mounted or reachable: '$RootDrive'"
}

if (-not (Test-Path -LiteralPath $SearchRoot -PathType Container)) {
    throw "Search root folder does not exist: '$SearchRoot'"
}

# Create the output folder only when a CSV will be written
if ($OutputCsvPath) {
    $OutputDir = Split-Path -Path $OutputCsvPath -Parent
    if ($OutputDir -and -not (Test-Path -LiteralPath $OutputDir -PathType Container)) {
        [void](New-Item -Path $OutputDir -ItemType Directory -Force)
    }
}
#endregion

#region SECTION 2: MULTI-THREADED DIRECTORY TRAVERSAL AND FILENAME SEARCH
# ==============================================================================
# SECTION 2: MULTI-THREADED DIRECTORY TRAVERSAL AND FILENAME SEARCH
# Dispatch RunspacePool workers that block on a shared BlockingCollection of
# directories (no polling), push discovered subdirectories back for parallel
# fan-out, and report live progress. The worker that finishes the last pending
# directory calls CompleteAdding so all idle workers exit.
# ==============================================================================

#region Worker script
# Runs once per runspace; every shared object arrives as a parameter
$WorkerScript = {
    param(
        [int]$WorkerId,
        [System.Collections.Concurrent.BlockingCollection[string]]$DirQueue,
        [System.Threading.CountdownEvent]$PendingDirs,
        [string]$SearchPattern,
        [string]$WildcardExpr,
        [string]$MatchStrategy,
        [bool]$MatchFullPath,
        [bool]$IncludeDirectories,
        [bool]$SkipReparsePoints,
        [int]$MaxDepth,
        [System.Collections.Concurrent.ConcurrentQueue[object]]$MatchQueue,
        [System.Collections.Concurrent.ConcurrentDictionary[int, int64]]$WorkerDirs,
        [System.Collections.Concurrent.ConcurrentDictionary[int, int64]]$WorkerFiles,
        [System.Collections.Concurrent.ConcurrentDictionary[int, int64]]$WorkerErrors
    )

    $CompiledRegex    = $null
    $CompiledWildcard = $null

    # Compile the matcher once per worker, not once per file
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

    [int64]$LocalDirs   = 0
    [int64]$LocalFiles  = 0
    [int64]$LocalErrors = 0

    # Queue items are "depth|fullpath"; '|' is not a legal Windows path character
    foreach ($QueuedDir in $DirQueue.GetConsumingEnumerable()) {
        $SepIdx     = $QueuedDir.IndexOf('|')
        $Depth      = [int]$QueuedDir.Substring(0, $SepIdx)
        $CurrentDir = $QueuedDir.Substring($SepIdx + 1)

        try {
            $DirInfo = [System.IO.DirectoryInfo]::new($CurrentDir)

            foreach ($Entry in $DirInfo.EnumerateFileSystemInfos()) {
                $Attrs = $Entry.Attributes
                $IsDir = ($Attrs -band [System.IO.FileAttributes]::Directory) -ne 0

                if ($IsDir) {
                    # Queue the subfolder for any idle worker (skip junctions and respect max depth)
                    $IsReparse = ($Attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0
                    if (-not ($SkipReparsePoints -and $IsReparse) -and ($MaxDepth -le 0 -or $Depth -lt $MaxDepth)) {
                        $PendingDirs.AddCount(1)
                        $DirQueue.Add(("{0}|{1}" -f ($Depth + 1), $Entry.FullName))
                    }

                    # Folders are only tested for a match when requested
                    if (-not $IncludeDirectories) {
                        continue
                    }
                }
                else {
                    $LocalFiles++
                }

                $Candidate = if ($MatchFullPath) { $Entry.FullName } else { $Entry.Name }
                $IsMatch   = switch ($MatchStrategy) {
                    'Substring' { $Candidate.IndexOf($SearchPattern, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 }
                    'Exact'     { $Candidate.Equals($SearchPattern, [System.StringComparison]::OrdinalIgnoreCase) }
                    'Wildcard'  { $CompiledWildcard.IsMatch($Candidate) }
                    'Regex'     { $CompiledRegex.IsMatch($Candidate) }
                }

                if ($IsMatch) {
                    if ($IsDir) {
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
                        $FileEntry = [System.IO.FileInfo]$Entry

                        $MatchQueue.Enqueue([pscustomobject]@{
                            Name            = $FileEntry.Name
                            FullName        = $FileEntry.FullName
                            DirectoryName   = $FileEntry.DirectoryName
                            EntryType       = 'File'
                            Extension       = $FileEntry.Extension
                            SizeBytes       = $FileEntry.Length
                            SHA256          = $null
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
            # Access denied or path too long: count it and keep going
            $LocalErrors++
            $WorkerErrors[$WorkerId] = $LocalErrors
        }
        finally {
            $LocalDirs++
            $WorkerDirs[$WorkerId]  = $LocalDirs
            $WorkerFiles[$WorkerId] = $LocalFiles
            # Signal() returns true for the last pending directory, which releases all idle workers
            if ($PendingDirs.Signal()) {
                $DirQueue.CompleteAdding()
            }
        }
    }
}
#endregion

#region Dispatch and monitor
$Stopwatch          = [System.Diagnostics.Stopwatch]::StartNew()
$ResolvedRoot       = (Resolve-Path -LiteralPath $SearchRoot).ProviderPath
$WorkerCount        = [Math]::Max(1, $MaxThreads)
$DirQueue           = [System.Collections.Concurrent.BlockingCollection[string]]::new()
# Starts at 1 for the root directory; each queued subfolder adds 1
$PendingDirs        = [System.Threading.CountdownEvent]::new(1)
$MatchQueue         = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
$WorkerDirs         = [System.Collections.Concurrent.ConcurrentDictionary[int, int64]]::new()
$WorkerFiles        = [System.Collections.Concurrent.ConcurrentDictionary[int, int64]]::new()
$WorkerErrors       = [System.Collections.Concurrent.ConcurrentDictionary[int, int64]]::new()
$AllMatches         = [System.Collections.Generic.List[object]]::new()
$Workers            = [System.Collections.Generic.List[object]]::new()
$ConsoleHitsPrinted = 0
$CapNoticeShown     = $false

$DirQueue.Add("0|$ResolvedRoot")
Write-Host ("Starting {0}-thread filename search [{1}: '{2}'] under '{3}'..." -f `
    $WorkerCount, $MatchStrategy, $SearchPattern, $ResolvedRoot)

$RunspacePool = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspacePool(1, $WorkerCount)
$RunspacePool.Open()

try {
    # Start one long-running worker per thread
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
            AddArgument($MaxDepth).
            AddArgument($MatchQueue).
            AddArgument($WorkerDirs).
            AddArgument($WorkerFiles).
            AddArgument($WorkerErrors)

        $Workers.Add([pscustomobject]@{
            PowerShell  = $PSInstance
            AsyncResult = $PSInstance.BeginInvoke()
        })
    }

    # Main thread: drain matches, update progress, and wait for all workers to finish
    $QueuedMatch = $null
    while ($true) {
        while ($MatchQueue.TryDequeue([ref]$QueuedMatch)) {
            $AllMatches.Add($QueuedMatch)
            # Print to console until the cap is hit; the CSV still gets every match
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

        [int64]$ScannedDirs = 0
        foreach ($Count in $WorkerDirs.Values) { $ScannedDirs += $Count }

        [int64]$CheckedFiles = 0
        foreach ($Count in $WorkerFiles.Values) { $CheckedFiles += $Count }

        [int64]$DirErrors = 0
        foreach ($Err in $WorkerErrors.Values) { $DirErrors += $Err }

        # Total is unknown up front, so percent = scanned / (scanned + pending), capped at 99
        $PendingCount = $PendingDirs.CurrentCount
        $KnownDirs    = $ScannedDirs + $PendingCount
        $Percent      = if ($KnownDirs -gt 0) { [Math]::Min(99, [int](($ScannedDirs / $KnownDirs) * 100)) } else { 0 }
        $ElapsedSec   = [Math]::Max(0.1, $Stopwatch.Elapsed.TotalSeconds)
        $Rate         = [int64]($CheckedFiles / $ElapsedSec)

        Write-Progress -Id 1 -Activity ("Searching Filenames ({0} Threads)" -f $WorkerCount) `
            -Status ("Dirs: {0:N0} (Pending: {1:N0}) | Files: {2:N0} | {3:N0} files/sec | Matches: {4:N0} | Errors: {5:N0}" -f `
                $ScannedDirs, $PendingCount, $CheckedFiles, $Rate, $AllMatches.Count, $DirErrors) `
            -PercentComplete $Percent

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

    # Final drain for matches queued after the last loop pass
    while ($MatchQueue.TryDequeue([ref]$QueuedMatch)) {
        $AllMatches.Add($QueuedMatch)
        if ($MaxConsoleHits -le 0 -or $ConsoleHitsPrinted -lt $MaxConsoleHits) {
            $SizeDisplay = if ($null -ne $QueuedMatch.SizeBytes) { "{0:N0} B" -f $QueuedMatch.SizeBytes } else { "DIR" }
            Write-Host ("[MATCH] {0} | {1} | LastWriteUtc: {2:yyyy-MM-dd HH:mm:ss}" -f `
                $QueuedMatch.FullName, $SizeDisplay, $QueuedMatch.LastWriteUtc) -ForegroundColor Yellow
            $ConsoleHitsPrinted++
        }
    }

    # EndInvoke surfaces any terminating error from a worker
    foreach ($Worker in $Workers) {
        [void]$Worker.PowerShell.EndInvoke($Worker.AsyncResult)
    }
}
finally {
    # Always release runspaces, even on Ctrl+C or an error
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
    if ($null -ne $DirQueue) {
        $DirQueue.Dispose()
    }
}
#endregion
#endregion

#region SECTION 3: OPTIONAL PARALLEL SHA256 OF MATCHED FILES
# ==============================================================================
# SECTION 3: OPTIONAL PARALLEL SHA256 OF MATCHED FILES
# Runs after the traversal finishes so hashing never blocks directory workers.
# Failures are recorded as 'UNREADABLE' and counted in the final summary.
# ==============================================================================
$HashFailures = 0

# Only files are hashed; matched directories are skipped
if ($ComputeSha256 -and $AllMatches.Count -gt 0) {
    $HashTargets = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
    foreach ($Rec in $AllMatches) {
        if ($Rec.EntryType -eq 'File') {
            $HashTargets.Enqueue($Rec)
        }
    }
    $HashTotal = $HashTargets.Count

    if ($HashTotal -gt 0) {
        # Each worker updates the shared match records in place
        $HashScript = {
            param(
                [int]$WorkerId,
                [System.Collections.Concurrent.ConcurrentQueue[object]]$Targets,
                [System.Collections.Concurrent.ConcurrentDictionary[int, int]]$HashDone,
                [System.Collections.Concurrent.ConcurrentDictionary[int, int]]$HashErrs
            )

            $Sha       = [System.Security.Cryptography.SHA256]::Create()
            $LocalDone = 0
            $LocalErrs = 0
            [System.IO.FileShare]$ShareMode = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
            $Rec = $null

            try {
                while ($Targets.TryDequeue([ref]$Rec)) {
                    $Stream = $null
                    try {
                        $Stream = [System.IO.FileStream]::new(
                            $Rec.FullName,
                            [System.IO.FileMode]::Open,
                            [System.IO.FileAccess]::Read,
                            $ShareMode,
                            65536,
                            [System.IO.FileOptions]::SequentialScan
                        )
                        $Rec.SHA256 = [System.BitConverter]::ToString($Sha.ComputeHash($Stream)).Replace('-', '')
                    }
                    catch {
                        # Locked or access-denied files are marked, not fatal
                        $Rec.SHA256 = 'UNREADABLE'
                        $LocalErrs++
                        $HashErrs[$WorkerId] = $LocalErrs
                    }
                    finally {
                        if ($null -ne $Stream) {
                            $Stream.Dispose()
                        }
                        $LocalDone++
                        $HashDone[$WorkerId] = $LocalDone
                    }
                }
            }
            finally {
                $Sha.Dispose()
            }
        }

        # Never start more workers than there are files to hash
        $HashWorkerCount = [Math]::Max(1, [Math]::Min($MaxThreads, $HashTotal))
        $HashDone        = [System.Collections.Concurrent.ConcurrentDictionary[int, int]]::new()
        $HashErrs        = [System.Collections.Concurrent.ConcurrentDictionary[int, int]]::new()
        $HashWorkers     = [System.Collections.Generic.List[object]]::new()
        $HashPool        = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspacePool(1, $HashWorkerCount)
        $HashPool.Open()

        try {
            for ($i = 0; $i -lt $HashWorkerCount; $i++) {
                $HashDone[$i] = 0
                $HashErrs[$i] = 0

                $HashPS = [powershell]::Create()
                $HashPS.RunspacePool = $HashPool
                [void]$HashPS.AddScript($HashScript).
                    AddArgument($i).
                    AddArgument($HashTargets).
                    AddArgument($HashDone).
                    AddArgument($HashErrs)

                $HashWorkers.Add([pscustomobject]@{
                    PowerShell  = $HashPS
                    AsyncResult = $HashPS.BeginInvoke()
                })
            }

            # Progress loop until every hash worker finishes
            while ($true) {
                $DoneCount = 0
                foreach ($Count in $HashDone.Values) { $DoneCount += $Count }
                $HashPercent = [Math]::Min(100, [int](($DoneCount / $HashTotal) * 100))

                Write-Progress -Id 1 -Activity ("Hashing Matched Files ({0} Threads)" -f $HashWorkerCount) `
                    -Status ("{0:N0} / {1:N0}" -f $DoneCount, $HashTotal) `
                    -PercentComplete $HashPercent

                $HashActive = 0
                foreach ($HW in $HashWorkers) {
                    if (-not $HW.AsyncResult.IsCompleted) {
                        $HashActive++
                    }
                }

                if ($HashActive -eq 0) {
                    break
                }

                Start-Sleep -Milliseconds 200
            }

            foreach ($HW in $HashWorkers) {
                [void]$HW.PowerShell.EndInvoke($HW.AsyncResult)
            }
        }
        finally {
            # Always release the hashing runspaces
            Write-Progress -Id 1 -Activity "Hashing Matched Files" -Completed
            foreach ($HW in $HashWorkers) {
                if ($null -ne $HW.PowerShell) {
                    $HW.PowerShell.Dispose()
                }
            }
            if ($null -ne $HashPool) {
                $HashPool.Close()
                $HashPool.Dispose()
            }
        }

        foreach ($Err in $HashErrs.Values) { $HashFailures += $Err }
    }
}
#endregion

#region SECTION 4: SUMMARY AND RESULTS EXPORT
# ==============================================================================
# SECTION 4: SUMMARY AND RESULTS EXPORT
# Aggregate worker totals, export matched metadata to CSV when configured, or
# emit match objects to the pipeline if CSV export was disabled.
# ==============================================================================
$Stopwatch.Stop()

# Sum the per-worker counters into final totals
[int64]$FinalDirs   = 0
foreach ($Count in $WorkerDirs.Values) { $FinalDirs += $Count }

[int64]$FinalFiles  = 0
foreach ($Count in $WorkerFiles.Values) { $FinalFiles += $Count }

[int64]$FinalErrors = 0
foreach ($Err in $WorkerErrors.Values) { $FinalErrors += $Err }

Write-Host ("Search finished in {0:hh\:mm\:ss}. Directories scanned: {1:N0} | Files checked: {2:N0} | Matches: {3:N0} | Directory errors: {4:N0} | Hash failures: {5:N0}" -f `
    $Stopwatch.Elapsed, $FinalDirs, $FinalFiles, $AllMatches.Count, $FinalErrors, $HashFailures)

if ($OutputCsvPath -and $AllMatches.Count -gt 0) {
    $AllMatches | Export-Csv -LiteralPath $OutputCsvPath -NoTypeInformation -Encoding UTF8
    Write-Host "Matches exported to: $OutputCsvPath"
}
elseif (-not $OutputCsvPath -and $AllMatches.Count -gt 0) {
    # No CSV requested: return the objects so they can be piped or captured
    $AllMatches
}
#endregion
