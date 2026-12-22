# ==============================================================================
# VARIABLE BLOCK
# Configure default paths, filename matching behavior, optional hashing, and
# thread count, then prompt via Read-Host and append the sanitized search term
# to the CSV output filename.
# ==============================================================================
$DefaultSearchRoot    = "C:\IR\KAPES"
$DefaultOutputCsvPath = "C:\IR\filename_matches.csv"

$ExactMatchOnly       = $false   # $false = substring match when no */? wildcards given; $true = exact Name match
$UseRegex             = $false   # $false = wildcard/literal matching; $true = case-insensitive regex
$MatchFullPath        = $false   # $false = match against file/folder Name only; $true = match against FullName
$IncludeDirectories   = $false   # $false = match files only; $true = also match directory names
$ComputeSha256        = $false   # $true = compute SHA256 hash on matched files only (runs as a parallel stage after the search)
$MaxConsoleHits       = 200      # Cap live console [MATCH] lines to prevent terminal scroll lag (0 = unlimited)
$MaxThreads           = [Environment]::ProcessorCount
$MaxDepth             = 0        # 0 = unlimited; N = descend at most N levels below the target folder
$SkipReparsePoints    = $true    # Skip NTFS junctions/symlinks to prevent recursion loops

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

$InputOutputCsv = ([string](Read-Host "Enter CSV output path, or 'none' to disable [$TaggedDefaultCsvPath]")).Trim().Trim('"', "'")
$OutputCsvPath  = if ([string]::IsNullOrWhiteSpace($InputOutputCsv)) {
    $TaggedDefaultCsvPath
}
elseif ($InputOutputCsv -ieq 'none') {
    ""
}
elseif ($InputOutputCsv.EndsWith('\') -or $InputOutputCsv.EndsWith('/') -or (Test-Path -LiteralPath $InputOutputCsv -PathType Container)) {
    Join-Path -Path $InputOutputCsv -ChildPath $TaggedDefaultName
}
else {
    $CustomDir  = Split-Path -Path $InputOutputCsv -Parent
    $CustomBase = [System.IO.Path]::GetFileNameWithoutExtension($InputOutputCsv)
    $CustomExt  = [System.IO.Path]::GetExtension($InputOutputCsv)
    if ([string]::IsNullOrEmpty($CustomExt)) { $CustomExt = '.csv' }

    $TaggedCustomName = if ($CustomBase.EndsWith("_$SafeSearchTerm", [System.StringComparison]::OrdinalIgnoreCase)) {
        "{0}{1}" -f $CustomBase, $CustomExt
    }
    else {
        "{0}_{1}{2}" -f $CustomBase, $SafeSearchTerm, $CustomExt
    }

    if ($CustomDir) { Join-Path -Path $CustomDir -ChildPath $TaggedCustomName } else { $TaggedCustomName }
}

# ==============================================================================
# SECTION 1: INPUT, PATTERN, AND MOUNT VALIDATION
# Select and validate the matching strategy up front, then confirm the target
# drive or network share is mounted and reachable before starting workers.
# ==============================================================================
$MatchStrategy = 'Substring'
$WildcardExpr  = $SearchPattern

if ($UseRegex) {
    $MatchStrategy = 'Regex'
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

$RootDrive = [System.IO.Path]::GetPathRoot($SearchRoot)
if ($RootDrive -and -not (Test-Path -LiteralPath $RootDrive)) {
    throw "Target volume or share is not mounted or reachable: '$RootDrive'"
}

if (-not (Test-Path -LiteralPath $SearchRoot -PathType Container)) {
    throw "Search root folder does not exist: '$SearchRoot'"
}

if ($OutputCsvPath) {
    $OutputDir = Split-Path -Path $OutputCsvPath -Parent
    if ($OutputDir -and -not (Test-Path -LiteralPath $OutputDir -PathType Container)) {
        [void](New-Item -Path $OutputDir -ItemType Directory -Force)
    }
}

# ==============================================================================
# SECTION 2: MULTI-THREADED DIRECTORY TRAVERSAL AND FILENAME SEARCH
# Dispatch RunspacePool workers that block on a shared BlockingCollection of
# directories (no polling), push discovered subdirectories back for parallel
# fan-out, and report live progress. The worker that finishes the last pending
# directory calls CompleteAdding so all idle workers exit.
# ==============================================================================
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
                    $IsReparse = ($Attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0
                    if (-not ($SkipReparsePoints -and $IsReparse) -and ($MaxDepth -le 0 -or $Depth -lt $MaxDepth)) {
                        $PendingDirs.AddCount(1)
                        $DirQueue.Add(("{0}|{1}" -f ($Depth + 1), $Entry.FullName))
                    }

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
            $LocalErrors++
            $WorkerErrors[$WorkerId] = $LocalErrors
        }
        finally {
            $LocalDirs++
            $WorkerDirs[$WorkerId]  = $LocalDirs
            $WorkerFiles[$WorkerId] = $LocalFiles
            if ($PendingDirs.Signal()) {
                $DirQueue.CompleteAdding()
            }
        }
    }
}

$Stopwatch          = [System.Diagnostics.Stopwatch]::StartNew()
$ResolvedRoot       = (Resolve-Path -LiteralPath $SearchRoot).ProviderPath
$WorkerCount        = [Math]::Max(1, $MaxThreads)
$DirQueue           = [System.Collections.Concurrent.BlockingCollection[string]]::new()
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

    $QueuedMatch = $null
    while ($true) {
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

        [int64]$ScannedDirs = 0
        foreach ($Count in $WorkerDirs.Values) { $ScannedDirs += $Count }

        [int64]$CheckedFiles = 0
        foreach ($Count in $WorkerFiles.Values) { $CheckedFiles += $Count }

        [int64]$DirErrors = 0
        foreach ($Err in $WorkerErrors.Values) { $DirErrors += $Err }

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

    while ($MatchQueue.TryDequeue([ref]$QueuedMatch)) {
        $AllMatches.Add($QueuedMatch)
        if ($MaxConsoleHits -le 0 -or $ConsoleHitsPrinted -lt $MaxConsoleHits) {
            $SizeDisplay = if ($null -ne $QueuedMatch.SizeBytes) { "{0:N0} B" -f $QueuedMatch.SizeBytes } else { "DIR" }
            Write-Host ("[MATCH] {0} | {1} | LastWriteUtc: {2:yyyy-MM-dd HH:mm:ss}" -f `
                $QueuedMatch.FullName, $SizeDisplay, $QueuedMatch.LastWriteUtc) -ForegroundColor Yellow
            $ConsoleHitsPrinted++
        }
    }

    foreach ($Worker in $Workers) {
        [void]$Worker.PowerShell.EndInvoke($Worker.AsyncResult)
    }
}
finally {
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

# ==============================================================================
# SECTION 3: OPTIONAL PARALLEL SHA256 OF MATCHED FILES
# Runs after the traversal finishes so hashing never blocks directory workers.
# Failures are recorded as 'UNREADABLE' and counted in the final summary.
# ==============================================================================
$HashFailures = 0

if ($ComputeSha256 -and $AllMatches.Count -gt 0) {
    $HashTargets = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
    foreach ($Rec in $AllMatches) {
        if ($Rec.EntryType -eq 'File') {
            $HashTargets.Enqueue($Rec)
        }
    }
    $HashTotal = $HashTargets.Count

    if ($HashTotal -gt 0) {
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

# ==============================================================================
# SECTION 4: SUMMARY AND RESULTS EXPORT
# Aggregate worker totals, export matched metadata to CSV when configured, or
# emit match objects to the pipeline if CSV export was disabled.
# ==============================================================================
$Stopwatch.Stop()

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
    $AllMatches
}
