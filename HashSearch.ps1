<#
==============================================================================
SCRIPT:       HashSearch.ps1
PURPOSE:      Find files whose cryptographic hash matches a list of target hashes.
DESCRIPTION:  Loads MD5/SHA1/SHA256/SHA384/SHA512 hashes from a text file
              (algorithm auto-detected by length or forced), enumerates every
              file under a target folder, and hashes them across a multi-threaded
              RunspacePool. Matches are shown live and optionally exported.
INPUT:        Read-Host prompts (Enter accepts the default):
                - Hash list path   (default C:\IR\hashes.txt)
                - Folder to scan   (default C:\IR\KAPES)
                - CSV output path  (default C:\IR\hash_matches.csv, 'none' = off)
OUTPUT:       CSV of matches (Algorithm, MatchedHash, FullName, SizeBytes,
              CreationTimeUtc, LastWriteUtc), and match objects to the pipeline.
NOTES:        Hash list: one hash per line; blank lines and '#' lines ignored.
              Files are opened read-only with shared access. NTFS reparse points
              are skipped by default. Unreadable files are counted, not fatal.
==============================================================================
#>

# ==============================================================================
# VARIABLE BLOCK
# Configure default paths, prompt for filepath overrides via Read-Host, and set
# hashing and multi-threading behavior.
# ==============================================================================
#region VARIABLE BLOCK
$DefaultHashListPath  = "C:\IR\hashes.txt"
$DefaultSearchRoot    = "C:\IR\KAPES"
$DefaultOutputCsvPath = "C:\IR\hash_matches.csv"

$HashAlgorithm     = "Auto"                      # "Auto", "MD5", "SHA1", "SHA256", "SHA384", or "SHA512"
$MaxThreads        = [Environment]::ProcessorCount
$SkipReparsePoints = $true                       # Skip NTFS junctions/symlinks to prevent recursion loops
$MaxFileSizeMB     = 0                           # 0 = no limit; set > 0 to skip files larger than N MB

# Prompt for each path; blank input falls back to the default (quotes stripped)
$InputHashList = ([string](Read-Host "Enter path to hash list [$DefaultHashListPath]")).Trim().Trim('"', "'")
$HashListPath  = if ([string]::IsNullOrWhiteSpace($InputHashList)) { $DefaultHashListPath } else { $InputHashList }

$InputSearchRoot = ([string](Read-Host "Enter target folder to scan [$DefaultSearchRoot]")).Trim().Trim('"', "'")
$SearchRoot      = if ([string]::IsNullOrWhiteSpace($InputSearchRoot)) { $DefaultSearchRoot } else { $InputSearchRoot }

$InputOutputCsv = ([string](Read-Host "Enter CSV output path, or 'none' to disable [$DefaultOutputCsvPath]")).Trim().Trim('"', "'")
$OutputCsvPath  = if ([string]::IsNullOrWhiteSpace($InputOutputCsv)) {
    $DefaultOutputCsvPath
}
elseif ($InputOutputCsv -ieq 'none') {
    ""   # Empty path disables CSV export
}
else {
    $InputOutputCsv
}
#endregion VARIABLE BLOCK

# ==============================================================================
# SECTION 1: PATH AND MOUNT VALIDATION
# Verify the hash list exists and confirm the target drive or network share is
# mounted and accessible before starting traversal.
# ==============================================================================
#region SECTION 1: PATH AND MOUNT VALIDATION
if (-not (Test-Path -LiteralPath $HashListPath -PathType Leaf)) {
    throw "Hash list file not found: '$HashListPath'"
}

# Confirm the drive/share root is reachable before walking the tree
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
#endregion SECTION 1: PATH AND MOUNT VALIDATION

# ==============================================================================
# SECTION 2: LOAD AND CLASSIFY TARGET HASHES
# Read the input text file, ignore blank lines and '#' comments, detect or
# validate hash lengths, and populate a thread-safe ConcurrentDictionary.
# ==============================================================================
#region SECTION 2: LOAD AND CLASSIFY TARGET HASHES
# Hex length -> algorithm (used for Auto detection)
$LengthToAlgorithm = @{
    32  = 'MD5'
    40  = 'SHA1'
    64  = 'SHA256'
    96  = 'SHA384'
    128 = 'SHA512'
}

# Algorithm -> expected hex length (used for forced-algorithm validation)
$AlgorithmToLength = @{
    'MD5'    = 32
    'SHA1'   = 40
    'SHA256' = 64
    'SHA384' = 96
    'SHA512' = 128
}

$NormalizedAlgSetting = $HashAlgorithm.Trim().ToUpperInvariant()
if ($NormalizedAlgSetting -ne 'AUTO' -and -not $AlgorithmToLength.ContainsKey($NormalizedAlgSetting)) {
    throw "Unsupported HashAlgorithm '$HashAlgorithm'. Use Auto, MD5, SHA1, SHA256, SHA384, or SHA512."
}

# Case-insensitive, thread-safe lookup shared with all workers
$TargetHashes = [System.Collections.Concurrent.ConcurrentDictionary[string, string]]::new(
    [System.StringComparer]::OrdinalIgnoreCase
)
$DetectedAlgorithms = [System.Collections.Generic.HashSet[string]]::new(
    [System.StringComparer]::OrdinalIgnoreCase
)
$InvalidLineCount = 0

foreach ($RawLine in (Get-Content -LiteralPath $HashListPath)) {
    $CleanHash = $RawLine.Trim().Trim('"', "'")
    # Skip blanks and comment lines
    if ([string]::IsNullOrWhiteSpace($CleanHash) -or $CleanHash.StartsWith('#')) {
        continue
    }

    # Reject non-hex content
    if ($CleanHash -notmatch '^[0-9a-fA-F]+$') {
        $InvalidLineCount++
        continue
    }

    if ($NormalizedAlgSetting -eq 'AUTO') {
        # Infer algorithm from hash length
        $MappedAlg = $LengthToAlgorithm[$CleanHash.Length]
        if (-not $MappedAlg) {
            $InvalidLineCount++
            continue
        }
        $TargetHashes[$CleanHash] = $MappedAlg
        [void]$DetectedAlgorithms.Add($MappedAlg)
    }
    else {
        # Forced algorithm: length must match
        if ($CleanHash.Length -ne $AlgorithmToLength[$NormalizedAlgSetting]) {
            $InvalidLineCount++
            continue
        }
        $TargetHashes[$CleanHash] = $NormalizedAlgSetting
        [void]$DetectedAlgorithms.Add($NormalizedAlgSetting)
    }
}

if ($TargetHashes.Count -eq 0) {
    throw "No valid hex hashes were loaded from '$HashListPath'."
}

[string[]]$ActiveAlgorithms = @($DetectedAlgorithms)
Write-Host ("Loaded {0:N0} unique target hash(es) [{1}] from '{2}'. Skipped malformed lines: {3:N0}." -f `
    $TargetHashes.Count, ($ActiveAlgorithms -join ', '), $HashListPath, $InvalidLineCount)
#endregion SECTION 2: LOAD AND CLASSIFY TARGET HASHES

# ==============================================================================
# SECTION 3: RECURSIVE FILE ENUMERATION
# Walk directories with an explicit stack to handle per-folder access errors
# cleanly, include hidden/system files, and enqueue file paths for workers.
# ==============================================================================
#region SECTION 3: RECURSIVE FILE ENUMERATION
$Stopwatch       = [System.Diagnostics.Stopwatch]::StartNew()
$FileQueue       = [System.Collections.Concurrent.ConcurrentQueue[string]]::new()
$DirStack        = [System.Collections.Generic.Stack[string]]::new()
$MaxBytes        = if ($MaxFileSizeMB -gt 0) { [int64]$MaxFileSizeMB * 1MB } else { [int64]0 }
$DirsScanned     = 0
$DirAccessErrors = 0
$SizeSkipped     = 0

$ResolvedRoot = (Resolve-Path -LiteralPath $SearchRoot).ProviderPath
$DirStack.Push($ResolvedRoot)

while ($DirStack.Count -gt 0) {
    $CurrentDir = $DirStack.Pop()
    $DirsScanned++

    # Update progress every 250 directories to limit UI overhead
    if (($DirsScanned % 250) -eq 0) {
        Write-Progress -Id 1 -Activity "Enumerating Directory Structure" `
            -Status ("Directories scanned: {0:N0} | Files queued: {1:N0}" -f $DirsScanned, $FileQueue.Count) `
            -CurrentOperation $CurrentDir
    }

    try {
        $DirInfo = [System.IO.DirectoryInfo]::new($CurrentDir)
    }
    catch {
        $DirAccessErrors++
        continue
    }

    # Queue files (apply optional size cap)
    try {
        foreach ($File in $DirInfo.GetFiles()) {
            if ($MaxBytes -gt 0 -and $File.Length -gt $MaxBytes) {
                $SizeSkipped++
                continue
            }
            $FileQueue.Enqueue($File.FullName)
        }
    }
    catch {
        $DirAccessErrors++
    }

    # Push subdirectories (skip junctions/symlinks if configured)
    try {
        foreach ($SubDir in $DirInfo.GetDirectories()) {
            if ($SkipReparsePoints -and (($SubDir.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
                continue
            }
            $DirStack.Push($SubDir.FullName)
        }
    }
    catch {
        $DirAccessErrors++
    }
}

$TotalFiles = $FileQueue.Count
Write-Host ("Enumeration complete: {0:N0} files queued across {1:N0} directories under '{2}' (Directory errors: {3:N0}, Size skipped: {4:N0})." -f `
    $TotalFiles, $DirsScanned, $ResolvedRoot, $DirAccessErrors, $SizeSkipped)

if ($TotalFiles -eq 0) {
    Write-Progress -Id 1 -Activity "Enumerating Directory Structure" -Completed
    Write-Host "No files found to hash."
    return
}
#endregion SECTION 3: RECURSIVE FILE ENUMERATION

# ==============================================================================
# SECTION 4: MULTI-THREADED HASHING AND PROGRESS BAR
# Dispatch persistent worker runspaces that pull paths from ConcurrentQueue,
# reuse .NET cryptographic instances, and push matches back for live display.
# ==============================================================================
#region SECTION 4: MULTI-THREADED HASHING AND PROGRESS BAR

#region Worker script
$WorkerScript = {
    param(
        [int]$WorkerId,
        [System.Collections.Concurrent.ConcurrentQueue[string]]$FileQueue,
        [System.Collections.Concurrent.ConcurrentDictionary[string, string]]$TargetHashes,
        [string[]]$Algorithms,
        [System.Collections.Concurrent.ConcurrentQueue[object]]$MatchQueue,
        [System.Collections.Concurrent.ConcurrentDictionary[int, int]]$WorkerProgress,
        [System.Collections.Concurrent.ConcurrentDictionary[int, int]]$WorkerErrors
    )

    $Hashers = @{}
    $LocalProcessed = 0
    $LocalErrors = 0

    try {
        # One hasher instance per algorithm, reused for every file
        foreach ($Alg in $Algorithms) {
            switch ($Alg) {
                'MD5'    { $Hashers[$Alg] = [System.Security.Cryptography.MD5]::Create() }
                'SHA1'   { $Hashers[$Alg] = [System.Security.Cryptography.SHA1]::Create() }
                'SHA256' { $Hashers[$Alg] = [System.Security.Cryptography.SHA256]::Create() }
                'SHA384' { $Hashers[$Alg] = [System.Security.Cryptography.SHA384]::Create() }
                'SHA512' { $Hashers[$Alg] = [System.Security.Cryptography.SHA512]::Create() }
            }
        }

        [System.IO.FileShare]$ShareMode = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
        [string]$FilePath = $null

        # Drain the shared queue until empty
        while ($FileQueue.TryDequeue([ref]$FilePath)) {
            $Stream = $null
            try {
                $Stream = [System.IO.FileStream]::new(
                    $FilePath,
                    [System.IO.FileMode]::Open,
                    [System.IO.FileAccess]::Read,
                    $ShareMode,
                    65536,
                    [System.IO.FileOptions]::SequentialScan
                )

                # Hash once per active algorithm, rewinding the stream each time
                foreach ($Alg in $Algorithms) {
                    $Stream.Position = 0
                    $HashBytes = $Hashers[$Alg].ComputeHash($Stream)
                    $ComputedHash = [System.BitConverter]::ToString($HashBytes).Replace('-', '')

                    if ($TargetHashes.ContainsKey($ComputedHash)) {
                        $FileInfo = [System.IO.FileInfo]::new($FilePath)
                        $MatchRecord = [pscustomobject]@{
                            Algorithm       = $Alg
                            MatchedHash     = $ComputedHash
                            FullName        = $FileInfo.FullName
                            SizeBytes       = $FileInfo.Length
                            CreationTimeUtc = $FileInfo.CreationTimeUtc
                            LastWriteUtc    = $FileInfo.LastWriteTimeUtc
                        }
                        $MatchQueue.Enqueue($MatchRecord)
                    }
                }
            }
            catch {
                # Locked/denied/vanished file: count it and continue
                $LocalErrors++
                $WorkerErrors[$WorkerId] = $LocalErrors
            }
            finally {
                if ($null -ne $Stream) {
                    $Stream.Dispose()
                }
                $LocalProcessed++
                $WorkerProgress[$WorkerId] = $LocalProcessed
            }
        }
    }
    finally {
        # Release crypto handles
        foreach ($Hasher in $Hashers.Values) {
            if ($null -ne $Hasher) {
                $Hasher.Dispose()
            }
        }
    }
}
#endregion Worker script

#region Runspace pool setup
$WorkerCount    = [Math]::Max(1, [Math]::Min($MaxThreads, $TotalFiles))
$MatchQueue     = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
$WorkerProgress = [System.Collections.Concurrent.ConcurrentDictionary[int, int]]::new()
$WorkerErrors   = [System.Collections.Concurrent.ConcurrentDictionary[int, int]]::new()
$AllMatches     = [System.Collections.Generic.List[object]]::new()
$Workers        = [System.Collections.Generic.List[object]]::new()

$RunspacePool = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspacePool(1, $WorkerCount)
$RunspacePool.Open()
#endregion Runspace pool setup

try {
    #region Launch workers
    for ($i = 0; $i -lt $WorkerCount; $i++) {
        $WorkerProgress[$i] = 0
        $WorkerErrors[$i]   = 0

        $PSInstance = [powershell]::Create()
        $PSInstance.RunspacePool = $RunspacePool
        [void]$PSInstance.AddScript($WorkerScript).
            AddArgument($i).
            AddArgument($FileQueue).
            AddArgument($TargetHashes).
            AddArgument($ActiveAlgorithms).
            AddArgument($MatchQueue).
            AddArgument($WorkerProgress).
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
        # Print matches as workers report them
        while ($MatchQueue.TryDequeue([ref]$QueuedMatch)) {
            $AllMatches.Add($QueuedMatch)
            Write-Host ("[MATCH] {0} | {1} | {2}" -f $QueuedMatch.Algorithm, $QueuedMatch.MatchedHash, $QueuedMatch.FullName) -ForegroundColor Yellow
        }

        # Aggregate per-worker counters
        $ProcessedCount = 0
        foreach ($Count in $WorkerProgress.Values) { $ProcessedCount += $Count }

        $FileErrorCount = 0
        foreach ($Err in $WorkerErrors.Values) { $FileErrorCount += $Err }

        $Percent = [Math]::Min(100, [int](($ProcessedCount / $TotalFiles) * 100))
        $ElapsedSec = [Math]::Max(0.1, $Stopwatch.Elapsed.TotalSeconds)
        $Rate = [int]($ProcessedCount / $ElapsedSec)

        Write-Progress -Id 1 -Activity ("Hashing Files ({0} Threads)" -f $WorkerCount) `
            -Status ("{0:N0} / {1:N0} ({2}%) | {3:N0} files/sec | Matches: {4} | Unreadable: {5:N0}" -f `
                $ProcessedCount, $TotalFiles, $Percent, $Rate, $AllMatches.Count, $FileErrorCount) `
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
        Write-Host ("[MATCH] {0} | {1} | {2}" -f $QueuedMatch.Algorithm, $QueuedMatch.MatchedHash, $QueuedMatch.FullName) -ForegroundColor Yellow
    }
    #endregion Progress and match monitor loop

    # Collect worker results and surface any terminating errors
    foreach ($Worker in $Workers) {
        [void]$Worker.PowerShell.EndInvoke($Worker.AsyncResult)
    }
}
finally {
    # Always clean up runspaces, even on Ctrl+C or error
    Write-Progress -Id 1 -Activity "Hashing Files" -Completed
    foreach ($Worker in $Workers) {
        if ($null -ne $Worker.PowerShell) {
            $Worker.PowerShell.Dispose()
        }
    }
    if ($null -ne $RunspacePool) {
        $RunspacePool.Close()
        $RunspacePool.Dispose()
    }
}
#endregion SECTION 4: MULTI-THREADED HASHING AND PROGRESS BAR

# ==============================================================================
# SECTION 5: SUMMARY AND RESULTS EXPORT
# Report final scan metrics, export matches to CSV if configured, and output
# matched records.
# ==============================================================================
#region SECTION 5: SUMMARY AND RESULTS EXPORT
$Stopwatch.Stop()

$FinalErrors = 0
foreach ($Err in $WorkerErrors.Values) { $FinalErrors += $Err }

Write-Host ("Scan finished in {0:hh\:mm\:ss}. Files processed: {1:N0} | Matches: {2:N0} | Unreadable files: {3:N0}" -f `
    $Stopwatch.Elapsed, $TotalFiles, $AllMatches.Count, $FinalErrors)

if ($OutputCsvPath -and $AllMatches.Count -gt 0) {
    $AllMatches | Export-Csv -LiteralPath $OutputCsvPath -NoTypeInformation -Encoding UTF8
    Write-Host "Matches exported to: $OutputCsvPath"
}

# Emit match objects to the pipeline
if ($AllMatches.Count -gt 0) {
    $AllMatches
}
#endregion SECTION 5: SUMMARY AND RESULTS EXPORT
