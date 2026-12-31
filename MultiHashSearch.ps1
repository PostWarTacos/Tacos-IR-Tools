<#
==============================================================================
MultiHashSearch.ps1
==============================================================================
.SYNOPSIS
    Multi-threaded search for files whose hash matches a list of known hashes.

.DESCRIPTION
    Loads a text file of target hashes (one per line, '#' = comment), walks
    the input folder, hashes every file with a pool of worker runspaces, and
    reports any file whose hash is in the list. The algorithm is detected
    from hash length (Auto) or forced to MD5, SHA1, SHA256, SHA384, or
    SHA512. Mixed lengths in one list are supported in Auto mode; a file is
    hashed once per algorithm in use.
    Outputs (when an output folder is set):
      - hash_matches.csv          One row per matching file
      - hash_matches_by_hash.csv  One row per hash: hit count, hosts, paths

.NOTES
    Input : hash list file + folder to hash (default "$env:USERPROFILE\_IR\KAPES")
    Output: CSVs in the output folder (default "$env:USERPROFILE\_IR\out"; 'none' = no CSV)
    Admin : not required (unreadable files are counted, not fatal)
    Safety: files are opened read-only with shared access
    Host  : the first folder under the input root is reported as the host
#>

#region VARIABLE BLOCK
# ==============================================================================
# VARIABLE BLOCK
# Configure default paths, prompt for filepath overrides via Read-Host, and set
# hashing and multi-threading behavior.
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

$DefaultRoot     = "$env:USERPROFILE\_IR\"
$DefaultInputDir = "$env:USERPROFILE\_IR\KAPES"
$DefaultOutDir   = "$env:USERPROFILE\_IR\out"

$HashListPath      = Read-Default 'Hash list file (one hash per line, # = comment)'                       "$DefaultRoot\hashes.txt"
$SearchRoot        = Read-Default 'INPUT folder to hash recursively'                                      $DefaultInputDir
$OutDir            = Read-Default "OUTPUT folder for match CSVs ('none' = no CSV)"                        $DefaultOutDir
$HashAlgorithm     = Read-Default 'Hash algorithm: Auto (detect by hash length), MD5, SHA1, SHA256, SHA384, SHA512' 'Auto'
$MaxThreads        = Read-Default 'Worker threads (default = CPU core count)'                             ([Environment]::ProcessorCount)
$SkipReparsePoints = Read-Default 'Skip junctions/symlinks (reparse points) to avoid loops? (true recommended)' $true
$MaxFileSizeMB     = Read-Default 'Skip files larger than N MB (0 = no limit)'                            0

# An empty path means "no CSV"; later sections test for that
$OutputCsvPath = if ($OutDir -ieq 'none') { '' } else { Join-Path $OutDir 'hash_matches.csv' }
#endregion

#region SECTION 1: PATH AND MOUNT VALIDATION
# ==============================================================================
# SECTION 1: PATH AND MOUNT VALIDATION
# Verify the hash list exists and confirm the target drive or network share is
# mounted and accessible before starting traversal.
# ==============================================================================
if (-not (Test-Path -LiteralPath $HashListPath -PathType Leaf)) {
    throw "Hash list file not found: '$HashListPath'"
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

#region SECTION 2: LOAD AND CLASSIFY TARGET HASHES
# ==============================================================================
# SECTION 2: LOAD AND CLASSIFY TARGET HASHES
# Read the input text file, ignore blank lines and '#' comments, detect or
# validate hash lengths, and populate a thread-safe ConcurrentDictionary.
# ==============================================================================
# Hex length -> algorithm (used by Auto mode)
$LengthToAlgorithm = @{
    32  = 'MD5'
    40  = 'SHA1'
    64  = 'SHA256'
    96  = 'SHA384'
    128 = 'SHA512'
}

# Algorithm -> expected hex length (used when one algorithm is forced)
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

# Case-insensitive so upper- and lower-case hex both match; value = algorithm name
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

    # Reject anything that is not pure hex
    if ($CleanHash -notmatch '^[0-9a-fA-F]+$') {
        $InvalidLineCount++
        continue
    }

    if ($NormalizedAlgSetting -eq 'AUTO') {
        # Pick the algorithm from the hash length
        $MappedAlg = $LengthToAlgorithm[$CleanHash.Length]
        if (-not $MappedAlg) {
            $InvalidLineCount++
            continue
        }
        $TargetHashes[$CleanHash] = $MappedAlg
        [void]$DetectedAlgorithms.Add($MappedAlg)
    }
    else {
        # Forced algorithm: the length must agree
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

# Workers only compute the algorithms that actually appear in the list
[string[]]$ActiveAlgorithms = @($DetectedAlgorithms)
Write-Host ("Loaded {0:N0} unique target hash(es) [{1}] from '{2}'. Skipped malformed lines: {3:N0}." -f `
    $TargetHashes.Count, ($ActiveAlgorithms -join ', '), $HashListPath, $InvalidLineCount)
#endregion

#region SECTION 3: RECURSIVE FILE ENUMERATION
# ==============================================================================
# SECTION 3: RECURSIVE FILE ENUMERATION
# Walk directories with an explicit stack to handle per-folder access errors
# cleanly, include hidden/system files, and enqueue file paths for workers.
# ==============================================================================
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

    # Refresh the progress bar every 250 folders to keep overhead low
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

    # Queue files; one try/catch per call so a file error does not hide subfolders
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

    # Push subfolders, skipping junctions and symlinks when requested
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
#endregion

#region SECTION 4: MULTI-THREADED HASHING AND PROGRESS BAR
# ==============================================================================
# SECTION 4: MULTI-THREADED HASHING AND PROGRESS BAR
# Dispatch persistent worker runspaces that pull paths from ConcurrentQueue,
# reuse .NET cryptographic instances, and push matches back for live display.
# ==============================================================================

#region Worker script
# Runs once per runspace; every shared object arrives as a parameter
$WorkerScript = {
    param(
        [int]$WorkerId,
        [System.Collections.Concurrent.ConcurrentQueue[string]]$FileQueue,
        [System.Collections.Concurrent.ConcurrentDictionary[string, string]]$TargetHashes,
        [string[]]$Algorithms,
        [System.Collections.Concurrent.ConcurrentQueue[object]]$MatchQueue,
        [System.Collections.Concurrent.ConcurrentDictionary[int, int]]$WorkerProgress,
        [System.Collections.Concurrent.ConcurrentDictionary[int, int]]$WorkerErrors,
        [string]$ResolvedRoot
    )

    $Hashers = @{}
    $LocalProcessed = 0
    $LocalErrors = 0

    try {
        # Create one hasher per algorithm and reuse it for every file
        foreach ($Alg in $Algorithms) {
            switch ($Alg) {
                'MD5'    { $Hashers[$Alg] = [System.Security.Cryptography.MD5]::Create() }
                'SHA1'   { $Hashers[$Alg] = [System.Security.Cryptography.SHA1]::Create() }
                'SHA256' { $Hashers[$Alg] = [System.Security.Cryptography.SHA256]::Create() }
                'SHA384' { $Hashers[$Alg] = [System.Security.Cryptography.SHA384]::Create() }
                'SHA512' { $Hashers[$Alg] = [System.Security.Cryptography.SHA512]::Create() }
            }
        }

        # Shared access so locked or in-use files can still be read
        [System.IO.FileShare]$ShareMode = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
        [string]$FilePath = $null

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

                foreach ($Alg in $Algorithms) {
                    # Rewind so each algorithm hashes the whole file
                    $Stream.Position = 0
                    $HashBytes = $Hashers[$Alg].ComputeHash($Stream)
                    $ComputedHash = [System.BitConverter]::ToString($HashBytes).Replace('-', '')

                    if ($TargetHashes.ContainsKey($ComputedHash)) {
                        $FileInfo = [System.IO.FileInfo]::new($FilePath)
                        # Host label = first folder under the input root
                        $RelParts = $FilePath.Substring($ResolvedRoot.Length).TrimStart('\') -split '\\'
                        $HostLabel = if ($RelParts.Count -gt 1) { $RelParts[0] } else { '(root)' }
                        $MatchRecord = [pscustomobject]@{
                            Host            = $HostLabel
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
                # Locked or access-denied file: count it and keep going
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
        foreach ($Hasher in $Hashers.Values) {
            if ($null -ne $Hasher) {
                $Hasher.Dispose()
            }
        }
    }
}
#endregion

#region Dispatch and monitor
$WorkerCount    = [Math]::Max(1, [Math]::Min($MaxThreads, $TotalFiles))
$MatchQueue     = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
$WorkerProgress = [System.Collections.Concurrent.ConcurrentDictionary[int, int]]::new()
$WorkerErrors   = [System.Collections.Concurrent.ConcurrentDictionary[int, int]]::new()
$AllMatches     = [System.Collections.Generic.List[object]]::new()
$Workers        = [System.Collections.Generic.List[object]]::new()

$RunspacePool = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspacePool(1, $WorkerCount)
$RunspacePool.Open()

try {
    # Start one long-running worker per thread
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
            AddArgument($WorkerErrors).
            AddArgument($ResolvedRoot)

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
            Write-Host ("[MATCH] {0} | {1} | {2}" -f $QueuedMatch.Algorithm, $QueuedMatch.MatchedHash, $QueuedMatch.FullName) -ForegroundColor Yellow
        }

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
        Write-Host ("[MATCH] {0} | {1} | {2}" -f $QueuedMatch.Algorithm, $QueuedMatch.MatchedHash, $QueuedMatch.FullName) -ForegroundColor Yellow
    }

    # EndInvoke surfaces any terminating error from a worker
    foreach ($Worker in $Workers) {
        [void]$Worker.PowerShell.EndInvoke($Worker.AsyncResult)
    }
}
finally {
    # Always release runspaces, even on Ctrl+C or an error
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
#endregion
#endregion

#region SECTION 5: SUMMARY AND RESULTS EXPORT
# ==============================================================================
# SECTION 5: SUMMARY AND RESULTS EXPORT
# Report final scan metrics, export every hit and a per-hash summary (hash,
# hosts, locations) to CSV if configured, and output matched records.
# ==============================================================================
$Stopwatch.Stop()

# Sum the per-worker error counters
$FinalErrors = 0
foreach ($Err in $WorkerErrors.Values) { $FinalErrors += $Err }

Write-Host ("Scan finished in {0:hh\:mm\:ss}. Files processed: {1:N0} | Matches: {2:N0} | Unreadable files: {3:N0}" -f `
    $Stopwatch.Elapsed, $TotalFiles, $AllMatches.Count, $FinalErrors)

if ($AllMatches.Count -gt 0) {
    # One row per hash with hit count, hosts, and locations
    $ByHash = $AllMatches | Group-Object MatchedHash | ForEach-Object {
        [pscustomobject]@{
            MatchedHash = $_.Name
            Algorithm   = $_.Group[0].Algorithm
            HitCount    = $_.Count
            Hosts       = ($_.Group.Host | Sort-Object -Unique) -join ' | '
            Locations   = ($_.Group.FullName | Sort-Object -Unique) -join ' | '
        }
    } | Sort-Object HitCount -Descending

    if ($OutputCsvPath) {
        $AllMatches | Export-Csv -LiteralPath $OutputCsvPath -NoTypeInformation -Encoding UTF8
        Write-Host "Matches exported to: $OutputCsvPath"

        # The by-hash summary sits next to the main CSV with a _by_hash suffix
        $SumDir  = Split-Path -Path $OutputCsvPath -Parent
        $SumName = [System.IO.Path]::GetFileNameWithoutExtension($OutputCsvPath) + '_by_hash.csv'
        $SummaryCsvPath = if ($SumDir) { Join-Path -Path $SumDir -ChildPath $SumName } else { $SumName }
        $ByHash | Export-Csv -LiteralPath $SummaryCsvPath -NoTypeInformation -Encoding UTF8
        Write-Host "Per-hash summary exported to: $SummaryCsvPath"
    }

    Write-Host "`nHashes found:"
    $ByHash | Format-Table MatchedHash, Algorithm, HitCount, Hosts -AutoSize | Out-Host

    # Return the raw match records to the pipeline
    $AllMatches
}
#endregion
