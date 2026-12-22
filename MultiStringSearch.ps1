<#
==============================================================================
SCRIPT:       MultiStringSearch.ps1
PURPOSE:      Fast, multi-threaded, findstr-style string search across a tree.
DESCRIPTION:  Enumerates files under a target folder and searches each for a
              case-insensitive literal string or regex. Text files are read
              line by line (UTF-8 with BOM detection). Binary files are scanned
              in 1 MB overlapping chunks as ISO-8859-1 (raw ASCII) and UTF-16LE
              at both byte alignments, so wide strings are found.
INPUT:        Read-Host prompts:
                - Search string    (case-insensitive, required)
                - Folder to scan   (default C:\IR\KAPES)
                - CSV output path  (default C:\IR\findstr_matches_<term>.csv,
                                    'none' = emit objects to the pipeline)
              Behavior switches are set in the VARIABLE BLOCK.
OUTPUT:       CSV (FullName, MatchType, Location, LineOrByte, MatchedText).
              Location is a line number (text) or hex byte offset (binary).
NOTES:        Read-only. Files opened with shared access. Reparse points are
              skipped by default. Console [MATCH] output is capped by
              $MaxConsoleHits; all matches are still exported.
==============================================================================
#>

# ==============================================================================
# VARIABLE BLOCK
# Configure default directories, matching behavior, binary handling, and thread
# count, then prompt for the search string and path overrides via Read-Host.
# ==============================================================================
#region VARIABLE BLOCK
$DefaultSearchRoot = "C:\IR\KAPES"
$DefaultOutputDir  = "C:\IR"

$FileFilter          = "*"      # File wildcard filter (e.g., "*", "*.csv", "*.txt")
$UseRegex            = $false   # $false = literal substring (/c:); $true = regex (/r)
$SkipBinaryFiles     = $false   # $true = skip binary files (/p); $false = scan ASCII + UTF-16LE in binaries
$MaxHitsPerFile      = 0        # 0 = all hits per file; set to 1 for filename-level discovery (/m)
$MaxConsoleHits      = 200      # Cap live console [MATCH] lines to prevent terminal scroll lag (0 = unlimited)
$ContextSnippetChars = 240      # Maximum snippet length saved per match for readable console/CSV rows
$MaxThreads          = [Environment]::ProcessorCount
$SkipReparsePoints   = $true    # Skip NTFS junctions/symlinks to prevent recursion loops
$MaxFileSizeMB       = 0        # 0 = no limit; set > 0 to skip files larger than N MB

# Prompt for the search string (required)
$SearchString = [string](Read-Host "Enter search string (case-insensitive)")
if ([string]::IsNullOrEmpty($SearchString)) {
    throw "Search string cannot be empty."
}

# Sanitize search term for use in the default CSV filename
$SafeSearchTerm = (($SearchString.Split([System.IO.Path]::GetInvalidFileNameChars()) -join '_') -replace '\s+', '_' -replace '_+', '_').Trim('_', '.')
if ($SafeSearchTerm.Length -gt 60) {
    $SafeSearchTerm = $SafeSearchTerm.Substring(0, 60).TrimEnd('_', '.')
}
if ([string]::IsNullOrWhiteSpace($SafeSearchTerm)) {
    $SafeSearchTerm = "query"
}
$DefaultOutputCsvPath = [System.IO.Path]::Combine($DefaultOutputDir, ("findstr_matches_{0}.csv" -f $SafeSearchTerm))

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
# SECTION 1: INPUT, REGEX, AND MOUNT VALIDATION
# Validate regex syntax if enabled and confirm the target volume or share is
# mounted and reachable before enumerating files.
# ==============================================================================
#region SECTION 1: INPUT, REGEX, AND MOUNT VALIDATION
# Fail early on a bad regex rather than inside every worker
if ($UseRegex) {
    try {
        [void][regex]::new($SearchString, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    }
    catch {
        throw "Invalid regular expression '$SearchString': $($_.Exception.Message)"
    }
}

# Confirm the drive/share root is reachable before enumerating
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
#endregion SECTION 1: INPUT, REGEX, AND MOUNT VALIDATION

# ==============================================================================
# SECTION 2: RECURSIVE FILE ENUMERATION
# Walk subdirectories iteratively (/s equivalent), apply FileFilter and size
# limits, include hidden/system files, and populate the work queue.
# ==============================================================================
#region SECTION 2: RECURSIVE FILE ENUMERATION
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

    # Queue files matching the filter (apply optional size cap)
    try {
        foreach ($File in $DirInfo.GetFiles($FileFilter)) {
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
    Write-Host "No matching files found to search."
    return
}
#endregion SECTION 2: RECURSIVE FILE ENUMERATION

# ==============================================================================
# SECTION 3: MULTI-THREADED STRING SEARCH AND PROGRESS BAR
# Run persistent workers in a RunspacePool. Text files are searched line-by-line
# with BOM detection; binary files are scanned in 1 MB sliding chunks across
# ISO-8859-1 (raw ASCII) and UTF-16LE (even and odd byte alignments).
# ==============================================================================
#region SECTION 3: MULTI-THREADED STRING SEARCH AND PROGRESS BAR

#region Worker script
$WorkerScript = {
    param(
        [int]$WorkerId,
        [System.Collections.Concurrent.ConcurrentQueue[string]]$FileQueue,
        [string]$SearchString,
        [bool]$UseRegex,
        [bool]$SkipBinaryFiles,
        [int]$MaxHitsPerFile,
        [int]$ContextSnippetChars,
        [System.Collections.Concurrent.ConcurrentQueue[object]]$MatchQueue,
        [System.Collections.Concurrent.ConcurrentDictionary[int, int]]$WorkerProgress,
        [System.Collections.Concurrent.ConcurrentDictionary[int, int]]$WorkerErrors
    )

    #region Worker setup and helper functions
    # Matches control characters so snippets stay single-line and printable
    $ControlCharRegex = [regex]::new('[\x00-\x1F\x7F]+', [System.Text.RegularExpressions.RegexOptions]::Compiled)
    $CompiledRegex = $null
    if ($UseRegex) {
        [System.Text.RegularExpressions.RegexOptions]$RegexOpts = `
            [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor `
            [System.Text.RegularExpressions.RegexOptions]::Compiled
        $CompiledRegex = [regex]::new($SearchString, $RegexOpts)
    }

    # Return a readable window of text around a match, with control chars replaced
    function Format-Snippet {
        param(
            [string]$Source,
            [int]$Index,
            [int]$Length,
            [int]$MaxChars
        )
        $HalfWindow = [Math]::Max(20, [int](($MaxChars - $Length) / 2))
        $StartPos   = [Math]::Max(0, $Index - $HalfWindow)
        $SliceLen   = [Math]::Min($Source.Length - $StartPos, $Length + ($HalfWindow * 2))
        $Slice      = $Source.Substring($StartPos, $SliceLen)
        return $ControlCharRegex.Replace($Slice, ' ').Trim()
    }

    # Search one decoded view of a binary chunk; returns the updated per-file hit count
    function Search-BinaryView {
        param(
            [string]$ViewText,
            [string]$EncodingLabel,
            [int]$ViewByteStart,
            [int]$BytesPerChar,
            [int]$CarryBytes,
            [int64]$BufferBaseOffset,
            [string]$FullFilePath,
            [int]$CurrentHits
        )

        if ([string]::IsNullOrEmpty($ViewText)) {
            return $CurrentHits
        }

        if ($UseRegex) {
            $RegMatch = $CompiledRegex.Match($ViewText)
            while ($RegMatch.Success) {
                if ($MaxHitsPerFile -gt 0 -and $CurrentHits -ge $MaxHitsPerFile) {
                    return $CurrentHits
                }

                $MatchLen = [Math]::Max(1, $RegMatch.Length)
                $EndByteInBuffer = $ViewByteStart + (($RegMatch.Index + $RegMatch.Length) * $BytesPerChar)

                # Skip matches wholly inside the carried-over overlap (already reported in the prior chunk)
                if ($CarryBytes -eq 0 -or $EndByteInBuffer -gt $CarryBytes) {
                    $AbsOffset = $BufferBaseOffset + $ViewByteStart + ([int64]$RegMatch.Index * $BytesPerChar)
                    $Snippet   = Format-Snippet -Source $ViewText -Index $RegMatch.Index -Length $MatchLen -MaxChars $ContextSnippetChars

                    $MatchQueue.Enqueue([pscustomobject]@{
                        FullName    = $FullFilePath
                        MatchType   = $EncodingLabel
                        Location    = ("Offset 0x{0:X}" -f $AbsOffset)
                        LineOrByte  = $AbsOffset
                        MatchedText = $Snippet
                    })
                    $CurrentHits++
                }

                $NextPos = $RegMatch.Index + $MatchLen
                if ($NextPos -ge $ViewText.Length) { break }
                $RegMatch = $CompiledRegex.Match($ViewText, $NextPos)
            }
        }
        else {
            $SearchPos = 0
            $PatLen    = $SearchString.Length
            while ($SearchPos -lt $ViewText.Length) {
                if ($MaxHitsPerFile -gt 0 -and $CurrentHits -ge $MaxHitsPerFile) {
                    return $CurrentHits
                }

                $HitIdx = $ViewText.IndexOf($SearchString, $SearchPos, [System.StringComparison]::OrdinalIgnoreCase)
                if ($HitIdx -lt 0) { break }

                # Skip matches wholly inside the carried-over overlap (already reported in the prior chunk)
                $EndByteInBuffer = $ViewByteStart + (($HitIdx + $PatLen) * $BytesPerChar)
                if ($CarryBytes -eq 0 -or $EndByteInBuffer -gt $CarryBytes) {
                    $AbsOffset = $BufferBaseOffset + $ViewByteStart + ([int64]$HitIdx * $BytesPerChar)
                    $Snippet   = Format-Snippet -Source $ViewText -Index $HitIdx -Length $PatLen -MaxChars $ContextSnippetChars

                    $MatchQueue.Enqueue([pscustomobject]@{
                        FullName    = $FullFilePath
                        MatchType   = $EncodingLabel
                        Location    = ("Offset 0x{0:X}" -f $AbsOffset)
                        LineOrByte  = $AbsOffset
                        MatchedText = $Snippet
                    })
                    $CurrentHits++
                }

                $SearchPos = $HitIdx + $PatLen
            }
        }

        return $CurrentHits
    }
    #endregion Worker setup and helper functions

    #region Buffers and file loop
    # 1 MB chunks; overlap keeps matches that straddle a chunk boundary (kept even-sized for UTF-16)
    $ChunkSize    = 1048576
    $OverlapBytes = [Math]::Min(65536, [Math]::Max(512, ($SearchString.Length * 4)))
    if (($OverlapBytes % 2) -ne 0) { $OverlapBytes++ }

    $ProbeBuffer = [byte[]]::new(4096)
    $ChunkBuffer = [byte[]]::new($ChunkSize)
    $Latin1      = [System.Text.Encoding]::GetEncoding(28591)
    $Utf16LE     = [System.Text.Encoding]::Unicode

    [System.IO.FileShare]$ShareMode = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
    $LocalProcessed = 0
    $LocalErrors    = 0
    [string]$FilePath = $null

    # Drain the shared queue until empty
    while ($FileQueue.TryDequeue([ref]$FilePath)) {
        $Stream = $null
        $Reader = $null
        $FileHitCount = 0

        try {
            $Stream = [System.IO.FileStream]::new(
                $FilePath,
                [System.IO.FileMode]::Open,
                [System.IO.FileAccess]::Read,
                $ShareMode,
                65536,
                [System.IO.FileOptions]::SequentialScan
            )

            if ($Stream.Length -gt 0) {
                # Probe the first 4 KB to classify the file as text or binary
                $ProbeRead = $Stream.Read($ProbeBuffer, 0, 4096)

                $HasUtf16Bom = ($ProbeRead -ge 2) -and (
                    ($ProbeBuffer[0] -eq 0xFF -and $ProbeBuffer[1] -eq 0xFE) -or
                    ($ProbeBuffer[0] -eq 0xFE -and $ProbeBuffer[1] -eq 0xFF)
                )
                $HasUtf32Bom = ($ProbeRead -ge 4) -and (
                    ($ProbeBuffer[0] -eq 0xFF -and $ProbeBuffer[1] -eq 0xFE -and $ProbeBuffer[2] -eq 0x00 -and $ProbeBuffer[3] -eq 0x00) -or
                    ($ProbeBuffer[0] -eq 0x00 -and $ProbeBuffer[1] -eq 0x00 -and $ProbeBuffer[2] -eq 0xFE -and $ProbeBuffer[3] -eq 0xFF)
                )

                # Null bytes without a BOM = binary; huge files with no line breaks are also scanned as binary
                $HasNullByte = (-not $HasUtf16Bom) -and (-not $HasUtf32Bom) -and ([Array]::IndexOf($ProbeBuffer, [byte]0, 0, $ProbeRead) -ge 0)
                $GiantSingleLine = ($Stream.Length -gt 4MB) -and
                    ([Array]::IndexOf($ProbeBuffer, [byte]10, 0, $ProbeRead) -lt 0) -and
                    ([Array]::IndexOf($ProbeBuffer, [byte]13, 0, $ProbeRead) -lt 0)

                if (-not $HasNullByte -and -not $GiantSingleLine) {
                    #region Text file: line-by-line search
                    $Stream.Position = 0
                    $Reader = [System.IO.StreamReader]::new($Stream, [System.Text.Encoding]::UTF8, $true, 65536, $true)
                    [int64]$LineNumber = 0

                    while ($null -ne ($Line = $Reader.ReadLine())) {
                        $LineNumber++
                        if ($Line.Length -eq 0) { continue }

                        if ($UseRegex) {
                            $RegMatch = $CompiledRegex.Match($Line)
                            if ($RegMatch.Success) {
                                $Snippet = Format-Snippet -Source $Line -Index $RegMatch.Index -Length ([Math]::Max(1, $RegMatch.Length)) -MaxChars $ContextSnippetChars
                                $MatchQueue.Enqueue([pscustomobject]@{
                                    FullName    = $FilePath
                                    MatchType   = 'Text'
                                    Location    = ("Line {0}" -f $LineNumber)
                                    LineOrByte  = $LineNumber
                                    MatchedText = $Snippet
                                })
                                $FileHitCount++
                                if ($MaxHitsPerFile -gt 0 -and $FileHitCount -ge $MaxHitsPerFile) { break }
                            }
                        }
                        else {
                            $HitIdx = $Line.IndexOf($SearchString, [System.StringComparison]::OrdinalIgnoreCase)
                            if ($HitIdx -ge 0) {
                                $Snippet = Format-Snippet -Source $Line -Index $HitIdx -Length $SearchString.Length -MaxChars $ContextSnippetChars
                                $MatchQueue.Enqueue([pscustomobject]@{
                                    FullName    = $FilePath
                                    MatchType   = 'Text'
                                    Location    = ("Line {0}" -f $LineNumber)
                                    LineOrByte  = $LineNumber
                                    MatchedText = $Snippet
                                })
                                $FileHitCount++
                                if ($MaxHitsPerFile -gt 0 -and $FileHitCount -ge $MaxHitsPerFile) { break }
                            }
                        }
                    }
                    #endregion Text file: line-by-line search
                }
                elseif (-not $SkipBinaryFiles) {
                    #region Binary file: chunked ASCII and UTF-16LE search
                    $Stream.Position = 0
                    $CarryBytes = 0

                    while ($true) {
                        if ($MaxHitsPerFile -gt 0 -and $FileHitCount -ge $MaxHitsPerFile) { break }

                        # Fill the buffer after any carried-over overlap bytes
                        $ReadTarget = $ChunkSize - $CarryBytes
                        $BytesRead  = 0
                        while ($BytesRead -lt $ReadTarget) {
                            $ReadNow = $Stream.Read($ChunkBuffer, $CarryBytes + $BytesRead, $ReadTarget - $BytesRead)
                            if ($ReadNow -le 0) { break }
                            $BytesRead += $ReadNow
                        }

                        if ($BytesRead -le 0) { break }

                        $TotalValid       = $CarryBytes + $BytesRead
                        $BufferBaseOffset = $Stream.Position - $TotalValid

                        # View 1: raw ASCII / single-byte strings
                        $LatinText    = $Latin1.GetString($ChunkBuffer, 0, $TotalValid)
                        $FileHitCount = Search-BinaryView -ViewText $LatinText -EncodingLabel 'Binary-ASCII' `
                            -ViewByteStart 0 -BytesPerChar 1 -CarryBytes $CarryBytes `
                            -BufferBaseOffset $BufferBaseOffset -FullFilePath $FilePath -CurrentHits $FileHitCount

                        # View 2: UTF-16LE at even byte alignment
                        $EvenLen = $TotalValid - ($TotalValid % 2)
                        if ($EvenLen -ge 2) {
                            $Utf16Even    = $Utf16LE.GetString($ChunkBuffer, 0, $EvenLen)
                            $FileHitCount = Search-BinaryView -ViewText $Utf16Even -EncodingLabel 'Binary-UTF16LE' `
                                -ViewByteStart 0 -BytesPerChar 2 -CarryBytes $CarryBytes `
                                -BufferBaseOffset $BufferBaseOffset -FullFilePath $FilePath -CurrentHits $FileHitCount
                        }

                        # View 3: UTF-16LE at odd byte alignment (starts one byte in)
                        if ($TotalValid -ge 3) {
                            $OddRaw = $TotalValid - 1
                            $OddLen = $OddRaw - ($OddRaw % 2)
                            if ($OddLen -ge 2) {
                                $Utf16Odd     = $Utf16LE.GetString($ChunkBuffer, 1, $OddLen)
                                $FileHitCount = Search-BinaryView -ViewText $Utf16Odd -EncodingLabel 'Binary-UTF16LE' `
                                    -ViewByteStart 1 -BytesPerChar 2 -CarryBytes $CarryBytes `
                                    -BufferBaseOffset $BufferBaseOffset -FullFilePath $FilePath -CurrentHits $FileHitCount
                            }
                        }

                        # A short read means end of file
                        if ($BytesRead -lt $ReadTarget) {
                            break
                        }

                        # Move the tail of this chunk to the front as overlap for the next read
                        [System.Buffer]::BlockCopy($ChunkBuffer, $TotalValid - $OverlapBytes, $ChunkBuffer, 0, $OverlapBytes)
                        $CarryBytes = $OverlapBytes
                    }
                    #endregion Binary file: chunked ASCII and UTF-16LE search
                }
            }
        }
        catch {
            # Locked/denied/vanished file: count it and continue
            $LocalErrors++
            $WorkerErrors[$WorkerId] = $LocalErrors
        }
        finally {
            if ($null -ne $Reader) {
                $Reader.Dispose()
            }
            if ($null -ne $Stream) {
                $Stream.Dispose()
            }
            $LocalProcessed++
            $WorkerProgress[$WorkerId] = $LocalProcessed
        }
    }
    #endregion Buffers and file loop
}
#endregion Worker script

#region Runspace pool setup
$WorkerCount    = [Math]::Max(1, [Math]::Min($MaxThreads, $TotalFiles))
$MatchQueue     = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
$WorkerProgress = [System.Collections.Concurrent.ConcurrentDictionary[int, int]]::new()
$WorkerErrors   = [System.Collections.Concurrent.ConcurrentDictionary[int, int]]::new()
$AllMatches     = [System.Collections.Generic.List[object]]::new()
$MatchedFiles   = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$Workers        = [System.Collections.Generic.List[object]]::new()
$ConsolePrinted = 0
$CapNoticeShown = $false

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
            AddArgument($SearchString).
            AddArgument($UseRegex).
            AddArgument($SkipBinaryFiles).
            AddArgument($MaxHitsPerFile).
            AddArgument($ContextSnippetChars).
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
        # Print matches as workers report them (capped to avoid console lag)
        while ($MatchQueue.TryDequeue([ref]$QueuedMatch)) {
            $AllMatches.Add($QueuedMatch)
            [void]$MatchedFiles.Add($QueuedMatch.FullName)

            if ($MaxConsoleHits -le 0 -or $ConsolePrinted -lt $MaxConsoleHits) {
                Write-Host ("[MATCH] {0} ({1}) -> {2}" -f $QueuedMatch.FullName, $QueuedMatch.Location, $QueuedMatch.MatchedText) -ForegroundColor Yellow
                $ConsolePrinted++
            }
            elseif (-not $CapNoticeShown) {
                Write-Host ("[INFO] Console display capped at {0} hits; continuing to record all matches..." -f $MaxConsoleHits) -ForegroundColor Cyan
                $CapNoticeShown = $true
            }
        }

        # Aggregate per-worker counters
        $ProcessedCount = 0
        foreach ($Count in $WorkerProgress.Values) { $ProcessedCount += $Count }

        $FileErrorCount = 0
        foreach ($Err in $WorkerErrors.Values) { $FileErrorCount += $Err }

        $Percent    = [Math]::Min(100, [int](($ProcessedCount / $TotalFiles) * 100))
        $ElapsedSec = [Math]::Max(0.1, $Stopwatch.Elapsed.TotalSeconds)
        $Rate       = [int]($ProcessedCount / $ElapsedSec)

        Write-Progress -Id 1 -Activity ("Searching Files for '{0}' ({1} Threads)" -f $SearchString, $WorkerCount) `
            -Status ("{0:N0} / {1:N0} ({2}%) | {3:N0} files/sec | Hits: {4:N0} in {5:N0} files | Unreadable: {6:N0}" -f `
                $ProcessedCount, $TotalFiles, $Percent, $Rate, $AllMatches.Count, $MatchedFiles.Count, $FileErrorCount) `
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
        [void]$MatchedFiles.Add($QueuedMatch.FullName)

        if ($MaxConsoleHits -le 0 -or $ConsolePrinted -lt $MaxConsoleHits) {
            Write-Host ("[MATCH] {0} ({1}) -> {2}" -f $QueuedMatch.FullName, $QueuedMatch.Location, $QueuedMatch.MatchedText) -ForegroundColor Yellow
            $ConsolePrinted++
        }
        elseif (-not $CapNoticeShown) {
            Write-Host ("[INFO] Console display capped at {0} hits; continuing to record all matches..." -f $MaxConsoleHits) -ForegroundColor Cyan
            $CapNoticeShown = $true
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
    Write-Progress -Id 1 -Activity "Searching Files" -Completed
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
#endregion SECTION 3: MULTI-THREADED STRING SEARCH AND PROGRESS BAR

# ==============================================================================
# SECTION 4: SUMMARY AND RESULTS EXPORT
# Sum worker-reported processed and error counts, export full match results to
# CSV when configured, or return objects directly if CSV output was disabled.
# ==============================================================================
#region SECTION 4: SUMMARY AND RESULTS EXPORT
$Stopwatch.Stop()

$FinalProcessed = 0
foreach ($Count in $WorkerProgress.Values) { $FinalProcessed += $Count }

$FinalErrors = 0
foreach ($Err in $WorkerErrors.Values) { $FinalErrors += $Err }

Write-Host ("Search finished in {0:hh\:mm\:ss}. Files processed: {1:N0} | Total hits: {2:N0} across {3:N0} file(s) | Unreadable files: {4:N0}" -f `
    $Stopwatch.Elapsed, $FinalProcessed, $AllMatches.Count, $MatchedFiles.Count, $FinalErrors)

if ($OutputCsvPath -and $AllMatches.Count -gt 0) {
    $AllMatches | Export-Csv -LiteralPath $OutputCsvPath -NoTypeInformation -Encoding UTF8
    Write-Host "Matches exported to: $OutputCsvPath"
}
elseif (-not $OutputCsvPath -and $AllMatches.Count -gt 0) {
    # CSV disabled: emit objects to the pipeline
    $AllMatches
}
#endregion SECTION 4: SUMMARY AND RESULTS EXPORT
