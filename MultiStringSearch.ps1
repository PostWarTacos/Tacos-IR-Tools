<#
==============================================================================
MultiStringSearch.ps1
==============================================================================
.SYNOPSIS
    Multi-threaded, findstr-style string search across files, including
    binaries.

.DESCRIPTION
    Prompts for a search string (literal or regex, case-insensitive) and
    options, enumerates files under the input folder, and searches them with
    a pool of worker runspaces.
      - Text files: read line by line (UTF-8 with BOM detection); each hit
        records the line number and a context snippet.
      - Binary files (null bytes in the first 4 KB, or a giant single-line
        file): scanned in 1 MB chunks with an overlap so matches on chunk
        boundaries are not lost. Each chunk is searched as ISO-8859-1
        (ASCII) and as UTF-16LE at both byte alignments. Each hit records the
        byte offset.
      - UTF-16/UTF-32 files with a BOM are treated as text.
    Results are written to findstr_matches_<sanitized string>.csv or returned
    to the pipeline.

.NOTES
    Input : folder to search (default "$env:USERPROFILE\_IR\KAPES")
    Output: findstr_matches_*.csv (default "$env:USERPROFILE\_IR\out"; 'none' = console only)
    Admin : not required (unreadable files are counted, not fatal)
    Safety: read-only; files are opened with FileAccess.Read and shared access
    Limit : a binary hit is reported once per encoding view it appears in
#>

#region VARIABLE BLOCK
# ==============================================================================
# VARIABLE BLOCK
# Configure default directories, matching behavior, binary handling, and thread
# count, then prompt for the search string and path overrides via Read-Host.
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

$SearchString = [string](Read-Host "Enter search string (case-insensitive)")
if ([string]::IsNullOrEmpty($SearchString)) { throw "Search string cannot be empty." }

$SearchRoot          = Read-Default 'INPUT folder to search recursively'                                   $DefaultInputDir
$OutDir              = Read-Default "OUTPUT folder for the results CSV ('none' = print to console only)"   $DefaultOutDir
$FileFilter          = Read-Default 'Include filter: only search files matching this wildcard (* = all, *.csv = CSVs only)' '*'
$SkipExtensions      = @((Read-Default 'Exclude extensions, comma-separated, e.g. .dll,.exe (blank = exclude none)' '') -split ',' |
                         ForEach-Object { $_.Trim() } | Where-Object { $_ })
$UseRegex            = Read-Default 'Treat the search string as a regex? (true = regex, false = literal text)' $false
$SkipBinaryFiles     = Read-Default 'Skip binary files? (false = also scan binaries for ASCII and UTF-16 strings)' $false
$MaxHitsPerFile      = Read-Default 'Max hits recorded per file (0 = all, 1 = just list which files match)' 0
$MaxConsoleHits      = Read-Default 'Max matches printed to console (0 = unlimited; CSV still gets all)'  200
$ContextSnippetChars = Read-Default 'Snippet length: characters of context saved around each match'        240
$MaxThreads          = Read-Default 'Worker threads (default = CPU core count)'                             ([Environment]::ProcessorCount)
$SkipReparsePoints   = Read-Default 'Skip junctions/symlinks (reparse points) to avoid loops? (true recommended)' $true
$MaxFileSizeMB       = Read-Default 'Skip files larger than N MB (0 = no limit)'                            0

# Turn the search string into a safe, length-limited string for the output filename
$SafeSearchTerm = (($SearchString.Split([System.IO.Path]::GetInvalidFileNameChars()) -join '_') -replace '\s+', '_' -replace '_+', '_').Trim('_', '.')
if ($SafeSearchTerm.Length -gt 60) { $SafeSearchTerm = $SafeSearchTerm.Substring(0, 60).TrimEnd('_', '.') }
if ([string]::IsNullOrWhiteSpace($SafeSearchTerm)) { $SafeSearchTerm = 'query' }

# An empty path means "no CSV"; later sections test for that
$OutputCsvPath = if ($OutDir -ieq 'none') { '' } else { Join-Path $OutDir "findstr_matches_$SafeSearchTerm.csv" }
#endregion

#region SECTION 1: INPUT, REGEX, AND MOUNT VALIDATION
# ==============================================================================
# SECTION 1: INPUT, REGEX, AND MOUNT VALIDATION
# Validate regex syntax if enabled and confirm the target volume or share is
# mounted and reachable before enumerating files.
# ==============================================================================
if ($UseRegex) {
    # Compile once here so a bad pattern fails before any worker starts
    try {
        [void][regex]::new($SearchString, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    }
    catch {
        throw "Invalid regular expression '$SearchString': $($_.Exception.Message)"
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

# Create the output folder only when a CSV will be written
if ($OutputCsvPath) {
    $OutputDir = Split-Path -Path $OutputCsvPath -Parent
    if ($OutputDir -and -not (Test-Path -LiteralPath $OutputDir -PathType Container)) {
        [void](New-Item -Path $OutputDir -ItemType Directory -Force)
    }
}
#endregion

#region SECTION 2: RECURSIVE FILE ENUMERATION
# ==============================================================================
# SECTION 2: RECURSIVE FILE ENUMERATION
# Walk subdirectories iteratively (/s equivalent), apply FileFilter, extension
# and size limits, include hidden/system files, and populate the work queue.
# ==============================================================================
$Stopwatch       = [System.Diagnostics.Stopwatch]::StartNew()
$FileQueue       = [System.Collections.Concurrent.ConcurrentQueue[string]]::new()
$DirStack        = [System.Collections.Generic.Stack[string]]::new()
$MaxBytes        = if ($MaxFileSizeMB -gt 0) { [int64]$MaxFileSizeMB * 1MB } else { [int64]0 }
$DirsScanned     = 0
$DirAccessErrors = 0
$SizeSkipped     = 0
$ExtSkipped      = 0

# Normalize excluded extensions to a case-insensitive set with a leading dot
$SkipExtSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($Ext in $SkipExtensions) {
    if ([string]::IsNullOrWhiteSpace($Ext)) { continue }
    $NormalizedExt = if ($Ext.StartsWith('.')) { $Ext } else { ".$Ext" }
    [void]$SkipExtSet.Add($NormalizedExt)
}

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
        foreach ($File in $DirInfo.GetFiles($FileFilter)) {
            if ($SkipExtSet.Count -gt 0 -and $SkipExtSet.Contains($File.Extension)) {
                $ExtSkipped++
                continue
            }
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
Write-Host ("Enumeration complete: {0:N0} files queued across {1:N0} directories under '{2}' (Directory errors: {3:N0}, Size skipped: {4:N0}, Extension skipped: {5:N0})." -f `
    $TotalFiles, $DirsScanned, $ResolvedRoot, $DirAccessErrors, $SizeSkipped, $ExtSkipped)

if ($TotalFiles -eq 0) {
    Write-Progress -Id 1 -Activity "Enumerating Directory Structure" -Completed
    Write-Host "No matching files found to search."
    return
}
#endregion

#region SECTION 3: MULTI-THREADED STRING SEARCH AND PROGRESS BAR
# ==============================================================================
# SECTION 3: MULTI-THREADED STRING SEARCH AND PROGRESS BAR
# Run persistent workers in a RunspacePool. Text files are searched line-by-line
# with BOM detection; binary files are scanned in 1 MB sliding chunks across
# ISO-8859-1 (raw ASCII) and UTF-16LE (even and odd byte alignments).
# ==============================================================================

#region Worker script
# Runs once per runspace; every shared object arrives as a parameter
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

    # Replaces control characters in snippets so CSV rows stay on one line
    $ControlCharRegex = [regex]::new('[\x00-\x1F\x7F]+', [System.Text.RegularExpressions.RegexOptions]::Compiled)
    $CompiledRegex = $null
    if ($UseRegex) {
        [System.Text.RegularExpressions.RegexOptions]$RegexOpts = `
            [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor `
            [System.Text.RegularExpressions.RegexOptions]::Compiled
        $CompiledRegex = [regex]::new($SearchString, $RegexOpts)
    }

    #region Worker helper functions
    # Return a window of text around a match with control characters blanked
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

    # Search one decoded view of a binary chunk and queue each hit with its file offset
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

                # Drop matches that end inside the carried-over bytes; the previous chunk already reported them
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

                $EndByteInBuffer = $ViewByteStart + (($HitIdx + $PatLen) * $BytesPerChar)
                # Same overlap rule as the regex branch above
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
    #endregion

    # 1 MB chunks; the overlap must be at least as long as the string in the widest encoding
    $ChunkSize    = 1048576
    $OverlapBytes = [Math]::Min(65536, [Math]::Max(512, ($SearchString.Length * 4)))
    # Keep the overlap even so UTF-16 alignment is preserved
    if (($OverlapBytes % 2) -ne 0) { $OverlapBytes++ }

    $ProbeBuffer = [byte[]]::new(4096)
    $ChunkBuffer = [byte[]]::new($ChunkSize)
    $Latin1      = [System.Text.Encoding]::GetEncoding(28591)
    $Utf16LE     = [System.Text.Encoding]::Unicode

    # Shared access so locked or in-use files can still be read
    [System.IO.FileShare]$ShareMode = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
    $LocalProcessed = 0
    $LocalErrors    = 0
    [string]$FilePath = $null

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
                # Probe the first 4 KB to decide text versus binary
                $ProbeRead = $Stream.Read($ProbeBuffer, 0, 4096)

                # A UTF-16 or UTF-32 BOM means text, even though the bytes contain nulls
                $HasUtf16Bom = ($ProbeRead -ge 2) -and (
                    ($ProbeBuffer[0] -eq 0xFF -and $ProbeBuffer[1] -eq 0xFE) -or
                    ($ProbeBuffer[0] -eq 0xFE -and $ProbeBuffer[1] -eq 0xFF)
                )
                $HasUtf32Bom = ($ProbeRead -ge 4) -and (
                    ($ProbeBuffer[0] -eq 0xFF -and $ProbeBuffer[1] -eq 0xFE -and $ProbeBuffer[2] -eq 0x00 -and $ProbeBuffer[3] -eq 0x00) -or
                    ($ProbeBuffer[0] -eq 0x00 -and $ProbeBuffer[1] -eq 0x00 -and $ProbeBuffer[2] -eq 0xFE -and $ProbeBuffer[3] -eq 0xFF)
                )

                # Any null byte without a BOM -> binary; a >4 MB file with no line breaks is also treated as binary
                $HasNullByte = (-not $HasUtf16Bom) -and (-not $HasUtf32Bom) -and ([Array]::IndexOf($ProbeBuffer, [byte]0, 0, $ProbeRead) -ge 0)
                $GiantSingleLine = ($Stream.Length -gt 4MB) -and
                    ([Array]::IndexOf($ProbeBuffer, [byte]10, 0, $ProbeRead) -lt 0) -and
                    ([Array]::IndexOf($ProbeBuffer, [byte]13, 0, $ProbeRead) -lt 0)

                if (-not $HasNullByte -and -not $GiantSingleLine) {
                    #region Text file: line-by-line search
                    $Stream.Position = 0
                    # detectEncodingFromByteOrderMarks = $true; leaveOpen = $true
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
                    #endregion
                }
                elseif (-not $SkipBinaryFiles) {
                    #region Binary file: chunked ASCII and UTF-16LE scan
                    $Stream.Position = 0
                    $CarryBytes = 0

                    while ($true) {
                        if ($MaxHitsPerFile -gt 0 -and $FileHitCount -ge $MaxHitsPerFile) { break }

                        # Fill the buffer after the carried-over bytes
                        $ReadTarget = $ChunkSize - $CarryBytes
                        $BytesRead  = 0
                        while ($BytesRead -lt $ReadTarget) {
                            $ReadNow = $Stream.Read($ChunkBuffer, $CarryBytes + $BytesRead, $ReadTarget - $BytesRead)
                            if ($ReadNow -le 0) { break }
                            $BytesRead += $ReadNow
                        }

                        if ($BytesRead -le 0) { break }

                        $TotalValid       = $CarryBytes + $BytesRead
                        # File offset of the first byte in the buffer
                        $BufferBaseOffset = $Stream.Position - $TotalValid

                        # View 1: raw bytes as ISO-8859-1 (finds ASCII strings)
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

                        # Copy the tail to the front so a match spanning two chunks is still found
                        [System.Buffer]::BlockCopy($ChunkBuffer, $TotalValid - $OverlapBytes, $ChunkBuffer, 0, $OverlapBytes)
                        $CarryBytes = $OverlapBytes
                    }
                    #endregion
                }
            }
        }
        catch {
            # Locked or access-denied file: count it and keep going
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
}
#endregion

#region Dispatch and monitor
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

    # Main thread: drain matches, update progress, and wait for all workers to finish
    $QueuedMatch = $null
    while ($true) {
        while ($MatchQueue.TryDequeue([ref]$QueuedMatch)) {
            $AllMatches.Add($QueuedMatch)
            [void]$MatchedFiles.Add($QueuedMatch.FullName)

            # Print to console until the cap is hit; the CSV still gets every match
            if ($MaxConsoleHits -le 0 -or $ConsolePrinted -lt $MaxConsoleHits) {
                Write-Host ("[MATCH] {0} ({1}) -> {2}" -f $QueuedMatch.FullName, $QueuedMatch.Location, $QueuedMatch.MatchedText) -ForegroundColor Yellow
                $ConsolePrinted++
            }
            elseif (-not $CapNoticeShown) {
                Write-Host ("[INFO] Console display capped at {0} hits; continuing to record all matches..." -f $MaxConsoleHits) -ForegroundColor Cyan
                $CapNoticeShown = $true
            }
        }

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

    # EndInvoke surfaces any terminating error from a worker
    foreach ($Worker in $Workers) {
        [void]$Worker.PowerShell.EndInvoke($Worker.AsyncResult)
    }
}
finally {
    # Always release runspaces, even on Ctrl+C or an error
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
#endregion
#endregion

#region SECTION 4: SUMMARY AND RESULTS EXPORT
# ==============================================================================
# SECTION 4: SUMMARY AND RESULTS EXPORT
# Sum worker-reported processed and error counts, export full match results to
# CSV when configured, or return objects directly if CSV output was disabled.
# ==============================================================================
$Stopwatch.Stop()

# Sum the per-worker counters into final totals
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
    # No CSV requested: return the objects so they can be piped or captured
    $AllMatches
}
#endregion
