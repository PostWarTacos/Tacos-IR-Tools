<#
==============================================================================
DefangDoc.ps1
==============================================================================
.SYNOPSIS
    Defang external IPv4 addresses, URLs, domains, and email addresses in a
    text or docx file.

.DESCRIPTION
    Reads a .txt, .md, .csv, .log, or .docx file and rewrites indicators so
    they are safe to paste into reports and tickets.
      - IPv4 addresses : "." becomes "[.]" (private, loopback, and link-local
                         ranges are left alone unless included)
      - URLs, domains  : "." becomes "[.]"; optionally http -> hxxp,
                         https -> hxxps, ftp -> fxp
      - Email addresses: domain "." becomes "[.]"; optionally "@" -> "[@]"
    IPv4 matches in the multicast/reserved range (224+) and matches that look
    like version strings (for example "v1.2.3.4", "build 10.0.1.5") are not
    defanged. They are written to a separate skipped file for review.

.NOTES
    Input : a .txt, .md, .csv, .log, or .docx file
    Output: <name>_defanged.txt (default "$env:USERPROFILE\_IR\out"), plus
            <name>_defanged.skipped.txt only if anything was skipped
    Admin : not required
    Limits: IPv4 only; the TLD list for bare domains is fixed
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
# Prompt for the input file, output folder, and defang options, then build the
# output paths.
# ==============================================================================
$Path           = Read-Default 'INPUT file (.txt, .md, .csv, .log, .docx)'                      $DefaultInputDir
$OutDir         = Read-Default 'OUTPUT folder for the defanged file'                            $DefaultOutDir
$DefangScheme   = Read-Default 'Defang URL schemes? (http -> hxxp, https -> hxxps, ftp -> fxp)' $false
$DefangAt       = Read-Default 'Defang email "@" as "[@]"?'                                     $false
$IncludePrivate = Read-Default 'Also defang private/loopback/link-local IPs?'                   $false

$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "File not found: $Path" }
$Path = (Resolve-Path -LiteralPath $Path).Path

[void](New-Item -Path $OutDir -ItemType Directory -Force)
$OutPath = Join-Path $OutDir ([IO.Path]::GetFileNameWithoutExtension($Path) + '_defanged.txt')
#endregion

#region SECTION 2: READ INPUT
# ==============================================================================
# SECTION 2: READ INPUT
# Load the file as text. A .docx is unzipped and its document.xml is reduced to
# plain text first.
# ==============================================================================
function Get-DocxText {
    param([string]$File)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($File)
    try {
        $entry = $zip.GetEntry('word/document.xml')
        $sr = New-Object System.IO.StreamReader($entry.Open())
        $xml = $sr.ReadToEnd(); $sr.Close()
    } finally { $zip.Dispose() }
    # Keep paragraph, cell, tab, and line breaks, then strip the remaining tags
    $xml = $xml -replace '</w:p>', "`n" -replace '</w:tc>', "`t" -replace '<w:tab/>', "`t" -replace '<w:br/>', "`n"
    $txt = [regex]::Replace($xml, '<[^>]+>', '')
    [System.Net.WebUtility]::HtmlDecode($txt)
}

$ext  = [IO.Path]::GetExtension($Path).ToLower()
$text = if ($ext -eq '.docx') { Get-DocxText $Path } else { Get-Content -LiteralPath $Path -Raw }
#endregion

#region SECTION 3: PATTERNS AND FILTERS
# ==============================================================================
# SECTION 3: PATTERNS AND FILTERS
# Define the TLD list and the URL, email, IPv4, and domain regexes, plus the
# checks for private, reserved, and version-string IPs.
# ==============================================================================
$Tlds = @(
 'com','net','org','co','io','info','biz','edu','gov','mil','int','us','uk','ca','au','de','fr','nl','ru','cn','jp',
 'in','br','it','es','se','no','fi','pl','ch','at','be','dk','cz','ua','tr','kr','hk','sg','tw','nz','za','mx','ar',
 'cl','ir','il','ae','sa','id','vn','th','my','ph','pk','eu','me','tv','cc','ws','xyz','top','site','online','club',
 'shop','store','app','dev','cloud','live','link','click','tech','pro','vip','icu','cyou','buzz','work','today',
 'world','space','fun','website','email','network','support','digital','services','solutions','agency','download'
) -join '|'

$ipOctet = '(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)'

$urlRe   = '\b(?:https?|ftp)://[^\s<>"'')\]\}]+'

$emailRe = '(?<![\w.%+\-])[a-z0-9][a-z0-9._%+\-]*@(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w\-]|\.[a-z0-9])'

$ipRe    = '(?<![\w.\-])' + $ipOctet + '(?:\.' + $ipOctet + '){3}(?![\w\-]|\.\w)(?::\d{1,5})?'

$domRe   = '(?<![\w@.\\/\-])(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:' + $Tlds + ')(?![\w\-]|\.[a-z0-9])(?::\d{1,5})?(?:/[^\s<>"'')\]\}]*)?'

$pattern = '(?i)(?<url>' + $urlRe + ')|(?<email>' + $emailRe + ')|(?<ip>' + $ipRe + ')|(?<dom>' + $domRe + ')'

# Text immediately before the IP that indicates a version string
$verCtxRe = '(?i)(?:\b(?:v|ver|version|versions|build|rev|release|rc|patch|sp|kb)[:=#.]{0,2}\s*[:=#]?\s*|[<>=~^]=?\s*)$'

# True for private, loopback, "this network", and link-local addresses
function Test-PrivateIp {
    param([string]$ip)
    $o = (($ip -split ':')[0] -split '\.') | ForEach-Object { [int]$_ }
    return ($o[0] -in 0,10,127) -or
           ($o[0] -eq 169 -and $o[1] -eq 254) -or
           ($o[0] -eq 172 -and $o[1] -ge 16 -and $o[1] -le 31) -or
           ($o[0] -eq 192 -and $o[1] -eq 168)
}

# True for multicast and reserved addresses (224 and above)
function Test-ReservedIp {
    param([string]$ip)
    return ([int](($ip -split '[.:]')[0])) -ge 224
}

# True when the 25 characters before the match look like a version label
function Test-VersionContext {
    param([string]$Text, [int]$Index)
    $start = [Math]::Max(0, $Index - 25)
    $pre   = $Text.Substring($start, $Index - $start)
    $pre   = ($pre -split "[`r`n]")[-1]
    return ($pre -match $verCtxRe)
}

$script:counts  = @{ url = 0; email = 0; dom = 0; ip = 0 }
$script:skipped = New-Object System.Collections.Generic.List[string]
#endregion

#region SECTION 4: DEFANG
# ==============================================================================
# SECTION 4: DEFANG
# Replace every match with its defanged form. Emails, IPs, and URLs/domains each
# get their own handling; skipped IPs are recorded for the skipped file.
# ==============================================================================
$evaluator = [System.Text.RegularExpressions.MatchEvaluator]{
    param($m)
    $v = $m.Value

    # Email: defang the domain dots, and the "@" if requested
    if ($m.Groups['email'].Success) {
        $script:counts.email++
        $at    = $v.LastIndexOf('@')
        $local = $v.Substring(0, $at)
        $dom   = $v.Substring($at + 1).Replace('.', '[.]')
        $sep   = if ($DefangAt) { '[@]' } else { '@' }
        return "$local$sep$dom"
    }

    # IPv4: leave private, reserved, and version-like matches alone
    if ($m.Groups['ip'].Success) {
        if (-not $IncludePrivate -and (Test-PrivateIp $v)) { return $v }
        if (Test-ReservedIp $v) {
            $script:skipped.Add("RESERVED`t$v")
            return $v
        }
        if (Test-VersionContext $text $m.Index) {
            $s   = [Math]::Max(0, $m.Index - 25)
            $ctx = ($text.Substring($s, $m.Index - $s) -replace '\s+', ' ')
            $script:skipped.Add("VERSION-CONTEXT`t$v`t...$ctx$v")
            return $v
        }
        $script:counts.ip++
        return $v.Replace('.', '[.]')
    }

    # URL or bare domain: keep trailing sentence punctuation out of the defang
    $trail = ''
    if ($v -match '[.,;:!?]+$') {
        $trail = $Matches[0]
        $v = $v.Substring(0, $v.Length - $trail.Length)
    }
    if ($m.Groups['url'].Success) {
        $script:counts.url++
        if ($DefangScheme) {
            $v = $v -replace '^https', 'hxxps' -replace '^http', 'hxxp' -replace '^ftp', 'fxp'
        }
    } else {
        $script:counts.dom++
    }
    return ($v.Replace('.', '[.]') + $trail)
}

$result = [regex]::Replace($text, $pattern, $evaluator)
#endregion

#region SECTION 5: EXPORT
# ==============================================================================
# SECTION 5: EXPORT
# Write the defanged text, write the skipped file only when something was
# skipped, and print the totals.
# ==============================================================================
Set-Content -LiteralPath $OutPath -Value $result -Encoding UTF8

if ($script:skipped.Count) {
    $skipPath = [IO.Path]::ChangeExtension($OutPath, '.skipped.txt')
    Set-Content -LiteralPath $skipPath -Value $script:skipped -Encoding UTF8
    Write-Host "Skipped IP-like strings: $($script:skipped.Count) -> $skipPath"
}

Write-Host ("URLs: {0}  Emails: {1}  Domains: {2}  IPs: {3}" -f $script:counts.url, $script:counts.email, $script:counts.dom, $script:counts.ip)
Write-Host "Output: $OutPath"
#endregion
