<#
.SYNOPSIS
  Defang external IPv4 addresses, URLs, domains (including *. wildcards), and email addresses in a single text/docx file.
  Prompts for anything not supplied as a parameter.
.PARAMETER Path            Single input file (.txt, .md, .csv, .log, .docx). No default.
.PARAMETER OutDir          Output folder (default: $env:USERPROFILE\_IR\out).
.PARAMETER DefangScheme    http -> hxxp, https -> hxxps, ftp -> fxp.
.PARAMETER DefangAt        Email '@' -> '[@]'.
.PARAMETER IncludePrivate  Also defang private/loopback/link-local IPs.
.PARAMETER Quiet           Suppress the per-match console listing.
#>
[CmdletBinding()]
param(
    [string]$Path,
    [string]$OutDir,
    [switch]$DefangScheme,
    [switch]$DefangAt,
    [switch]$IncludePrivate,
    [switch]$Quiet
)

$ErrorActionPreference = 'Stop'

# ---------- Prompts (only for values not passed as parameters) ----------
function Read-YesNo([string]$Prompt) {
    $a = Read-Host "$Prompt [False]"
    return ($a -match '^(y|yes|true|1)$')
}

if (-not $PSBoundParameters.ContainsKey('Path')) {
    while ($true) {
        $Path = (Read-Host 'INPUT full path to file (.txt, .md, .csv, .log, .docx)').Trim().Trim('"', "'")
        if ($Path -and (Test-Path -LiteralPath $Path -PathType Leaf)) { break }
        Write-Warning 'Not an existing single file (folders and wildcards are rejected). Try again.'
    }
}
if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
    throw "Input must be a single existing file (not a folder or wildcard): $Path"
}
$Path = (Resolve-Path -LiteralPath $Path).Path

if (-not $PSBoundParameters.ContainsKey('OutDir')) {
    $defOut = Join-Path $env:USERPROFILE '_IR\out'
    $o = Read-Host "OUTPUT folder for the defanged file [$defOut]"
    $OutDir = if ([string]::IsNullOrWhiteSpace($o)) { $defOut } else { $o.Trim().Trim('"', "'") }
}
if (-not (Test-Path -LiteralPath $OutDir -PathType Container)) {
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}

if (-not $PSBoundParameters.ContainsKey('DefangScheme')) {
    $DefangScheme = [switch](Read-YesNo 'Defang URL schemes? (http -> hxxp, https -> hxxps, ftp -> fxp)')
}
if (-not $PSBoundParameters.ContainsKey('DefangAt')) {
    $DefangAt = [switch](Read-YesNo 'Defang email "@" as "[@]"?')
}
if (-not $PSBoundParameters.ContainsKey('IncludePrivate')) {
    $IncludePrivate = [switch](Read-YesNo 'Also defang private/loopback/link-local IPs?')
}

# ---------- Read input ----------
function Get-DocxText([string]$File) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($File)
    try {
        $entry = $zip.GetEntry('word/document.xml')
        $sr = New-Object System.IO.StreamReader($entry.Open())
        $xml = $sr.ReadToEnd(); $sr.Close()
    } finally { $zip.Dispose() }
    $xml = $xml -replace '</w:p>', "`n" -replace '</w:tc>', "`t" -replace '<w:tab/>', "`t" -replace '<w:br/>', "`n"
    $txt = [regex]::Replace($xml, '<[^>]+>', '')
    [System.Net.WebUtility]::HtmlDecode($txt)
}

$ext  = [IO.Path]::GetExtension($Path).ToLower()
$text = if ($ext -eq '.docx') { Get-DocxText $Path } else { Get-Content -LiteralPath $Path -Raw }

# ---------- Patterns ----------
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

# Optional leading "*." wildcard, then labels, then TLD
$domRe   = '(?<![\w@.\\/\-])(?:\*\.)?(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:' + $Tlds + ')(?![\w\-]|\.[a-z0-9])(?::\d{1,5})?(?:/[^\s<>"'')\]\}]*)?'

$pattern = '(?i)(?<url>' + $urlRe + ')|(?<email>' + $emailRe + ')|(?<ip>' + $ipRe + ')|(?<dom>' + $domRe + ')'

# Text immediately before an IP that indicates a version string
$verCtxRe = '(?i)(?:\b(?:v|ver|version|versions|build|rev|release|rc|patch|sp|kb)[:=#.]{0,2}\s*[:=#]?\s*|[<>=~^]=?\s*)$'

# ---------- Helpers ----------
function Test-PrivateIp([string]$ip) {
    $o = (($ip -split ':')[0] -split '\.') | ForEach-Object { [int]$_ }
    return ($o[0] -in 0,10,127) -or
           ($o[0] -eq 169 -and $o[1] -eq 254) -or
           ($o[0] -eq 172 -and $o[1] -ge 16 -and $o[1] -le 31) -or
           ($o[0] -eq 192 -and $o[1] -eq 168)
}

function Test-ReservedIp([string]$ip) {
    return ([int](($ip -split '[.:]')[0])) -ge 224
}

function Test-VersionContext([string]$Text, [int]$Index) {
    $start = [Math]::Max(0, $Index - 25)
    $pre   = $Text.Substring($start, $Index - $start)
    $pre   = ($pre -split "[`r`n]")[-1]
    return ($pre -match $verCtxRe)
}

$script:found = @{}
foreach ($c in 'url', 'email', 'dom', 'ip') {
    $script:found[$c] = New-Object System.Collections.Generic.List[string]
}
$script:all     = New-Object System.Collections.Generic.List[string]
$script:skipped = New-Object System.Collections.Generic.List[string]
$script:tags    = @{ url = 'URL'; email = 'EMAIL'; dom = 'DOMAIN'; ip = 'IP' }

function Add-Found([string]$Category, [string]$Original, [string]$New) {
    $script:found[$Category].Add($Original)
    $tag = '[{0}]' -f $script:tags[$Category]
    $script:all.Add(('{0,-9}{1}  ->  {2}' -f $tag, $Original, $New))
}

# ---------- Replacement logic ----------
$evaluator = [System.Text.RegularExpressions.MatchEvaluator]{
    param($m)
    $v = $m.Value

    if ($m.Groups['email'].Success) {
        $at    = $v.LastIndexOf('@')
        $local = $v.Substring(0, $at)
        $dom   = $v.Substring($at + 1).Replace('.', '[.]')
        $sep   = if ($DefangAt) { '[@]' } else { '@' }
        $new   = "$local$sep$dom"
        Add-Found 'email' $v $new
        return $new
    }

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
        $new = $v.Replace('.', '[.]')
        Add-Found 'ip' $v $new
        return $new
    }

    # URL or bare domain: keep trailing sentence punctuation out of the defang
    $orig  = $v
    $trail = ''
    if ($v -match '[.,;:!?]+$') {
        $trail = $Matches[0]
        $v = $v.Substring(0, $v.Length - $trail.Length)
    }
    $cat = 'dom'
    if ($m.Groups['url'].Success) {
        $cat = 'url'
        if ($DefangScheme) {
            $v = $v -replace '^https', 'hxxps' -replace '^http', 'hxxp' -replace '^ftp', 'fxp'
        }
    }
    $new = $v.Replace('.', '[.]') + $trail
    Add-Found $cat $orig $new
    return $new
}

$result = [regex]::Replace($text, $pattern, $evaluator)

# ---------- Write output ----------
$base    = [IO.Path]::GetFileNameWithoutExtension($Path)
$OutPath = Join-Path $OutDir ($base + '_defanged.txt')
Set-Content -LiteralPath $OutPath -Value $result -Encoding UTF8

# ---------- Match listing (console, for testing) ----------
if (-not $Quiet) {
    Write-Host ''
    $script:all | ForEach-Object { Write-Host $_ }
    Write-Host ''
}

if ($script:skipped.Count) {
    $skipPath = Join-Path $OutDir ($base + '_defanged.skipped.txt')
    Set-Content -LiteralPath $skipPath -Value $script:skipped -Encoding UTF8
    Write-Host "Skipped IP-like strings: $($script:skipped.Count) -> $skipPath"
}

Write-Host ("URLs: {0}  Emails: {1}  Domains: {2}  IPs: {3}" -f $script:found.url.Count, $script:found.email.Count, $script:found.dom.Count, $script:found.ip.Count)
Write-Host "Output: $OutPath"