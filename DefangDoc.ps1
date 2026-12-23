<#
.SYNOPSIS
  Defang external IPv4 addresses, URLs, domains (including *. wildcards), and email addresses.
  DOCX input produces a defanged DOCX copy with formatting preserved. Other text input produces a .txt.
  Prompts for anything not supplied as a parameter.
.PARAMETER Path            Single input file (.docx, .txt, .md, .csv, .log). No default.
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
        $Path = (Read-Host 'INPUT file (.docx, .txt, .md, .csv, .log)').Trim().Trim('"', "'")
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
$domRe   = '(?<![\w@.\\/\-])(?:\*\.)?(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:' + $Tlds + ')(?![\w\-]|\.[a-z0-9])(?::\d{1,5})?(?:/[^\s<>"'')\]\}]*)?'

$pattern  = '(?i)(?<url>' + $urlRe + ')|(?<email>' + $emailRe + ')|(?<ip>' + $ipRe + ')|(?<dom>' + $domRe + ')'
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

$script:cur = ''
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

# Returns the defanged replacement for one regex match. Context text is $script:cur.
function Get-Replacement($m) {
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
        if (Test-VersionContext $script:cur $m.Index) {
            $s   = [Math]::Max(0, $m.Index - 25)
            $ctx = ($script:cur.Substring($s, $m.Index - $s) -replace '\s+', ' ')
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

# ---------- DOCX helpers ----------
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

function Read-Part($zip, [string]$name) {
    $e  = $zip.GetEntry($name)
    $sr = New-Object System.IO.StreamReader($e.Open(), [System.Text.Encoding]::UTF8)
    try { $sr.ReadToEnd() } finally { $sr.Close() }
}

function Write-Part($zip, [string]$name, $doc) {
    $zip.GetEntry($name).Delete()
    $e  = $zip.CreateEntry($name)
    $st = $e.Open()
    $w  = New-Object System.Xml.XmlTextWriter($st, (New-Object System.Text.UTF8Encoding($false)))
    try { $doc.Save($w) } finally { $w.Close() }
}

# $nodes: the w:t (or w:instrText) elements of ONE paragraph, in order.
# Matches are found on the joined text; each replacement goes into the run where the match starts.
function Update-Group($nodes) {
    $texts = @($nodes | ForEach-Object { $_.InnerText })
    $full  = -join $texts
    if ([string]::IsNullOrEmpty($full)) { return }

    $script:cur = $full
    $ms = [regex]::Matches($full, $pattern)
    if ($ms.Count -eq 0) { return }

    $out = New-Object 'string[]' $full.Length
    for ($i = 0; $i -lt $full.Length; $i++) { $out[$i] = [string]$full[$i] }

    foreach ($m in $ms) {
        $rep = Get-Replacement $m
        if ($rep -ceq $m.Value) { continue }
        $out[$m.Index] = $rep
        for ($k = 1; $k -lt $m.Length; $k++) { $out[$m.Index + $k] = '' }
    }

    $pos = 0
    for ($j = 0; $j -lt $nodes.Count; $j++) {
        $len = $texts[$j].Length
        if ($len -eq 0) { continue }
        $new = -join $out[$pos..($pos + $len - 1)]
        $pos += $len
        if ($new -cne $texts[$j]) {
            $nodes[$j].InnerText = $new
            $nodes[$j].SetAttribute('xml:space', 'preserve')
        }
    }
}

# ---------- Process ----------
$ext  = [IO.Path]::GetExtension($Path).ToLower()
$base = [IO.Path]::GetFileNameWithoutExtension($Path)

if ($ext -eq '.docx') {
    $OutPath = Join-Path $OutDir ($base + '_defanged.docx')
    if ([string]::Equals($OutPath, $Path, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Output path equals input path. Choose a different output folder.'
    }
    Copy-Item -LiteralPath $Path -Destination $OutPath -Force

    $wNs = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'
    $rNs = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'

    $zip = [System.IO.Compression.ZipFile]::Open($OutPath, [System.IO.Compression.ZipArchiveMode]::Update)
    try {
        $partNames = @($zip.Entries | Where-Object { $_.FullName -match '^word/(document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml$' } | ForEach-Object { $_.FullName })
        $relNames  = @($zip.Entries | Where-Object { $_.FullName -match '^word/_rels/.+\.rels$' } | ForEach-Object { $_.FullName })

        # Remove external hyperlink relationships so nothing stays clickable
        foreach ($rn in $relNames) {
            $rd = New-Object System.Xml.XmlDocument
            $rd.PreserveWhitespace = $true
            $rd.LoadXml((Read-Part $zip $rn))
            $links = @($rd.SelectNodes("//*[local-name()='Relationship' and substring(@Type, string-length(@Type) - 9) = '/hyperlink']"))
            if ($links.Count) {
                foreach ($l in $links) { [void]$l.ParentNode.RemoveChild($l) }
                Write-Part $zip $rn $rd
            }
        }

        foreach ($pn in $partNames) {
            $doc = New-Object System.Xml.XmlDocument
            $doc.PreserveWhitespace = $true
            $doc.LoadXml((Read-Part $zip $pn))
            $ns = New-Object System.Xml.XmlNamespaceManager($doc.NameTable)
            $ns.AddNamespace('w', $wNs)
            $ns.AddNamespace('r', $rNs)

            # Unwrap hyperlinks that reference a (now removed) relationship; keep their text
            foreach ($h in @($doc.SelectNodes('//w:hyperlink[@r:id]', $ns))) {
                $parent = $h.ParentNode
                while ($h.FirstChild) { [void]$parent.InsertBefore($h.FirstChild, $h) }
                [void]$parent.RemoveChild($h)
            }

            # Group w:t elements by their nearest paragraph, in document order
            $group = New-Object System.Collections.Generic.List[object]
            $curP  = $null
            foreach ($t in @($doc.SelectNodes('//w:t', $ns))) {
                $p = $t.SelectSingleNode('ancestor::w:p[1]', $ns)
                if ($null -ne $curP -and -not [object]::ReferenceEquals($p, $curP)) {
                    Update-Group $group
                    $group.Clear()
                }
                $curP = $p
                $group.Add($t)
            }
            if ($group.Count) { Update-Group $group }

            # Field codes (e.g. HYPERLINK "http://...") are handled one node at a time
            foreach ($it in @($doc.SelectNodes('//w:instrText', $ns))) {
                Update-Group @($it)
            }

            Write-Part $zip $pn $doc
        }
    } finally {
        $zip.Dispose()
    }
}
else {
    $text = Get-Content -LiteralPath $Path -Raw
    $script:cur = $text
    $ev = [System.Text.RegularExpressions.MatchEvaluator]{ param($m) Get-Replacement $m }
    $result  = [regex]::Replace($text, $pattern, $ev)
    $OutPath = Join-Path $OutDir ($base + '_defanged.txt')
    Set-Content -LiteralPath $OutPath -Value $result -Encoding UTF8
}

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