<#
.SYNOPSIS
  Defang external IPv4 addresses, URLs, domains, and email addresses in a text/docx file.
.PARAMETER Path            Input file (.txt, .md, .csv, .log, .docx).
.PARAMETER OutPath         Output file (default: <name>_defanged.txt next to input).
.PARAMETER DefangScheme    http -> hxxp, https -> hxxps, ftp -> fxp.
.PARAMETER DefangAt        Email '@' -> '[@]'.
.PARAMETER IncludePrivate  Also defang private/loopback/link-local IPs.
.EXAMPLE
  .\Invoke-Defang.ps1 -Path .\IOCs.docx
  .\Invoke-Defang.ps1 -Path .\IOCs.docx -DefangScheme -DefangAt -OutPath .\out.txt
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Path,
    [string]$OutPath,
    [switch]$DefangScheme,
    [switch]$DefangAt,
    [switch]$IncludePrivate
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $Path)) { throw "File not found: $Path" }
$Path = (Resolve-Path -LiteralPath $Path).Path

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

$domRe   = '(?<![\w@.\\/\-])(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:' + $Tlds + ')(?![\w\-]|\.[a-z0-9])(?::\d{1,5})?(?:/[^\s<>"'')\]\}]*)?'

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

$script:counts  = @{ url = 0; email = 0; dom = 0; ip = 0 }
$script:skipped = New-Object System.Collections.Generic.List[string]

# ---------- Replacement logic ----------
$evaluator = [System.Text.RegularExpressions.MatchEvaluator]{
    param($m)
    $v = $m.Value

    if ($m.Groups['email'].Success) {
        $script:counts.email++
        $at    = $v.LastIndexOf('@')
        $local = $v.Substring(0, $at)
        $dom   = $v.Substring($at + 1).Replace('.', '[.]')
        $sep   = if ($DefangAt) { '[@]' } else { '@' }
        return "$local$sep$dom"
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

# ---------- Write output ----------
if (-not $OutPath) {
    $dir  = Split-Path $Path -Parent
    $base = [IO.Path]::GetFileNameWithoutExtension($Path)
    $OutPath = Join-Path $dir ($base + '_defanged.txt')
}
Set-Content -LiteralPath $OutPath -Value $result -Encoding UTF8

if ($script:skipped.Count) {
    $skipPath = [IO.Path]::ChangeExtension($OutPath, '.skipped.txt')
    Set-Content -LiteralPath $skipPath -Value $script:skipped -Encoding UTF8
    Write-Host "Skipped IP-like strings: $($script:skipped.Count) -> $skipPath"
}

Write-Host ("URLs: {0}  Emails: {1}  Domains: {2}  IPs: {3}" -f $script:counts.url, $script:counts.email, $script:counts.dom, $script:counts.ip)
Write-Host "Output: $OutPath"