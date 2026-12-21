<#
.SYNOPSIS
    Unified, read-only email security assessment: external DNS / transport checks plus an
    internal Microsoft 365 (Exchange Online / Defender for Office 365) audit, mapped to
    NZISM v4.0 (December 2026) chapter 15.2 (Email Infrastructure) MUST and SHOULD controls, plus
    the verified NZISM v4.0 chapter 17 cryptography controls for TLS versions and key sizes. Produces one
    combined PDF report, plus HTML, CSV and JSON.

.DESCRIPTION
    Run one thing, get one complete report.

    External engine (pure PowerShell / .NET, no Python or extra modules):
      - DNS-over-HTTPS (Cloudflare, falling back to Google) so it works on locked-down
        networks and reports the DNSSEC AD (Authenticated Data) flag.
      - Registration / NXDOMAIN, NS, DNSSEC (DS, DNSKEY, AD), MX and mail provider, null MX,
        SPF (syntax, multiple records, malformed prefixes, recursive RFC 7208 10-lookup
        count, all-qualifier, broad shared-platform includes, shared hosting IPs), DMARC
        (all tags, external report authorisation), DKIM (comprehensive selector probe,
        CNAME chains, exact RSA key size parsed from the DER public key, Ed25519),
        MTA-STS (TXT + policy fetch with redirects disabled, per RFC 8461), TLS-RPT, BIMI,
        CAA, DANE/TLSA and live SMTP STARTTLS on the primary MX (TLS version and cipher).

    Internal engine (strictly read-only Get-* Exchange Online cmdlets):
      12 areas: accepted domains, DKIM signing, outbound spam and auto-forwarding, inbound
      anti-spam, anti-phishing, anti-malware, Defender for Office 365 (Safe Attachments,
      Safe Links, presets; reported as NOT LICENSED when unavailable), transport rules,
      connectors and TLS, authentication / legacy protocols / SMTP AUTH / Direct Send,
      external sender tagging / allow-block lists / quarantine, and audit logging.

    Cross-correlation (when both run): tenant domains missing external SPF/DKIM/DMARC,
    DKIM key size mismatches between DNS and Get-DkimSigningConfig, external DMARC reject
    undermined by internal policy (HonorDmarcPolicy off, allow-listed sender domains) and
    MX / connector alignment.

    Nothing is changed anywhere. No Set-, New-, Remove-, Enable- or Disable- cmdlets are
    used against Exchange Online or DNS.

.PARAMETER Domains
    Domains to assess externally. If omitted and the internal audit runs, the tenant's
    Accepted Domains are used (onmicrosoft.com domains excluded).

.PARAMETER AdditionalDomains
    Extra domains (for example parked or website-only domains) assessed alongside the
    auto-discovered or specified domains.

.PARAMETER TenantLabel
    Organisation name for the cover page and headers. Default: tenant display name, the
    default accepted domain, or the first domain.

.PARAMETER OutputDir
    Output folder. Default: .\Email-Security-Assessment_<primary-domain>_<timestamp>

.PARAMETER ExternalOnly
    Run only the external DNS / MTA-STS / STARTTLS checks. No Microsoft 365 sign-in.

.PARAMETER InternalOnly
    Run only the internal Microsoft 365 audit.

.PARAMETER SkipStartTls
    Skip the outbound TCP 25 STARTTLS test.

.PARAMETER SkipPdf
    Do not render the PDF (HTML, CSV and JSON are still written).

.PARAMETER PdfRenderer
    Auto (default), Edge, Chrome, WeasyPrint or Wkhtmltopdf.

.PARAMETER UserPrincipalName
    Admin account used for Connect-ExchangeOnline.

.PARAMETER UseDeviceAuthentication
    Use device code sign-in (useful on Linux/macOS or headless hosts).

.PARAMETER SkipConnect
    Reuse an existing Exchange Online session.

.PARAMETER DisconnectOnExit
    Disconnect Exchange Online when finished (only if this script connected).

.PARAMETER IncludeMailboxProtocolScan
    Also check per-mailbox SMTP AUTH / POP / IMAP / ActiveSync overrides (Get-CASMailbox).

.PARAMETER MailboxProtocolScanLimit
    Maximum mailboxes examined by -IncludeMailboxProtocolScan. Default 5000; 0 = no limit.

.PARAMETER DkimSelectors
    Extra DKIM selectors to probe in addition to the built-in list.

.PARAMETER ReportDate
    Date printed on the report. Default: today.

.PARAMETER PdfTimeoutSec
    Seconds to wait for a headless browser to print the PDF before it is stopped and the
    next renderer is tried. Default 60.

.EXAMPLE
    .\Invoke-EmailSecurityAssessment.ps1
    Connects to Microsoft 365, discovers every accepted domain, scans them externally,
    audits the tenant and writes one PDF.

.EXAMPLE
    .\Invoke-EmailSecurityAssessment.ps1 -AdditionalDomains parked.example.nz

.EXAMPLE
    .\Invoke-EmailSecurityAssessment.ps1 -Domains example.govt.nz -ExternalOnly

.EXAMPLE
    pwsh ./Invoke-EmailSecurityAssessment.ps1 -UseDeviceAuthentication -TenantLabel "Example Organisation" -DisconnectOnExit

.NOTES
    Least-privilege read-only roles for the internal audit: Global Reader, or Security
    Reader plus View-Only Organization Management / View-Only Recipients.
    Requires Windows PowerShell 5.1 or PowerShell 7+. Internal audit needs the
    ExchangeOnlineManagement module (the script offers to install it if missing).
#>
[CmdletBinding()]
param(
    [string[]]$Domains,
    [string[]]$AdditionalDomains,
    [string]$TenantLabel,
    [string]$OutputDir,
    [switch]$ExternalOnly,
    [switch]$InternalOnly,
    [switch]$SkipStartTls,
    [switch]$SkipPdf,
    [ValidateSet('Auto','Edge','Chrome','WeasyPrint','Wkhtmltopdf')][string]$PdfRenderer = 'Auto',
    [string]$UserPrincipalName,
    [switch]$UseDeviceAuthentication,
    [switch]$SkipConnect,
    [switch]$DisconnectOnExit,
    [switch]$IncludeMailboxProtocolScan,
    [int]$MailboxProtocolScanLimit = 5000,
    [string[]]$DkimSelectors,
    [string]$ReportDate = (Get-Date -Format 'd MMMM yyyy'),
    [ValidateRange(10, 600)][int]$PdfTimeoutSec = 60
)

$ErrorActionPreference = 'Stop'
$ScriptVersion = '2.0'
$RunStamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$RunTimeIso = (Get-Date).ToString('yyyy-MM-ddTHH:mm:sszzz')
$IsWin = ($env:OS -eq 'Windows_NT')

if ($ExternalOnly -and $InternalOnly) { throw 'Use either -ExternalOnly or -InternalOnly, not both.' }
$RunExternal = -not $InternalOnly
$RunInternal = -not $ExternalOnly
$OutputDirDefault = -not $OutputDir

function ConvertTo-DomainList {
    param([string[]]$Items)
    $out = @()
    foreach ($i in @($Items)) {
        foreach ($p in ([string]$i -split '[,;\s]+')) {
            $d = $p.Trim().TrimEnd('.').ToLowerInvariant()
            if ($d -and ($out -notcontains $d)) { $out += $d }
        }
    }
    return ,$out
}
$Domains = ConvertTo-DomainList $Domains
$AdditionalDomains = ConvertTo-DomainList $AdditionalDomains
if ($ExternalOnly -and $Domains.Count -eq 0 -and $AdditionalDomains.Count -eq 0) {
    throw '-ExternalOnly needs at least one domain: use -Domains example.govt.nz'
}

try {
    $sp = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    try { $sp = $sp -bor [Net.SecurityProtocolType]::Tls13 } catch { }
    [Net.ServicePointManager]::SecurityProtocol = $sp
} catch { }

# ---------------------------------------------------------------------------
# Data stores and shared helpers
# ---------------------------------------------------------------------------
$Findings = [System.Collections.Generic.List[object]]::new()
$Raw = [ordered]@{}
$Collection = [ordered]@{}
$script:Seq = @{ External = 0; Internal = 0; Correlation = 0 }
$InternalStatus = 'Not run'
$InternalNote = ''

function Get-Prop {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] } else { return $null } }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

function Test-HasProp {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $false }
    return ($null -ne $Object.PSObject.Properties[$Name])
}

function ConvertTo-Text {
    param($Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [bool]) { if ($Value) { return 'True' } else { return 'False' } }
    if ($Value -is [string]) { return $Value }
    if ($Value -is [datetime]) { return $Value.ToString('yyyy-MM-dd HH:mm') }
    if ($Value -is [System.Collections.IEnumerable]) {
        $items = @($Value | ForEach-Object { [string]$_ })
        return ($items -join ', ')
    }
    return [string]$Value
}

function Test-IsTrue {
    param($Value)
    if ($null -eq $Value) { return $false }
    if ($Value -is [bool]) { return $Value }
    $s = ([string]$Value).Trim()
    return ($s -ieq 'True' -or $s -ieq 'Enabled' -or $s -ieq 'On' -or $s -eq '1')
}

function Join-Evidence {
    param([object[]]$Parts)
    $clean = @($Parts | Where-Object { $null -ne $_ -and ([string]$_).Trim() -ne '' })
    return ($clean -join '; ')
}

function Add-Finding {
    param(
        [Parameter(Mandatory)][string]$Area,
        [Parameter(Mandatory)][string]$Check,
        [string]$Object = '',
        [Parameter(Mandatory)][ValidateSet('PASS','WARN','FAIL','INFO','NOT LICENSED')][string]$Status,
        [string]$Control = '',
        [ValidateSet('MUST','SHOULD','Best Practice','Recommended','')][string]$Level = 'Best Practice',
        [string]$Evidence = '',
        [string]$Remediation = '',
        [string]$Fix = '',
        [ValidateSet('Critical','High','Medium','Low','')][string]$Priority = '',
        [string]$ExternalRef = '',
        [ValidateSet('External','Internal','Correlation')][string]$Source = 'Internal'
    )
    $script:Seq[$Source] = [int]$script:Seq[$Source] + 1
    if (-not $Priority) {
        if ($Status -eq 'FAIL') {
            if ($Level -eq 'MUST') { $Priority = 'High' } else { $Priority = 'Medium' }
        } elseif ($Status -eq 'WARN') {
            if ($Level -eq 'Recommended' -or $Level -eq 'Best Practice') { $Priority = 'Low' } else { $Priority = 'Medium' }
        } else {
            $Priority = 'Low'
        }
    }
    $remText = $Remediation
    $fixText = $Fix
    if ($Status -eq 'PASS') { $remText = ''; $fixText = '' }
    $prefix = 'I'
    if ($Source -eq 'External') { $prefix = 'E' } elseif ($Source -eq 'Correlation') { $prefix = 'X' }
    $Findings.Add([pscustomobject][ordered]@{
        Id          = ('{0}{1:D2}' -f $prefix, [int]$script:Seq[$Source])
        Source      = $Source
        Area        = $Area
        Check       = $Check
        Object      = $Object
        Status      = $Status
        Control     = $Control
        Level       = $Level
        Evidence    = $Evidence
        Remediation = $remText
        Fix         = $fixText
        Priority    = $Priority
        ExternalRef = $ExternalRef
    })
}

function Invoke-ReadOnlyCollect {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][scriptblock]$Command
    )
    try {
        $result = & $Command
        $arr = @($result | Where-Object { $null -ne $_ })
        $Collection[$Name] = [ordered]@{ Status = 'Collected'; Error = ''; Count = $arr.Count }
        $Raw[$Name] = $arr
        return ,$arr
    } catch {
        $msg = $_.Exception.Message
        $Collection[$Name] = [ordered]@{ Status = 'Unavailable'; Error = $msg; Count = 0 }
        $Raw[$Name] = @()
        Write-Verbose ("{0} unavailable: {1}" -f $Name, $msg)
        return ,@()
    }
}

function Test-Collected {
    param([string]$Name)
    return ($Collection.Contains($Name) -and $Collection[$Name].Status -eq 'Collected')
}

function Get-CollectError {
    param([string]$Name)
    if ($Collection.Contains($Name)) { return [string]$Collection[$Name].Error }
    return 'Not attempted'
}

function ConvertTo-SafeRaw {
    param($Items, [string[]]$Properties)
    $out = @()
    foreach ($i in @($Items)) {
        if ($null -eq $i) { continue }
        $o = [ordered]@{}
        foreach ($p in $Properties) {
            if (Test-HasProp $i $p) {
                $v = Get-Prop $i $p
                if ($null -eq $v) { $o[$p] = $null }
                elseif ($v -is [bool] -or $v -is [int] -or $v -is [long] -or $v -is [double]) { $o[$p] = $v }
                elseif ($v -is [datetime]) { $o[$p] = $v.ToString('yyyy-MM-ddTHH:mm:ss') }
                elseif ($v -is [string]) { $o[$p] = $v }
                elseif ($v -is [System.Collections.IEnumerable]) { $o[$p] = @($v | ForEach-Object { [string]$_ }) }
                else { $o[$p] = [string]$v }
            }
        }
        $out += [pscustomobject]$o
    }
    return ,$out
}

function Get-DomainPart {
    param([string]$Address)
    if (-not $Address) { return '' }
    $a = $Address.Trim()
    if ($a -match '<([^>]+)>') { $a = $Matches[1] }
    if ($a -match '^(?i)smtp:') { $a = $a.Substring(5) }
    if ($a -match '^(?i)mailto:') { $a = $a.Substring(7) }
    if ($a.Contains('!')) { $a = $a.Substring(0, $a.IndexOf('!')) }
    if ($a.Contains('@')) { return $a.Substring($a.LastIndexOf('@') + 1).ToLowerInvariant() }
    return $a.ToLowerInvariant()
}

function Get-RuleStateForPolicy {
    param($Rules, [string]$PolicyName)
    foreach ($r in @($Rules)) {
        $link = ''
        foreach ($prop in @('HostedContentFilterPolicy','AntiPhishPolicy','MalwareFilterPolicy','SafeAttachmentPolicy','SafeLinksPolicy')) {
            if (Test-HasProp $r $prop) { $link = [string](Get-Prop $r $prop); break }
        }
        if ($link -and $link -ieq $PolicyName) { return [string](Get-Prop $r 'State') }
    }
    return ''
}

# ===========================================================================
# EXTERNAL ENGINE: DNS-over-HTTPS, SPF, DMARC, DKIM, MTA-STS, STARTTLS
# ===========================================================================
$script:DnsCache = @{}
$script:DohStats = [ordered]@{ Cloudflare = 0; Google = 0; Failed = 0 }
$DnsTypeNum = @{ A = 1; NS = 2; CNAME = 5; SOA = 6; PTR = 12; MX = 15; TXT = 16; AAAA = 28; DS = 43; DNSKEY = 48; TLSA = 52; CAA = 257 }

function Get-InnerWebException {
    param($Exception)
    $ex = $Exception
    while ($null -ne $ex) {
        if ($ex -is [System.Net.WebException]) { return $ex }
        $ex = $ex.InnerException
    }
    return $null
}

function Invoke-HttpGet {
    # Read-only HTTP GET. Redirects can be disabled so RFC 8461 redirect violations are visible.
    param([string]$Url, [string]$Accept = '', [bool]$AllowRedirect = $true, [int]$TimeoutMs = 10000)
    $result = [ordered]@{ Url = $Url; StatusCode = 0; Location = ''; ContentType = ''; Body = ''; Error = '' }
    $resp = $null
    try {
        $req = [System.Net.HttpWebRequest]([System.Net.WebRequest]::Create($Url))
        $req.Method = 'GET'
        $req.AllowAutoRedirect = $AllowRedirect
        $req.Timeout = $TimeoutMs
        $req.ReadWriteTimeout = $TimeoutMs
        $req.UserAgent = 'EmailSecurityAssessment/2.0 (read-only)'
        if ($Accept) { $req.Accept = $Accept }
        $resp = $req.GetResponse()
    } catch {
        $we = Get-InnerWebException $_.Exception
        if ($null -ne $we -and $null -ne $we.Response) { $resp = $we.Response; $result.Error = $we.Message }
        elseif ($null -ne $we) { $result.Error = $we.Message; if ($we.InnerException) { $result.Error += ' (' + $we.InnerException.Message + ')' } }
        else { $result.Error = $_.Exception.Message }
    }
    if ($null -ne $resp) {
        try {
            $result.StatusCode = [int]$resp.StatusCode
            $result.Location = [string]$resp.Headers['Location']
            $result.ContentType = [string]$resp.ContentType
            $sr = [System.IO.StreamReader]::new($resp.GetResponseStream())
            $result.Body = $sr.ReadToEnd()
            $sr.Close()
        } catch { }
        try { $resp.Close() } catch { }
    }
    return [pscustomobject]$result
}

function ConvertFrom-TxtData {
    # DoH providers return TXT data quoted ("a" "b") or unquoted; join the character strings.
    param([string]$Data)
    if ($null -eq $Data) { return '' }
    $d = $Data.Trim()
    if (-not $d.StartsWith('"')) { return $d }
    $sb = [System.Text.StringBuilder]::new()
    $in = $false
    $i = 0
    while ($i -lt $d.Length) {
        $c = $d[$i]
        if (-not $in) {
            if ($c -eq '"') { $in = $true }
            $i++; continue
        }
        if ($c -eq '\') {
            if ($i + 3 -lt $d.Length -and $d.Substring($i + 1, 3) -match '^\d{3}$') {
                [void]$sb.Append([char][int]$d.Substring($i + 1, 3)); $i += 4; continue
            }
            if ($i + 1 -lt $d.Length) { [void]$sb.Append($d[$i + 1]) }
            $i += 2; continue
        }
        if ($c -eq '"') { $in = $false; $i++; continue }
        [void]$sb.Append($c); $i++
    }
    return $sb.ToString()
}

function Resolve-Doh {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Type)
    $n = $Name.Trim().TrimEnd('.').ToLowerInvariant()
    $key = $n + '|' + $Type
    if ($script:DnsCache.ContainsKey($key)) { return $script:DnsCache[$key] }
    $providers = @(
        @{ Name = 'Cloudflare'; Url = 'https://cloudflare-dns.com/dns-query?name={0}&type={1}' },
        @{ Name = 'Google'; Url = 'https://dns.google/resolve?name={0}&type={1}' }
    )
    $res = $null
    $lastErr = ''
    foreach ($p in $providers) {
        $u = $p.Url -f [uri]::EscapeDataString($n), $Type
        $h = Invoke-HttpGet -Url $u -Accept 'application/dns-json' -TimeoutMs 8000
        if ($h.StatusCode -eq 200 -and $h.Body) {
            try {
                $j = $h.Body | ConvertFrom-Json
                $ans = @()
                foreach ($a in @($j.Answer)) {
                    if ($null -eq $a) { continue }
                    $ans += [pscustomobject]@{ Name = ([string]$a.name).TrimEnd('.').ToLowerInvariant(); Type = [int]$a.type; TTL = [int]$a.TTL; Data = [string]$a.data }
                }
                $res = [pscustomobject]@{ Name = $n; Type = $Type; Status = [int]$j.Status; AD = [bool]$j.AD; Answers = $ans; Provider = $p.Name; Error = '' }
                $script:DohStats[$p.Name] = [int]$script:DohStats[$p.Name] + 1
                break
            } catch { $lastErr = $_.Exception.Message }
        } else {
            $lastErr = ('{0}: HTTP {1} {2}' -f $p.Name, $h.StatusCode, $h.Error)
        }
    }
    if ($null -eq $res) {
        $script:DohStats['Failed'] = [int]$script:DohStats['Failed'] + 1
        $res = [pscustomobject]@{ Name = $n; Type = $Type; Status = -1; AD = $false; Answers = @(); Provider = ''; Error = $lastErr }
    }
    $script:DnsCache[$key] = $res
    return $res
}

function Get-DnsData {
    # Returns the data strings of the requested type (CNAME chain entries excluded).
    param([string]$Name, [string]$Type)
    $r = Resolve-Doh -Name $Name -Type $Type
    $t = $DnsTypeNum[$Type]
    $out = @()
    foreach ($a in @($r.Answers)) {
        if ($a.Type -eq $t) {
            if ($Type -eq 'TXT') { $out += (ConvertFrom-TxtData $a.Data) } else { $out += ([string]$a.Data).Trim() }
        }
    }
    return $out
}

function Get-CnameChain {
    param([string]$Name, [string]$Type = 'TXT')
    $r = Resolve-Doh -Name $Name -Type $Type
    return @($r.Answers | Where-Object { $_.Type -eq 5 } | ForEach-Object { ([string]$_.Data).TrimEnd('.').ToLowerInvariant() })
}

function ConvertFrom-CaaData {
    param([string]$Data)
    $d = $Data.Trim()
    if ($d -match '^\\#\s+\d+\s+(.+)$') {
        try {
            $hex = ($Matches[1] -replace '\s', '')
            $bytes = [byte[]]::new($hex.Length / 2)
            for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16) }
            $flags = $bytes[0]; $tl = $bytes[1]
            $tag = [System.Text.Encoding]::ASCII.GetString($bytes, 2, $tl)
            $val = [System.Text.Encoding]::ASCII.GetString($bytes, 2 + $tl, $bytes.Length - 2 - $tl)
            return ('{0} {1} "{2}"' -f $flags, $tag, $val)
        } catch { return $d }
    }
    return $d
}

function Get-ParentDomains {
    param([string]$Domain)
    $labels = $Domain.Split('.')
    $out = @()
    $secondLevel = @('co','govt','ac','org','net','school','geek','gen','iwi','kiwi','maori','mil','health','parliament','cri','com','gov','edu')
    $minLabels = 2
    if ($labels.Count -ge 3 -and $labels[-1].Length -eq 2 -and ($secondLevel -contains $labels[-2])) { $minLabels = 3 }
    for ($i = 1; $labels.Count - $i -ge $minLabels; $i++) { $out += (($labels[$i..($labels.Count - 1)]) -join '.') }
    return $out
}

function Test-SameOrgDomain {
    param([string]$A, [string]$B)
    $a1 = $A.ToLowerInvariant(); $b1 = $B.ToLowerInvariant()
    if ($a1 -eq $b1 -or $a1.EndsWith('.' + $b1) -or $b1.EndsWith('.' + $a1)) { return $true }
    $pa = @(Get-ParentDomains $a1); $pb = @(Get-ParentDomains $b1)
    $oa = $a1; if ($pa.Count -gt 0) { $oa = $pa[-1] }
    $ob = $b1; if ($pb.Count -gt 0) { $ob = $pb[-1] }
    return ($oa -eq $ob)
}

# ---------------------------------------------------------------------------
# DKIM public key parsing (ASN.1 DER SubjectPublicKeyInfo / PKCS#1) in pure .NET
# ---------------------------------------------------------------------------
function Read-DerHeader {
    param([byte[]]$Bytes, [int]$Pos)
    if ($Pos + 2 -gt $Bytes.Length) { throw 'DER truncated' }
    $tag = [int]$Bytes[$Pos]
    $lb = [int]$Bytes[$Pos + 1]
    $p = $Pos + 2
    $len = 0
    if ($lb -lt 0x80) { $len = $lb }
    else {
        $n = $lb -band 0x7F
        if ($n -lt 1 -or $n -gt 4) { throw 'DER length unsupported' }
        for ($i = 0; $i -lt $n; $i++) { $len = ($len * 256) + [int]$Bytes[$p + $i] }
        $p += $n
    }
    if ($p + $len -gt $Bytes.Length) { throw 'DER length exceeds data' }
    return @{ Tag = $tag; Len = $len; Start = $p; Next = ($p + $len) }
}

function Get-IntegerBits {
    param([byte[]]$Bytes, [int]$Start, [int]$Len)
    $s = $Start; $l = $Len
    while ($l -gt 0 -and $Bytes[$s] -eq 0) { $s++; $l-- }
    if ($l -le 0) { return 0 }
    $first = [int]$Bytes[$s]
    $bl = 0
    while ($first -gt 0) { $bl++; $first = [math]::Floor($first / 2) }
    return (($l - 1) * 8 + $bl)
}

function ConvertFrom-TagList {
    param([string]$Text)
    $t = [ordered]@{}
    foreach ($part in ($Text -split ';')) {
        $kv = $part.Trim()
        if (-not $kv) { continue }
        $eq = $kv.IndexOf('=')
        if ($eq -lt 1) { continue }
        $k = $kv.Substring(0, $eq).Trim().ToLowerInvariant()
        $v = $kv.Substring($eq + 1).Trim()
        if (-not $t.Contains($k)) { $t[$k] = $v }
    }
    return $t
}

function Get-DkimKeyInfo {
    param([string]$Record)
    $tags = ConvertFrom-TagList $Record
    $k = 'rsa'
    if ($tags.Contains('k')) { $k = ([string]$tags['k']).ToLowerInvariant() }
    $p = ''
    if ($tags.Contains('p')) { $p = ([string]$tags['p']) -replace '\s', '' }
    if (-not $tags.Contains('p')) { return [pscustomobject]@{ KeyType = 'Invalid'; Bits = 0; Label = 'No p= tag' } }
    if (-not $p) { return [pscustomobject]@{ KeyType = 'Revoked'; Bits = 0; Label = 'Revoked / null key (empty p=)' } }
    try { $bytes = [Convert]::FromBase64String($p) } catch { return [pscustomobject]@{ KeyType = 'Invalid'; Bits = 0; Label = 'p= is not valid base64' } }
    if ($k -eq 'ed25519') {
        return [pscustomobject]@{ KeyType = 'Ed25519'; Bits = 256; Label = ('Ed25519 ({0}-byte key)' -f $bytes.Length) }
    }
    try {
        $h0 = Read-DerHeader $bytes 0
        if ($h0.Tag -ne 0x30) { throw 'not a DER SEQUENCE' }
        $h1 = Read-DerHeader $bytes $h0.Start
        $modStart = 0; $modLen = 0
        if ($h1.Tag -eq 0x02) {
            $modStart = $h1.Start; $modLen = $h1.Len
        } elseif ($h1.Tag -eq 0x30) {
            $oidH = Read-DerHeader $bytes $h1.Start
            $oidHex = (($bytes[$oidH.Start..($oidH.Next - 1)] | ForEach-Object { $_.ToString('x2') }) -join '')
            if ($oidHex -eq '2b6570') { return [pscustomobject]@{ KeyType = 'Ed25519'; Bits = 256; Label = 'Ed25519 (SPKI)' } }
            $h2 = Read-DerHeader $bytes $h1.Next
            if ($h2.Tag -ne 0x03) { throw 'BIT STRING expected' }
            $h3 = Read-DerHeader $bytes ($h2.Start + 1)
            $h4 = Read-DerHeader $bytes $h3.Start
            if ($h4.Tag -ne 0x02) { throw 'INTEGER modulus expected' }
            $modStart = $h4.Start; $modLen = $h4.Len
            if ($oidHex -ne '2a864886f70d010101') { return [pscustomobject]@{ KeyType = 'Unknown'; Bits = 0; Label = ('Unknown algorithm OID ' + $oidHex) } }
        } else { throw 'unexpected DER structure' }
        $bits = Get-IntegerBits $bytes $modStart $modLen
        return [pscustomobject]@{ KeyType = 'RSA'; Bits = $bits; Label = ('RSA {0}-bit' -f $bits) }
    } catch {
        return [pscustomobject]@{ KeyType = 'Invalid'; Bits = 0; Label = ('Key could not be parsed: ' + $_.Exception.Message) }
    }
}

# ---------------------------------------------------------------------------
# SPF analysis (RFC 7208 lookup counting, recursion through include/redirect)
# ---------------------------------------------------------------------------
function Get-SpfTxt {
    param([string]$Domain)
    $r = Resolve-Doh -Name $Domain -Type 'TXT'
    $all = @(Get-DnsData $Domain 'TXT')
    $valid = @($all | Where-Object { $_.Trim() -match '^(?i)v=spf1(\s|$)' })
    $malformed = @($all | Where-Object { $_ -match '(?i)v=spf1' -and $_.Trim() -notmatch '^(?i)v=spf1(\s|$)' })
    return [pscustomobject]@{ Status = $r.Status; Valid = $valid; Malformed = $malformed; All = $all }
}

function Measure-SpfLookups {
    param([string]$Domain, [int]$Depth, [System.Collections.Generic.List[object]]$Tree, [System.Collections.Generic.HashSet[string]]$Visited)
    $total = 0
    if ($Depth -gt 10) { $Tree.Add([pscustomobject]@{ Depth = $Depth; Mechanism = 'depth limit'; Domain = $Domain; Lookups = 0; Note = 'Recursion depth exceeded' }); return 0 }
    [void]$Visited.Add($Domain)
    $s = Get-SpfTxt $Domain
    if ($s.Valid.Count -eq 0) {
        $Tree.Add([pscustomobject]@{ Depth = $Depth; Mechanism = 'record'; Domain = $Domain; Lookups = 0; Note = 'No SPF record (void lookup; permerror if included)' })
        return 0
    }
    if ($s.Valid.Count -gt 1) { $Tree.Add([pscustomobject]@{ Depth = $Depth; Mechanism = 'record'; Domain = $Domain; Lookups = 0; Note = 'Multiple SPF records (permerror)' }) }
    $rec = [string]$s.Valid[0]
    $terms = @($rec.Trim() -split '\s+' | Select-Object -Skip 1)
    $hasAll = @($terms | Where-Object { $_ -match '^[+\-~?]?all$' }).Count -gt 0
    foreach ($term in $terms) {
        $t = $term
        if ($t -match '^[+\-~?]') { $t = $t.Substring(1) }
        $tl = $t.ToLowerInvariant()
        if ($tl -match '^include:(.+)$') {
            $target = $Matches[1].TrimEnd('.')
            $total += 1
            $note = ''
            if ($Visited.Contains($target.ToLowerInvariant())) { $note = 'Already counted / loop' ; $Tree.Add([pscustomobject]@{ Depth = $Depth; Mechanism = $term; Domain = $Domain; Lookups = 1; Note = $note }); continue }
            $Tree.Add([pscustomobject]@{ Depth = $Depth; Mechanism = $term; Domain = $Domain; Lookups = 1; Note = $note })
            $total += Measure-SpfLookups -Domain $target.ToLowerInvariant() -Depth ($Depth + 1) -Tree $Tree -Visited $Visited
        } elseif ($tl -match '^redirect=(.+)$') {
            if ($hasAll) { $Tree.Add([pscustomobject]@{ Depth = $Depth; Mechanism = $term; Domain = $Domain; Lookups = 0; Note = 'Ignored because an all mechanism is present' }); continue }
            $target = $Matches[1].TrimEnd('.')
            $total += 1
            $Tree.Add([pscustomobject]@{ Depth = $Depth; Mechanism = $term; Domain = $Domain; Lookups = 1; Note = '' })
            if (-not $Visited.Contains($target.ToLowerInvariant())) { $total += Measure-SpfLookups -Domain $target.ToLowerInvariant() -Depth ($Depth + 1) -Tree $Tree -Visited $Visited }
        } elseif ($tl -match '^(a|mx|ptr)([:/].*)?$' -or $tl -match '^exists:') {
            $total += 1
            $note = ''
            if ($tl -match '^ptr') { $note = 'ptr is deprecated (RFC 7208 5.5)' }
            $Tree.Add([pscustomobject]@{ Depth = $Depth; Mechanism = $term; Domain = $Domain; Lookups = 1; Note = $note })
        }
    }
    return $total
}

$BroadSpfIncludes = [ordered]@{
    'amazonses.com'         = 'Amazon SES shared platform: any SES customer passes SPF for the envelope domain'
    'mailgun.org'           = 'Mailgun shared platform'
    'sendgrid.net'          = 'SendGrid shared platform'
    'servers.mcsv.net'      = 'Mailchimp shared platform'
    'mandrillapp.com'       = 'Mandrill shared platform'
    'sparkpostmail.com'     = 'SparkPost shared platform'
    'mailjet.com'           = 'Mailjet shared platform'
    'sendinblue.com'        = 'Brevo (Sendinblue) shared platform'
    'mcsv.net'              = 'Mailchimp shared platform'
    'secureserver.net'      = 'GoDaddy shared hosting mail'
    'hostgator.com'         = 'Shared web hosting'
    'bluehost.com'          = 'Shared web hosting'
    'websitewelcome.com'    = 'Shared web hosting'
}
$SharedHostingPtr = @('linode','akamai','amazonaws','googleusercontent','digitalocean','vultr','ovh','hetzner','contabo','hostgator','bluehost','dreamhost','siteground','godaddy','secureserver','cpanel','webhost','hosting','cloudfront','azurewebsites','cloudapp','herokuapp','wpengine','kinsta','crazydomains','vodafone','zealhost')

function Get-PtrName {
    param([string]$Ip)
    if ($Ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { return '' }
    $o = $Ip.Split('.')
    $rev = ('{0}.{1}.{2}.{3}.in-addr.arpa' -f $o[3], $o[2], $o[1], $o[0])
    $p = @(Get-DnsData $rev 'PTR')
    if ($p.Count -gt 0) { return ([string]$p[0]).TrimEnd('.') }
    return ''
}

function Get-MailProvider {
    param([string]$MxHost)
    $h = $MxHost.ToLowerInvariant()
    $map = [ordered]@{
        'mail.protection.outlook.com' = 'Microsoft 365 (Exchange Online Protection)'
        'mx.microsoft' = 'Microsoft 365 (Exchange Online, DANE-capable endpoint)'
        'google.com' = 'Google Workspace'; 'googlemail.com' = 'Google Workspace'
        'mimecast' = 'Mimecast'; 'pphosted.com' = 'Proofpoint'; 'ppe-hosted.com' = 'Proofpoint Essentials'
        'barracudanetworks.com' = 'Barracuda'; 'messagelabs.com' = 'Broadcom / Symantec Email Security'
        'mailcontrol.com' = 'Forcepoint'; 'sophos.com' = 'Sophos Email'; 'tmes.trendmicro' = 'Trend Micro Email Security'
        'iphmx.com' = 'Cisco Secure Email'; 'trustwave' = 'Trustwave'; 'smxemail.com' = 'SMX'
        'mailguard' = 'MailGuard'; 'zoho' = 'Zoho Mail'; 'secureserver.net' = 'GoDaddy'
        'mailgun.org' = 'Mailgun'; 'awsapps.com' = 'Amazon WorkMail'; 'amazonaws.com' = 'Amazon SES / AWS'
        'protonmail' = 'Proton Mail'; 'messagingengine.com' = 'Fastmail'; 'hornetsecurity' = 'Hornetsecurity'
        'xtra.co.nz' = 'Spark / Xtra'; 'icloud.com' = 'Apple iCloud'
    }
    foreach ($k in $map.Keys) { if ($h.Contains($k)) { return $map[$k] } }
    return 'Other / self-hosted'
}

# ---------------------------------------------------------------------------
# SMTP STARTTLS probe (TCP 25, short timeout)
# ---------------------------------------------------------------------------
function Read-SmtpResponse {
    param($Stream, $Reader)
    $lines = @()
    while ($true) {
        $line = $null
        try { $line = $Reader.ReadLine() } catch { break }
        if ($null -eq $line) { break }
        $lines += $line
        if ($line.Length -lt 4 -or $line[3] -ne '-') { break }
    }
    return ($lines -join "`n")
}

function Test-SmtpStartTls {
    param([string]$MxHost, [int]$TimeoutMs = 4000)
    $res = [ordered]@{ Host = $MxHost; Tested = $true; Reachable = $false; Banner = ''; StartTls = $false; Protocol = ''; Cipher = ''; CertSubject = ''; CertIssuer = ''; CertExpiry = ''; CertKeyType = ''; CertKeyBits = 0; CertValid = $null; CertErrors = ''; Note = '' }
    $client = [System.Net.Sockets.TcpClient]::new()
    try {
        $iar = $client.BeginConnect($MxHost, 25, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs)) { $res.Note = 'Port 25 blocked or unreachable from this host (connect timeout)'; return [pscustomobject]$res }
        $client.EndConnect($iar)
        $ns = $client.GetStream()
        $ns.ReadTimeout = $TimeoutMs; $ns.WriteTimeout = $TimeoutMs
        $enc = [System.Text.Encoding]::ASCII
        $reader = [System.IO.StreamReader]::new($ns, $enc)
        $banner = Read-SmtpResponse $ns $reader
        if ($banner -notmatch '^220') { $res.Note = 'Port 25 blocked or intercepted from this host (no SMTP banner returned)'; return [pscustomobject]$res }
        $res.Reachable = $true
        $res.Banner = ($banner -split "`n")[0]
        $cmd = $enc.GetBytes("EHLO email-security-assessment.invalid`r`n")
        $ns.Write($cmd, 0, $cmd.Length)
        $ehlo = Read-SmtpResponse $ns $reader
        $res.StartTls = ($ehlo -match '(?im)^250[ -]STARTTLS')
        if (-not $res.StartTls) { $res.Note = 'STARTTLS not advertised in EHLO response'; return [pscustomobject]$res }
        $cmd = $enc.GetBytes("STARTTLS`r`n")
        $ns.Write($cmd, 0, $cmd.Length)
        $resp = Read-SmtpResponse $ns $reader
        if ($resp -notmatch '^220') { $res.Note = 'STARTTLS command rejected: ' + $resp; return [pscustomobject]$res }
        $script:SmtpCertErrors = ''
        $cb = [System.Net.Security.RemoteCertificateValidationCallback]{ param($s, $c, $ch, $e) $script:SmtpCertErrors = [string]$e; return $true }
        $ssl = [System.Net.Security.SslStream]::new($ns, $false, $cb)
        $ssl.ReadTimeout = $TimeoutMs * 2
        $ssl.AuthenticateAsClient($MxHost)
        $res.Protocol = [string]$ssl.SslProtocol
        $cipher = ''
        try { $cipher = [string]$ssl.NegotiatedCipherSuite } catch { }
        if (-not $cipher -or $cipher -eq '0') { $cipher = ('{0} {1}-bit' -f $ssl.CipherAlgorithm, $ssl.CipherStrength) }
        $res.Cipher = $cipher
        if ($null -ne $ssl.RemoteCertificate) {
            $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($ssl.RemoteCertificate)
            $res.CertSubject = $cert.Subject; $res.CertIssuer = $cert.Issuer; $res.CertExpiry = $cert.NotAfter.ToString('yyyy-MM-dd')
            try {
                $pk = $cert.PublicKey
                $alg = [string]$pk.Oid.FriendlyName
                if (-not $alg) { $alg = [string]$pk.Oid.Value }
                $res.CertKeyType = $alg
                $bits = 0
                try { $rk = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert); if ($null -ne $rk) { $bits = $rk.KeySize } } catch { }
                if ($bits -eq 0) { try { $ek = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($cert); if ($null -ne $ek) { $bits = $ek.KeySize } } catch { } }
                if ($bits -eq 0) { try { $bits = [int]$pk.Key.KeySize } catch { } }
                $res.CertKeyBits = $bits
            } catch { }
        }
        $res.CertErrors = [string]$script:SmtpCertErrors
        $res.CertValid = ($res.CertErrors -eq '' -or $res.CertErrors -eq 'None')
        try { $q = $enc.GetBytes("QUIT`r`n"); $ssl.Write($q, 0, $q.Length) } catch { }
        try { $ssl.Close() } catch { }
    } catch {
        if ($res.Reachable) { $res.Note = 'SMTP/TLS negotiation error: ' + $_.Exception.Message }
        else { $res.Note = 'Port 25 blocked or unreachable from this host: ' + $_.Exception.Message }
    } finally {
        try { $client.Close() } catch { }
    }
    return [pscustomobject]$res
}

# ---------------------------------------------------------------------------
# Per-domain external assessment
# ---------------------------------------------------------------------------
$DefaultDkimSelectors = @('selector1','selector2','google','default','k1','k2','k3','s1','s2','dkim','mail','smtp','mailo','mandrill','sendgrid','mimecast','proofpoint','zoho','mailgun','postmark','protonmail','protonmail2','protonmail3','exclaimer','everlytic','cm','m1','m2','20230601','20221208','20210112','smtpapi','mx','email','dkim1','key1','key2','sig1','fm1','fm2','fm3','pm','mta','krs','scph0816')

function Add-ExtFinding {
    param([string]$Domain, [string]$Area, [string]$Check, [string]$Status, [string]$Control = '', [string]$Level = 'Best Practice', [string]$Evidence = '', [string]$Remediation = '', [string]$Fix = '', [string]$Priority = '')
    Add-Finding -Source External -Object $Domain -Area $Area -Check $Check -Status $Status -Control $Control -Level $Level -Evidence $Evidence -Remediation $Remediation -Fix $Fix -Priority $Priority
}

function Invoke-ExternalDomainScan {
    param([string]$Domain)
    $d = $Domain
    Write-Host ('  External checks: {0}' -f $d)
    $x = [ordered]@{ Domain = $d; Registered = $true; Role = ''; Ns = @(); Soa = ''; Dnssec = [ordered]@{}; Mx = @(); NullMx = $false; Provider = ''
        Spf = [ordered]@{}; Dmarc = [ordered]@{}; Dkim = @(); DkimProbed = 0; MtaSts = [ordered]@{}; TlsRpt = @(); Bimi = @(); Caa = @(); Tlsa = [ordered]@{}; StartTls = $null; Posture = ''; DohErrors = '' }

    # --- Existence / registration ---------------------------------------
    $soaR = Resolve-Doh $d 'SOA'
    $nsR = Resolve-Doh $d 'NS'
    if ($soaR.Status -eq -1 -and $nsR.Status -eq -1) {
        $x.Registered = $false; $x.Role = 'Unknown (DNS lookups failed)'; $x.DohErrors = $soaR.Error
        Add-ExtFinding $d 'Registration' 'DNS resolution' 'INFO' '' 'Best Practice' ('DNS-over-HTTPS lookups failed: ' + $soaR.Error) 'Re-run from a host with HTTPS access to cloudflare-dns.com or dns.google.'
        return $x
    }
    if ($soaR.Status -eq 3 -or $nsR.Status -eq 3) {
        $x.Registered = $false; $x.Role = 'Not registered (NXDOMAIN)'
        Add-ExtFinding $d 'Registration' 'Domain registered and delegated' 'WARN' 'Defensive registration' 'Best Practice' 'NXDOMAIN for SOA and NS: the domain is not registered or not delegated, so no email records can exist.' 'If this name is a likely misspelling or variant of an organisation domain, consider registering it defensively and publishing the non-sending lockdown records (null MX, v=spf1 -all, DMARC p=reject) so it cannot be used for look-alike phishing.' '' 'Low'
        return $x
    }
    $x.Ns = @(Get-DnsData $d 'NS' | ForEach-Object { $_.TrimEnd('.').ToLowerInvariant() })
    $soaD = @(Get-DnsData $d 'SOA'); if ($soaD.Count -gt 0) { $x.Soa = $soaD[0] }

    # --- DNSSEC ---------------------------------------------------------
    $ds = @(Get-DnsData $d 'DS')
    $dnskey = @(Get-DnsData $d 'DNSKEY')
    $ad = [bool]$soaR.AD
    $x.Dnssec = [ordered]@{ DS = $ds; DnskeyCount = $dnskey.Count; AD = $ad; Provider = $soaR.Provider }
    $dnssecEv = ('DS: {0}; DNSKEY: {1}; AD flag: {2} ({3})' -f $ds.Count, $dnskey.Count, $ad, $soaR.Provider)
    if ($ds.Count -gt 0 -and $ad) { Add-ExtFinding $d 'DNSSEC' 'DNSSEC signed and validating' 'PASS' 'DNSSEC' 'Recommended' $dnssecEv }
    elseif ($ds.Count -gt 0) { Add-ExtFinding $d 'DNSSEC' 'DNSSEC signed and validating' 'FAIL' 'DNSSEC' 'Recommended' $dnssecEv 'A DS record exists at the parent but responses do not validate (AD flag false). Broken DNSSEC can make the domain unresolvable for validating resolvers. Check DNSKEY/DS alignment with the DNS host and registrar immediately.' '' 'High' }
    else { Add-ExtFinding $d 'DNSSEC' 'DNSSEC signed and validating' 'WARN' 'DNSSEC' 'Recommended' $dnssecEv 'Enable DNSSEC signing at the DNS host and publish the DS record at the registrar. DNSSEC protects MX, SPF, DKIM and DMARC answers from spoofing and is a prerequisite for DANE.' '' 'Medium' }

    # --- MX ---------------------------------------------------------------
    $mxRaw = @(Get-DnsData $d 'MX')
    $mx = @()
    foreach ($m in $mxRaw) {
        $parts = $m.Trim() -split '\s+'
        if ($parts.Count -ge 2) { $mx += [pscustomobject]@{ Preference = [int]$parts[0]; Host = $parts[1].TrimEnd('.').ToLowerInvariant() } }
    }
    $mx = @($mx | Sort-Object Preference, Host)
    $x.Mx = $mx
    $x.NullMx = ($mx.Count -eq 1 -and ($mx[0].Host -eq '' -or $mx[0].Host -eq '.') )
    if ($mx.Count -ge 1 -and @($mx | Where-Object { $_.Host -eq '' }).Count -gt 0) { $x.NullMx = $true }
    $receives = ($mx.Count -gt 0 -and -not $x.NullMx)
    $providers = @()
    if ($receives) { foreach ($m in $mx) { $pv = Get-MailProvider $m.Host; if ($providers -notcontains $pv) { $providers += $pv } } }
    $x.Provider = ($providers -join ' + ')
    $mxEv = (@($mx | ForEach-Object { '{0} {1}' -f $_.Preference, $(if ($_.Host) { $_.Host } else { '.' }) }) -join '; ')

    # --- SPF ------------------------------------------------------------
    $spfT = Get-SpfTxt $d
    $spf = [ordered]@{ Records = $spfT.Valid; Malformed = $spfT.Malformed; Lookups = 0; Tree = @(); AllQualifier = ''; Broad = @(); HostingIps = @(); WideRanges = @(); Senders = $false }
    $spfRec = ''
    if ($spfT.Valid.Count -ge 1) { $spfRec = [string]$spfT.Valid[0] }
    if ($spfRec) {
        $tree = [System.Collections.Generic.List[object]]::new()
        $visited = [System.Collections.Generic.HashSet[string]]::new()
        $spf.Lookups = Measure-SpfLookups -Domain $d -Depth 0 -Tree $tree -Visited $visited
        $spf.Tree = @($tree)
        $terms = @($spfRec.Trim() -split '\s+' | Select-Object -Skip 1)
        $allTerm = @($terms | Where-Object { $_ -match '^[+\-~?]?all$' })
        if ($allTerm.Count -gt 0) { $q = $allTerm[0].Substring(0, 1); if ($q -eq 'a') { $q = '+' }; $spf.AllQualifier = $q + 'all' }
        elseif (@($terms | Where-Object { $_ -match '^(?i)redirect=' }).Count -gt 0) { $spf.AllQualifier = 'redirect' }
        $spf.Senders = (@($terms | Where-Object { $_ -notmatch '^[+\-~?]?all$' -and $_ -notmatch '^(?i)exp=' }).Count -gt 0)
        foreach ($t in $terms) {
            $tl = ($t -replace '^[+\-~?]', '').ToLowerInvariant()
            if ($tl -match '^include:(.+)$') {
                $inc = $Matches[1]
                foreach ($k in $BroadSpfIncludes.Keys) { if ($inc -eq $k -or $inc.EndsWith('.' + $k)) { $spf.Broad += ('include:{0} ({1})' -f $inc, $BroadSpfIncludes[$k]) } }
            } elseif ($tl -match '^ip4:(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d+))?$') {
                $ip = $Matches[1]; $cidr = 32; if ($Matches[2]) { $cidr = [int]$Matches[2] }
                if ($cidr -lt 24) { $spf.WideRanges += ('ip4:{0}/{1}' -f $ip, $cidr) }
                if ($cidr -eq 32 -and $spf.HostingIps.Count -lt 12) {
                    $ptr = Get-PtrName $ip
                    foreach ($pat in $SharedHostingPtr) { if ($ptr -and $ptr.ToLowerInvariant().Contains($pat)) { $spf.HostingIps += ('{0} (PTR {1})' -f $t, $ptr); break } }
                }
            } elseif ($tl -match '^ip6:[^/]+/(\d+)$') {
                if ([int]$Matches[1] -lt 48) { $spf.WideRanges += $t }
            } elseif ($tl -match '^a(?::([^/]+))?(?:/\d+)?$') {
                $ah = $d; if ($Matches[1]) { $ah = $Matches[1] }
                foreach ($ip in @(Get-DnsData $ah 'A' | Select-Object -First 2)) {
                    $ptr = Get-PtrName $ip
                    foreach ($pat in $SharedHostingPtr) { if ($ptr -and $ptr.ToLowerInvariant().Contains($pat)) { $spf.HostingIps += ('{0} -> {1} (PTR {2})' -f $t, $ip, $ptr); break } }
                }
            }
        }
    }
    $x.Spf = $spf

    # --- DKIM -----------------------------------------------------------
    $selectors = @($DefaultDkimSelectors)
    foreach ($s in @($DkimSelectors)) { if ($s -and ($selectors -notcontains $s.ToLowerInvariant())) { $selectors += $s.ToLowerInvariant() } }
    $dkimFound = @()
    $dkR = Resolve-Doh ('_domainkey.' + $d) 'TXT'
    foreach ($sel in $selectors) {
        $name = $sel + '._domainkey.' + $d
        $r = Resolve-Doh $name 'TXT'
        if ($r.Status -ne 0) { continue }
        $chain = @(Get-CnameChain $name)
        $txt = @(Get-DnsData $name 'TXT' | Where-Object { $_ -match '(?i)(^|;)\s*p=' -or $_ -match '(?i)v=DKIM1' })
        if ($txt.Count -gt 0) {
            $ki = Get-DkimKeyInfo ([string]$txt[0])
            $dkimFound += [pscustomobject]@{ Selector = $sel; Cname = ($chain -join ' -> '); KeyType = $ki.KeyType; Bits = $ki.Bits; Label = $ki.Label; Record = [string]$txt[0] }
        } elseif ($chain.Count -gt 0) {
            $dkimFound += [pscustomobject]@{ Selector = $sel; Cname = ($chain -join ' -> '); KeyType = 'Missing'; Bits = 0; Label = 'CNAME target has no DKIM key'; Record = '' }
        }
    }
    $x.Dkim = $dkimFound
    $x.DkimProbed = $selectors.Count
    $liveKeys = @($dkimFound | Where-Object { $_.KeyType -eq 'RSA' -or $_.KeyType -eq 'Ed25519' })

    # --- Mail role ------------------------------------------------------
    $sends = ($spf.Senders -or $liveKeys.Count -gt 0)
    if ($receives -and $sends) { $x.Role = 'Sends and receives' }
    elseif ($receives) { $x.Role = 'Receives (no authorised senders published)' }
    elseif ($sends) { $x.Role = 'Send-only (no inbound MX)' }
    else { $x.Role = 'Non-mail (website or parked)' }
    $nonMail = (-not $receives -and -not $sends)

    # --- MX findings ----------------------------------------------------
    if ($x.NullMx) {
        Add-ExtFinding $d 'MX' 'MX records' 'PASS' 'Non-sending domain lockdown' 'Best Practice' ('Null MX published (RFC 7505): ' + $mxEv)
    } elseif ($receives) {
        if ($providers.Count -eq 1 -and $providers[0] -ne 'Other / self-hosted') {
            Add-ExtFinding $d 'MX' 'Inbound mail via centralised gateway' 'PASS' '15.2.46.C.02' 'SHOULD' ('MX: {0}. Single recognised mail gateway/provider: {1}' -f $mxEv, $x.Provider)
        } else {
            Add-ExtFinding $d 'MX' 'MX records and mail provider' 'INFO' '15.2.46.C.02' 'SHOULD' ('MX: {0}. Provider: {1}' -f $mxEv, $x.Provider)
        }
        if ($providers.Count -gt 1) {
            Add-ExtFinding $d 'MX' 'Backup MX held to the same standard' 'WARN' '15.2.46.C.03' 'SHOULD' ('MX hosts span different providers: ' + $x.Provider) 'Confirm every secondary MX enforces the same filtering, TLS and DMARC handling as the primary, or remove it. Attackers target weaker backup MX hosts to bypass filtering.'
        } else {
            Add-ExtFinding $d 'MX' 'Backup MX held to the same standard' 'PASS' '15.2.46.C.03' 'SHOULD' ('All MX hosts belong to one provider: ' + $x.Provider)
        }
    } else {
        Add-ExtFinding $d 'MX' 'Null MX on a domain that receives no mail' 'WARN' 'Non-sending domain lockdown' 'Best Practice' 'No MX records. Without a null MX, senders fall back to the A record and may try to deliver mail to the web server.' 'Publish a null MX (RFC 7505) to state that the domain accepts no email.' ('{0}.  IN  MX  0 .' -f $d) 'Medium'
    }

    # --- SPF findings -----------------------------------------------------
    $spfFixNonMail = ('{0}.  IN  TXT  "v=spf1 -all"' -f $d)
    if ($spfT.Valid.Count -eq 0 -and $spfT.Malformed.Count -gt 0) {
        $ev = 'Malformed SPF record ignored by receivers: "' + ($spfT.Malformed -join '" | "') + '"'
        $fixRec = ($spfT.Malformed[0] -replace '^.*?(?i)(v=spf1)', 'v=spf1').Trim()
        Add-ExtFinding $d 'SPF' 'Valid SPF record published' 'FAIL' '15.2.49.C.02' 'MUST' $ev 'The TXT record contains v=spf1 but does not start with it (for example a leading domain name pasted into the value), so receivers treat the domain as having no SPF. Replace the TXT value so it starts with v=spf1.' ('{0}.  IN  TXT  "{1}"' -f $d, $fixRec) 'High'
        Add-ExtFinding $d 'SPF' 'SPF syntax follows RFC 7208' 'FAIL' '15.2.49.C.03' 'SHOULD' $ev 'Correct the SPF syntax as above, then re-test.'
    } elseif ($spfT.Valid.Count -eq 0) {
        if ($nonMail -or -not $sends) {
            Add-ExtFinding $d 'SPF' 'SPF record published' 'FAIL' '15.2.49.C.02' 'MUST' 'No SPF record. Anyone can send email that passes as this domain at SPF level.' 'Publish an SPF record. For a domain that sends no email, use a hard-fail record that authorises nothing.' $spfFixNonMail 'High'
        } else {
            Add-ExtFinding $d 'SPF' 'SPF record published' 'FAIL' '15.2.49.C.02' 'MUST' 'No SPF record although the domain sends or receives mail.' 'Publish an SPF record listing every authorised sending service and ending in -all.' ('{0}.  IN  TXT  "v=spf1 include:<your-mail-provider> -all"' -f $d) 'High'
        }
    } else {
        if ($spfT.Valid.Count -gt 1) {
            Add-ExtFinding $d 'SPF' 'Single SPF record' 'FAIL' '15.2.49.C.03' 'SHOULD' ('{0} SPF records found (RFC 7208 permerror): {1}' -f $spfT.Valid.Count, ($spfT.Valid -join ' | ')) 'Merge into one TXT record starting with v=spf1. Multiple SPF records cause a permanent error and SPF fails for all mail.' '' 'High'
        }
        $q = $spf.AllQualifier
        $qEv = ('Record: {0}' -f $spfRec)
        switch ($q) {
            '-all' { Add-ExtFinding $d 'SPF' 'SPF fail qualifier (-all)' 'PASS' '15.2.49.C.02' 'MUST' $qEv }
            '~all' { Add-ExtFinding $d 'SPF' 'SPF fail qualifier (-all)' 'WARN' '15.2.49.C.02' 'MUST' $qEv 'The record ends in ~all (soft fail). NZISM expects a hard fail qualifier. Once all senders are listed and DMARC reports are clean, change ~all to -all.' ($spfRec -replace '~all', '-all') }
            '?all' { Add-ExtFinding $d 'SPF' 'SPF fail qualifier (-all)' 'FAIL' '15.2.49.C.02' 'MUST' $qEv 'The record ends in ?all (neutral), which gives no protection. Change to -all.' ($spfRec -replace '\?all', '-all') }
            '+all' { Add-ExtFinding $d 'SPF' 'SPF fail qualifier (-all)' 'FAIL' '15.2.49.C.02' 'MUST' $qEv 'The record ends in +all, which authorises every server on the internet to send as this domain. Change to -all immediately.' ($spfRec -replace '\+all', '-all') 'Critical' }
            'redirect' { Add-ExtFinding $d 'SPF' 'SPF fail qualifier (-all)' 'INFO' '15.2.49.C.02' 'MUST' ($qEv + ' (qualifier inherited through redirect=)') }
            default { Add-ExtFinding $d 'SPF' 'SPF fail qualifier (-all)' 'FAIL' '15.2.49.C.02' 'MUST' ($qEv + ' (no all mechanism, so unlisted senders get a neutral result)') 'Add -all as the last mechanism.' ($spfRec.Trim() + ' -all') }
        }
        $lEv = ('{0} DNS-querying terms counted recursively (RFC 7208 limit 10)' -f $spf.Lookups)
        if ($spf.Lookups -gt 10) { Add-ExtFinding $d 'SPF' 'SPF lookup count within RFC 7208 limit' 'FAIL' '15.2.49.C.03' 'SHOULD' $lEv 'Over 10 lookups causes permerror and SPF fails for all mail. Remove unused includes, replace includes with ip4/ip6 ranges where stable, or use subdomains for bulk senders.' '' 'High' }
        elseif ($spf.Lookups -ge 8) { Add-ExtFinding $d 'SPF' 'SPF lookup count within RFC 7208 limit' 'WARN' '15.2.49.C.03' 'SHOULD' $lEv 'Close to the 10-lookup limit; a provider adding nested includes could break SPF. Trim unused includes.' }
        else { Add-ExtFinding $d 'SPF' 'SPF lookup count within RFC 7208 limit' 'PASS' '15.2.49.C.03' 'SHOULD' $lEv }
        if ($spf.Broad.Count -gt 0) {
            Add-ExtFinding $d 'SPF' 'No broad shared-platform includes' 'WARN' '15.2.46.C.02' 'SHOULD' ($spf.Broad -join '; ') 'Shared sending platforms authorise every customer of that platform. Confirm the service is still used; prefer sending from a dedicated subdomain with custom MAIL FROM, and rely on aligned DKIM so DMARC does not depend on the shared SPF include.'
        }
        if ($spf.HostingIps.Count -gt 0 -or $spf.WideRanges.Count -gt 0) {
            Add-ExtFinding $d 'SPF' 'No shared hosting IPs or wide ranges' 'WARN' '15.2.46.C.02' 'SHOULD' ((@($spf.HostingIps) + @($spf.WideRanges)) -join '; ') 'SPF authorises shared or cloud hosting addresses or wide IP ranges. Anyone else on that host or range could send as the domain. Confirm each entry is needed; route website and application mail through the central mail service or a dedicated relay.'
        }
    }

    # --- DMARC -------------------------------------------------------------
    $dm = [ordered]@{ Record = ''; Records = @(); Tags = [ordered]@{}; InheritedFrom = ''; ExternalAuth = @() }
    $dmRecs = @(Get-DnsData ('_dmarc.' + $d) 'TXT' | Where-Object { $_.Trim() -match '^(?i)v=DMARC1' })
    if ($dmRecs.Count -eq 0) {
        foreach ($pd in @(Get-ParentDomains $d)) {
            $pr = @(Get-DnsData ('_dmarc.' + $pd) 'TXT' | Where-Object { $_.Trim() -match '^(?i)v=DMARC1' })
            if ($pr.Count -gt 0) { $dmRecs = $pr; $dm.InheritedFrom = $pd; break }
        }
    }
    $dm.Records = $dmRecs
    $dmFixNonMail = ('_dmarc.{0}.  IN  TXT  "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:dmarc-reports@<monitored-domain>"' -f $d)
    $dmFixMail = ('_dmarc.{0}.  IN  TXT  "v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:dmarc-reports@{0}; ruf=mailto:dmarc-forensic@{0}; fo=1"' -f $d)
    if ($dmRecs.Count -eq 0) {
        Add-ExtFinding $d 'DMARC' 'DMARC record with p=reject' 'FAIL' '15.2.36.C.02' 'MUST' 'No DMARC record at _dmarc.' 'Publish DMARC. Sending domains: start at p=none with reporting, fix alignment, then move to quarantine and reject. Non-sending domains: publish p=reject straight away.' $(if ($sends) { $dmFixMail } else { $dmFixNonMail }) 'High'
        Add-ExtFinding $d 'DMARC' 'DMARC aggregate and failure reporting' 'FAIL' '15.2.36.C.05' 'SHOULD' 'No DMARC record, so no reports are generated.' 'Add rua= (and optionally ruf=) addresses that are monitored.'
        Add-ExtFinding $d 'DMARC' 'DMARC reports received and reviewed' 'FAIL' '15.2.36.C.04' 'MUST' 'No DMARC reporting is possible without a DMARC record.' 'Publish DMARC with rua= and assign an owner to review reports regularly.'
    } else {
        $dm.Record = [string]$dmRecs[0]
        $tags = ConvertFrom-TagList $dm.Record
        $dm.Tags = $tags
        $ev = 'Record: ' + $dm.Record
        if ($dm.InheritedFrom) { $ev += (' (inherited from organisational domain {0})' -f $dm.InheritedFrom) }
        if ($dmRecs.Count -gt 1) { Add-ExtFinding $d 'DMARC' 'Single DMARC record' 'FAIL' '15.2.36.C.01' 'MUST' ('{0} DMARC records found; receivers ignore DMARC when more than one exists.' -f $dmRecs.Count) 'Remove the duplicate so exactly one DMARC record remains.' '' 'High' }
        else { Add-ExtFinding $d 'DMARC' 'DMARC published and well-formed' 'PASS' '15.2.36.C.01' 'MUST' $ev }
        $p = ([string]$tags['p']).ToLowerInvariant()
        $spol = $p; if ($tags.Contains('sp')) { $spol = ([string]$tags['sp']).ToLowerInvariant() }
        $pct = 100; if ($tags.Contains('pct')) { try { $pct = [int]$tags['pct'] } catch { } }
        if ($p -eq 'reject') { Add-ExtFinding $d 'DMARC' 'DMARC record with p=reject' 'PASS' '15.2.36.C.02' 'MUST' $ev }
        elseif ($p -eq 'quarantine') { Add-ExtFinding $d 'DMARC' 'DMARC record with p=reject' 'WARN' '15.2.36.C.02' 'MUST' $ev 'Policy is quarantine. NZISM requires p=reject; move to reject once reports show all legitimate mail aligns.' ($dm.Record -replace '(?i)p=quarantine', 'p=reject') 'High' }
        else { Add-ExtFinding $d 'DMARC' 'DMARC record with p=reject' 'FAIL' '15.2.36.C.02' 'MUST' $ev 'Policy is none (monitor only), so spoofed mail is still delivered. Work through the reports and move to quarantine, then reject.' ($dm.Record -replace '(?i)p=none', 'p=reject') 'High' }
        if ($pct -lt 100) { Add-ExtFinding $d 'DMARC' 'DMARC applied to 100% of mail' 'WARN' '15.2.36.C.02' 'MUST' ('pct=' + $pct) 'Remove pct= or set pct=100 so the policy applies to all failing mail.' }
        if ($p -eq 'reject' -and $spol -ne 'reject') { Add-ExtFinding $d 'DMARC' 'Subdomain policy (sp=) as strong as p=' 'WARN' '15.2.36.C.02' 'MUST' ('sp=' + $spol) 'Set sp=reject so non-existent and unused subdomains cannot be spoofed.' }
        $rua = @(); if ($tags.Contains('rua')) { $rua = @(([string]$tags['rua']) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
        $ruf = @(); if ($tags.Contains('ruf')) { $ruf = @(([string]$tags['ruf']) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
        if ($rua.Count -gt 0 -and $ruf.Count -gt 0) { Add-ExtFinding $d 'DMARC' 'DMARC aggregate and failure reporting' 'PASS' '15.2.36.C.05' 'SHOULD' ('rua=' + ($rua -join ',') + '; ruf=' + ($ruf -join ',')) }
        elseif ($rua.Count -gt 0) { Add-ExtFinding $d 'DMARC' 'DMARC aggregate and failure reporting' 'WARN' '15.2.36.C.05' 'SHOULD' ('rua=' + ($rua -join ',') + '; no ruf=') 'Aggregate reports are configured. Add ruf= for failure reports if a suitable mailbox exists (many receivers do not send them, so this is low priority).' '' 'Low' }
        else { Add-ExtFinding $d 'DMARC' 'DMARC aggregate and failure reporting' 'FAIL' '15.2.36.C.05' 'SHOULD' 'No rua= or ruf= tags.' 'Add rua=mailto:<monitored mailbox or DMARC reporting service>.' ('_dmarc.{0}.  IN  TXT  "{1}; rua=mailto:dmarc-reports@{0}"' -f $d, $dm.Record.TrimEnd(';', ' ')) }
        if ($rua.Count -gt 0) { Add-ExtFinding $d 'DMARC' 'DMARC reports received and reviewed' 'INFO' '15.2.36.C.04' 'MUST' ('Reports go to ' + ($rua -join ', ') + '. Review frequency is a process question and cannot be verified externally.') 'Confirm a named owner reviews DMARC aggregate reports at least monthly.' }
        else { Add-ExtFinding $d 'DMARC' 'DMARC reports received and reviewed' 'FAIL' '15.2.36.C.04' 'MUST' 'No rua= so no aggregate reports can be reviewed.' 'Add rua= and assign an owner to review reports regularly.' }
        foreach ($u in (@($rua) + @($ruf))) {
            $rd = Get-DomainPart $u
            if (-not $rd -or (Test-SameOrgDomain $rd $d)) { continue }
            $authName = $d + '._report._dmarc.' + $rd
            $auth = @(Get-DnsData $authName 'TXT' | Where-Object { $_ -match '(?i)v=DMARC1' })
            $wild = @(Get-DnsData ('*._report._dmarc.' + $rd) 'TXT' | Where-Object { $_ -match '(?i)v=DMARC1' })
            $ok = ($auth.Count -gt 0 -or $wild.Count -gt 0)
            $dm.ExternalAuth += [pscustomobject]@{ Address = $u; Domain = $rd; Authorised = $ok }
            if ($ok) { Add-ExtFinding $d 'DMARC' 'External report destination authorised' 'PASS' '15.2.36.C.05' 'SHOULD' ('{0} authorised via {1}' -f $u, $authName) }
            else { Add-ExtFinding $d 'DMARC' 'External report destination authorised' 'FAIL' '15.2.36.C.05' 'SHOULD' ('{0}: no v=DMARC1 record at {1} (RFC 7489 7.1), so receivers will not send these reports.' -f $u, $authName) ('Ask the owner of ' + $rd + ' to publish the authorisation record, or use an address in the same organisational domain.') ('{0}.  IN  TXT  "v=DMARC1"' -f $authName) }
        }
    }
    $x.Dmarc = $dm

    # --- DKIM findings ----------------------------------------------------
    $dkimEv = (@($dkimFound | ForEach-Object { '{0}: {1}{2}' -f $_.Selector, $_.Label, $(if ($_.Cname) { ' (CNAME ' + $_.Cname + ')' } else { '' }) }) -join '; ')
    if ($liveKeys.Count -gt 0) {
        Add-ExtFinding $d 'DKIM' 'DKIM public keys published' 'PASS' '15.2.50.C.01' 'MUST' ('{0} of {1} probed selectors found: {2}' -f $dkimFound.Count, $selectors.Count, $dkimEv)
    } elseif ($sends -or $receives) {
        Add-ExtFinding $d 'DKIM' 'DKIM public keys published' 'WARN' '15.2.50.C.01' 'MUST' ('No DKIM key found on {0} common selectors. {1}' -f $selectors.Count, $dkimEv) 'Confirm every sending service DKIM-signs with this domain (check message headers or DMARC reports for the selector). Some services use random selector names that cannot be discovered by probing.' '' 'Medium'
    } else {
        Add-ExtFinding $d 'DKIM' 'DKIM public keys published' 'INFO' '15.2.50.C.01' 'MUST' 'Non-mail domain: no DKIM keys expected.' 'Optional: publish a null DKIM key (*._domainkey TXT "v=DKIM1; p=") to make the non-sending status explicit.'
    }
    foreach ($k in $dkimFound) {
        if ($k.KeyType -eq 'RSA' -and $k.Bits -gt 0 -and $k.Bits -lt 2048) {
            Add-ExtFinding $d 'DKIM' ('DKIM RSA key length 2048-bit minimum ({0})' -f $k.Selector) 'WARN' '17.2.12.C.06' 'SHOULD' ('{0}: RSA {1}-bit. NZISM v4.0 lists RSA 2048, 3072 or 4096 as acceptable; 3072 is recommended.' -f $k.Selector, $k.Bits) 'Replace this selector with an RSA key of at least 2048 bits. 3072 is NZISM-recommended, but Microsoft 365 does not currently support 3072-bit DKIM keys (only 1024 and 2048), so 2048 is the maximum available there. In Microsoft 365: Rotate-DkimSigningConfig -KeySize 2048 -Identity <domain> (rotates the inactive selector; run again after the rotation completes for the other selector).' '' 'Medium'
        } elseif ($k.KeyType -eq 'RSA' -and $k.Bits -ge 2048 -and $k.Bits -lt 3072) {
            Add-ExtFinding $d 'DKIM' ('DKIM RSA key length ({0})' -f $k.Selector) 'PASS' '17.2.12.C.06' 'SHOULD' ('{0}: RSA {1}-bit (acceptable in NZISM v4.0; 3072 recommended). Classical RSA is not quantum safe and is listed as disallowed after 2035 (planning note; DKIM has no standardised post-quantum replacement yet).' -f $k.Selector, $k.Bits)
        } elseif ($k.KeyType -eq 'RSA' -and $k.Bits -ge 3072) {
            Add-ExtFinding $d 'DKIM' ('DKIM RSA key length ({0})' -f $k.Selector) 'PASS' '17.2.12.C.06' 'SHOULD' ('{0}: RSA {1}-bit (meets the NZISM v4.0 recommended 3072). Not quantum safe; classical algorithms listed as disallowed after 2035.' -f $k.Selector, $k.Bits)
        } elseif ($k.KeyType -eq 'Ed25519') {
            Add-ExtFinding $d 'DKIM' ('DKIM EdDSA curve ({0})' -f $k.Selector) 'PASS' '17.2.12.C.05' 'SHOULD' ('{0}: Ed25519 (an approved EdDSA curve in NZISM v4.0). Not quantum safe; disallowed after 2035. Note that some receivers do not verify Ed25519 DKIM signatures.' -f $k.Selector)
        } elseif ($k.KeyType -eq 'Missing') {
            Add-ExtFinding $d 'DKIM' ('DKIM selector resolves ({0})' -f $k.Selector) 'WARN' '15.2.50.C.01' 'MUST' ('{0}: CNAME {1} has no key at the target' -f $k.Selector, $k.Cname) 'The selector CNAME points to a target with no DKIM key. If this is the inactive Microsoft 365 selector it may be awaiting rotation; otherwise fix or remove the CNAME.' '' 'Low'
        } elseif ($k.KeyType -eq 'Invalid' -or $k.KeyType -eq 'Unknown') {
            Add-ExtFinding $d 'DKIM' ('DKIM key valid ({0})' -f $k.Selector) 'WARN' '15.2.50.C.01' 'MUST' ('{0}: {1}' -f $k.Selector, $k.Label) 'Republish the DKIM public key exactly as supplied by the sending service.'
        }
    }
    $spfOk = ($spfT.Valid.Count -eq 1)
    if ($sends) {
        if ($spfOk -and $liveKeys.Count -gt 0) { Add-ExtFinding $d 'DKIM' 'DKIM used together with SPF' 'PASS' '15.2.50.C.02' 'MUST' 'Valid SPF and DKIM keys both published.' }
        elseif ($liveKeys.Count -gt 0) { Add-ExtFinding $d 'DKIM' 'DKIM used together with SPF' 'WARN' '15.2.50.C.02' 'MUST' 'DKIM keys published but SPF is missing or invalid.' 'Fix SPF so both mechanisms protect the domain.' }
        elseif ($spfOk) { Add-ExtFinding $d 'DKIM' 'DKIM used together with SPF' 'WARN' '15.2.50.C.02' 'MUST' 'SPF published but no DKIM key found externally.' 'Enable DKIM signing for every sending service.' }
        else { Add-ExtFinding $d 'DKIM' 'DKIM used together with SPF' 'FAIL' '15.2.50.C.02' 'MUST' 'Neither a valid SPF record nor DKIM keys were found.' 'Publish SPF and enable DKIM signing.' }
    }

    # --- MTA-STS / TLS-RPT --------------------------------------------------
    $ms = [ordered]@{ Txt = @(); PolicyUrl = ('https://mta-sts.{0}/.well-known/mta-sts.txt' -f $d); HttpStatus = 0; Location = ''; Error = ''; Policy = ''; Version = ''; Mode = ''; MxPatterns = @(); MaxAge = '' }
    $ms.Txt = @(Get-DnsData ('_mta-sts.' + $d) 'TXT' | Where-Object { $_ -match '(?i)v=STSv1' })
    $tlsrpt = @(Get-DnsData ('_smtp._tls.' + $d) 'TXT' | Where-Object { $_ -match '(?i)v=TLSRPTv1' })
    $x.TlsRpt = $tlsrpt
    if ($ms.Txt.Count -gt 0 -or $receives) {
        $h = Invoke-HttpGet -Url $ms.PolicyUrl -AllowRedirect $false -TimeoutMs 10000
        $ms.HttpStatus = $h.StatusCode; $ms.Location = $h.Location; $ms.Error = $h.Error
        if ($h.StatusCode -eq 200) {
            $ms.Policy = $h.Body
            foreach ($line in ($h.Body -split "`r?`n")) {
                if ($line -match '^\s*version\s*:\s*(\S+)') { $ms.Version = $Matches[1] }
                elseif ($line -match '^\s*mode\s*:\s*(\S+)') { $ms.Mode = $Matches[1].ToLowerInvariant() }
                elseif ($line -match '^\s*mx\s*:\s*(\S+)') { $ms.MxPatterns += $Matches[1].ToLowerInvariant() }
                elseif ($line -match '^\s*max_age\s*:\s*(\d+)') { $ms.MaxAge = $Matches[1] }
            }
        }
    }
    $x.MtaSts = $ms
    $msFix = ("_mta-sts.{0}.  IN  TXT  ""v=STSv1; id=$(Get-Date -Format 'yyyyMMdd')01""`n_smtp._tls.{0}.  IN  TXT  ""v=TLSRPTv1; rua=mailto:tls-reports@{0}""`n`n# Serve over HTTPS (valid certificate, HTTP 200, no redirect) at:`n# https://mta-sts.{0}/.well-known/mta-sts.txt`nversion: STSv1`nmode: enforce`n{1}`nmax_age: 604800" -f $d, ((@($mx | Where-Object { $_.Host } | ForEach-Object { 'mx: ' + $_.Host }) -join "`n")))
    if (-not $receives) {
        Add-ExtFinding $d 'MTA-STS' 'MTA-STS policy' 'INFO' '15.2.48.C.01' 'SHOULD' 'Not applicable: the domain receives no email.'
    } elseif ($ms.Txt.Count -eq 0) {
        Add-ExtFinding $d 'MTA-STS' 'MTA-STS policy' 'WARN' '15.2.48.C.01' 'SHOULD' 'No _mta-sts TXT record.' 'Publish MTA-STS (testing mode first, then enforce) together with TLS-RPT so sending servers require TLS to your MX.' $msFix
    } else {
        $txtEv = '_mta-sts TXT "' + $ms.Txt[0] + '"'
        if ($ms.HttpStatus -ge 300 -and $ms.HttpStatus -lt 400) {
            Add-ExtFinding $d 'MTA-STS' 'MTA-STS policy retrievable without redirect' 'FAIL' '15.2.48.C.01' 'SHOULD' ('{0}; {1} returned HTTP {2} redirect to {3}. RFC 8461 section 3.3 says senders must not follow redirects, so the policy is never applied.' -f $txtEv, $ms.PolicyUrl, $ms.HttpStatus, $ms.Location) 'Serve the policy file directly at https://mta-sts.<domain>/.well-known/mta-sts.txt with HTTP 200, text/plain and a valid certificate for the mta-sts host name. Remove the redirect (often a web server or CDN www/HTTPS rewrite rule).' $msFix 'High'
        } elseif ($ms.HttpStatus -ne 200) {
            Add-ExtFinding $d 'MTA-STS' 'MTA-STS policy retrievable without redirect' 'FAIL' '15.2.48.C.01' 'SHOULD' ('{0}; policy fetch failed: HTTP {1} {2}' -f $txtEv, $ms.HttpStatus, $ms.Error) 'Publish the policy file over HTTPS with a valid certificate for the mta-sts host name.' $msFix 'High'
        } else {
            $polEv = ('{0}; policy version={1}, mode={2}, mx={3}, max_age={4}' -f $txtEv, $ms.Version, $ms.Mode, ($ms.MxPatterns -join ','), $ms.MaxAge)
            if ($ms.Mode -eq 'enforce') { Add-ExtFinding $d 'MTA-STS' 'MTA-STS policy in enforce mode' 'PASS' '15.2.48.C.01' 'SHOULD' $polEv }
            else { Add-ExtFinding $d 'MTA-STS' 'MTA-STS policy in enforce mode' 'WARN' '15.2.48.C.01' 'SHOULD' $polEv 'Move the policy from testing/none to mode: enforce once TLS-RPT reports are clean, and bump the id in the TXT record.' }
            $uncovered = @()
            foreach ($m in $mx) {
                if (-not $m.Host) { continue }
                $cov = $false
                foreach ($pat in $ms.MxPatterns) {
                    if ($pat.StartsWith('*.')) { if ($m.Host.EndsWith($pat.Substring(1)) -and ($m.Host.Split('.').Count -eq $pat.Split('.').Count)) { $cov = $true } }
                    elseif ($m.Host -eq $pat) { $cov = $true }
                }
                if (-not $cov) { $uncovered += $m.Host }
            }
            if ($uncovered.Count -gt 0) { Add-ExtFinding $d 'MTA-STS' 'MTA-STS mx patterns cover all MX hosts' 'FAIL' '15.2.48.C.01' 'SHOULD' ('Not covered: ' + ($uncovered -join ', ')) 'Add an mx: line for every MX host, otherwise enforcing senders will refuse delivery to it.' '' 'High' }
            if ($ms.MaxAge -and [int64]$ms.MaxAge -lt 86400) { Add-ExtFinding $d 'MTA-STS' 'MTA-STS max_age' 'WARN' '15.2.48.C.01' 'SHOULD' ('max_age=' + $ms.MaxAge) 'Use max_age of at least 604800 (one week).' }
        }
    }
    if ($receives) {
        if ($tlsrpt.Count -gt 0) { Add-ExtFinding $d 'TLS-RPT' 'TLS reporting (TLS-RPT)' 'PASS' '15.2.48.C.03' 'SHOULD' ('_smtp._tls TXT "' + $tlsrpt[0] + '"') }
        else { Add-ExtFinding $d 'TLS-RPT' 'TLS reporting (TLS-RPT)' 'WARN' '15.2.48.C.03' 'SHOULD' 'No _smtp._tls TXT record.' 'Publish TLS-RPT so TLS delivery failures are reported.' ('_smtp._tls.{0}.  IN  TXT  "v=TLSRPTv1; rua=mailto:tls-reports@{0}"' -f $d) 'Low' }
    }

    # --- CAA, BIMI, DANE --------------------------------------------------
    $x.Caa = @(Get-DnsData $d 'CAA' | ForEach-Object { ConvertFrom-CaaData $_ })
    if ($x.Caa.Count -gt 0) { Add-ExtFinding $d 'CAA' 'CAA records restrict certificate issuers' 'PASS' 'Certificate authority authorisation' 'Best Practice' ($x.Caa -join '; ') }
    else { Add-ExtFinding $d 'CAA' 'CAA records restrict certificate issuers' 'WARN' 'Certificate authority authorisation' 'Best Practice' 'No CAA records: any public CA may issue certificates (including for mta-sts and autodiscover hosts).' 'Publish CAA records for the CAs actually used.' ('{0}.  IN  CAA  0 issue "letsencrypt.org"' -f $d) 'Low' }
    $x.Bimi = @(Get-DnsData ('default._bimi.' + $d) 'TXT' | Where-Object { $_ -match '(?i)v=BIMI1' })
    if ($x.Bimi.Count -gt 0) { Add-ExtFinding $d 'BIMI' 'BIMI record' 'PASS' 'Brand indicators' 'Best Practice' ('default._bimi TXT "' + $x.Bimi[0] + '"') }
    elseif ($receives -or $sends) { Add-ExtFinding $d 'BIMI' 'BIMI record' 'INFO' 'Brand indicators' 'Best Practice' 'No BIMI record (optional; requires DMARC enforcement).' }
    if ($receives) {
        $pmx = ($mx | Where-Object { $_.Host } | Select-Object -First 1).Host
        $tlsaName = '_25._tcp.' + $pmx
        $tl = @(Get-DnsData $tlsaName 'TLSA')
        $x.Tlsa = [ordered]@{ Name = $tlsaName; Records = $tl }
        if ($tl.Count -gt 0 -and $ad) { Add-ExtFinding $d 'DANE' 'DANE TLSA on primary MX' 'PASS' 'DANE' 'Recommended' ($tlsaName + ': ' + ($tl -join '; ')) }
        elseif ($tl.Count -gt 0) { Add-ExtFinding $d 'DANE' 'DANE TLSA on primary MX' 'INFO' 'DANE' 'Recommended' ($tlsaName + ' published but the zone does not validate with DNSSEC') }
        else { Add-ExtFinding $d 'DANE' 'DANE TLSA on primary MX' 'INFO' 'DANE' 'Recommended' ('No TLSA at ' + $tlsaName) 'Optional: DANE for SMTP needs DNSSEC on the MX zone. Microsoft 365 supports inbound DANE on its mx.microsoft endpoints.' }

        # --- STARTTLS -----------------------------------------------------
        if ($SkipStartTls) {
            $x.StartTls = [pscustomobject]@{ Host = $pmx; Tested = $false; Note = 'Skipped (-SkipStartTls)' }
            Add-ExtFinding $d 'STARTTLS' 'Opportunistic TLS (STARTTLS) on primary MX' 'INFO' '15.2.47.C.01' 'MUST' ('Not tested (-SkipStartTls). Primary MX ' + $pmx)
            Add-ExtFinding $d 'STARTTLS' 'TLS version and key checks (NZISM v4.0 chapter 17)' 'INFO' '17.4.12.C.03' 'SHOULD' 'Not tested (-SkipStartTls). NZISM v4.0: SHOULD use TLS 1.3 (17.4.12.C.03); TLS 1.2 MAY be used only to the end of 2031 (17.4.12.C.05); TLS 1.0/1.1 and SSL MUST NOT be used (17.4.12.C.02, 17.4.12.C.01).'
        } else {
            $st = Test-SmtpStartTls -MxHost $pmx -TimeoutMs 4000
            $x.StartTls = $st
            if (-not $st.Reachable) {
                $hint = ''
                if ($x.Provider -match 'Microsoft|Google|Mimecast|Proofpoint') { $hint = (' {0} MX hosts support STARTTLS with TLS 1.2+.' -f $x.Provider) }
                Add-ExtFinding $d 'STARTTLS' 'Opportunistic TLS (STARTTLS) on primary MX' 'INFO' '15.2.47.C.01' 'MUST' ('INFO (Port 25 blocked or unreachable from this host): ' + $st.Note + '.' + $hint) 'Re-run from a host with outbound TCP 25, or test with an external SMTP TLS checker.'
                Add-ExtFinding $d 'STARTTLS' 'TLS 1.2 or later on MX' 'INFO' '15.2.48.C.02' 'MUST' 'Not testable from this host (port 25 unavailable).'
            Add-ExtFinding $d 'STARTTLS' 'TLS version and key checks (NZISM v4.0 chapter 17)' 'INFO' '17.4.12.C.03' 'SHOULD' 'Not testable from this host (port 25 unavailable). NZISM v4.0: SHOULD use TLS 1.3 (17.4.12.C.03); TLS 1.2 MAY be used only to the end of 2031 (17.4.12.C.05); TLS 1.0/1.1 and SSL MUST NOT be used (17.4.12.C.02, 17.4.12.C.01).'
            } elseif (-not $st.StartTls) {
                Add-ExtFinding $d 'STARTTLS' 'Opportunistic TLS (STARTTLS) on primary MX' 'FAIL' '15.2.47.C.01' 'MUST' ('{0}: {1}. Banner: {2}' -f $pmx, $st.Note, $st.Banner) 'Enable STARTTLS (RFC 3207) with a valid certificate on every MX host.' '' 'High'
            } else {
                $tev = ('{0}: STARTTLS offered; {1}; cipher {2}; certificate {3} (issuer {4}, expires {5}); validation: {6}' -f $pmx, $st.Protocol, $st.Cipher, $st.CertSubject, $st.CertIssuer, $st.CertExpiry, $(if ($st.CertValid) { 'valid' } else { $st.CertErrors }))
                Add-ExtFinding $d 'STARTTLS' 'Opportunistic TLS (STARTTLS) on primary MX' 'PASS' '15.2.47.C.01' 'MUST' $tev
                if ($st.Protocol -match 'Tls12|Tls13') { Add-ExtFinding $d 'STARTTLS' 'TLS 1.2 or later on MX' 'PASS' '15.2.48.C.02' 'MUST' ('Negotiated ' + $st.Protocol) }
                else { Add-ExtFinding $d 'STARTTLS' 'TLS 1.2 or later on MX' 'FAIL' '15.2.48.C.02' 'MUST' ('Negotiated ' + $st.Protocol) 'Disable TLS 1.0/1.1 on the MX and require TLS 1.2 or later.' '' 'High' }
                # NZISM v4.0 chapter 17.4 TLS version controls
                $proto = [string]$st.Protocol
                if ($proto -match 'Tls13') {
                    Add-ExtFinding $d 'STARTTLS' 'TLS 1.3 preferred (NZISM v4.0)' 'PASS' '17.4.12.C.03' 'SHOULD' ('Negotiated ' + $proto + ' with ' + $pmx + '. TLS 1.3 provides Perfect Forward Secrecy by default (17.4.12.C.04).')
                } elseif ($proto -match 'Tls12') {
                    Add-ExtFinding $d 'STARTTLS' 'TLS 1.3 preferred (NZISM v4.0)' 'WARN' '17.4.12.C.03' 'SHOULD' ('Negotiated ' + $proto + ' with ' + $pmx + '. NZISM v4.0 says agencies SHOULD use TLS 1.3, and TLS 1.2 MAY be used only to the end of 2031 (17.4.12.C.05).') 'Enable TLS 1.3 on the mail gateway where the platform supports it (Exchange Online negotiates TLS 1.2/1.3 automatically for supported clients). Plan to retire TLS 1.2 before the end of 2031.' '' 'Low'
                } elseif ($proto -match '(?i)ssl') {
                    Add-ExtFinding $d 'STARTTLS' 'No SSL versions (NZISM v4.0)' 'FAIL' '17.4.12.C.01' 'MUST' ('Negotiated ' + $proto + ' with ' + $pmx + '. NZISM v4.0: agencies MUST NOT use any version of SSL.') 'Disable SSL on the MX and require TLS 1.3 (TLS 1.2 only until the end of 2031).' '' 'High'
                } else {
                    Add-ExtFinding $d 'STARTTLS' 'No TLS 1.0 or TLS 1.1 (NZISM v4.0)' 'FAIL' '17.4.12.C.02' 'MUST' ('Negotiated ' + $proto + ' with ' + $pmx + '. NZISM v4.0: agencies MUST NOT use TLS 1.0 or TLS 1.1.') 'Disable TLS 1.0/1.1 on the MX and require TLS 1.3 (TLS 1.2 only until the end of 2031).' '' 'High'
                }
                if ($proto -match 'Tls12') {
                    $pfs = ([string]$st.Cipher -match '(?i)ECDHE|DHE')
                    if ($pfs) { Add-ExtFinding $d 'STARTTLS' 'Perfect Forward Secrecy (NZISM v4.0)' 'PASS' '17.4.12.C.04' 'SHOULD' ('Cipher ' + $st.Cipher) }
                    else { Add-ExtFinding $d 'STARTTLS' 'Perfect Forward Secrecy (NZISM v4.0)' 'WARN' '17.4.12.C.04' 'SHOULD' ('Cipher ' + $st.Cipher + ' does not appear to use ephemeral key exchange.') 'Prefer ECDHE/DHE cipher suites, or TLS 1.3.' '' 'Low' }
                }
                # NZISM v4.0 17.2 key sizes for the MX certificate
                $cb = [int]$st.CertKeyBits
                $ckt = [string]$st.CertKeyType
                if ($cb -gt 0) {
                    $cev = ('{0}: certificate public key {1} {2}-bit' -f $pmx, $ckt, $cb)
                    if ($ckt -match '(?i)RSA') {
                        if ($cb -lt 2048) { Add-ExtFinding $d 'STARTTLS' 'MX certificate key length (NZISM v4.0)' 'WARN' '17.2.12.C.06' 'SHOULD' ($cev + '. NZISM v4.0 lists RSA 2048, 3072 or 4096; 3072 is recommended.') 'Reissue the MX certificate with an RSA key of at least 2048 bits (3072 recommended) or an approved ECDSA key.' '' 'Medium' }
                        elseif ($cb -lt 3072) { Add-ExtFinding $d 'STARTTLS' 'MX certificate key length (NZISM v4.0)' 'PASS' '17.2.12.C.06' 'SHOULD' ($cev + ' (acceptable; 3072 recommended). Not quantum safe; classical algorithms listed as disallowed after 2035.') }
                        else { Add-ExtFinding $d 'STARTTLS' 'MX certificate key length (NZISM v4.0)' 'PASS' '17.2.12.C.06' 'SHOULD' ($cev + ' (meets the recommended 3072). Not quantum safe; classical algorithms listed as disallowed after 2035.') }
                    } elseif ($ckt -match '(?i)ECC|ECDSA') {
                        Add-ExtFinding $d 'STARTTLS' 'MX certificate key (NZISM v4.0)' 'PASS' '17.2.12.C.04' 'SHOULD' ($cev + '. ECDSA P-256/P-384/P-521 are approved; P-384 is recommended. Not quantum safe; classical algorithms listed as disallowed after 2035.')
                    } else {
                        Add-ExtFinding $d 'STARTTLS' 'MX certificate key (NZISM v4.0)' 'INFO' '17.2.12.C.06' 'SHOULD' ($cev + '. Check the algorithm against the NZISM v4.0 approved algorithm table.')
                    }
                }
                if (-not $st.CertValid) { Add-ExtFinding $d 'STARTTLS' 'MX certificate valid' 'WARN' '15.2.47.C.01' 'MUST' ('Certificate validation: ' + $st.CertErrors) 'Install a publicly trusted certificate matching the MX host name (required for MTA-STS enforce).' }
            }
        }
    }

    # --- Non-sending domain lockdown --------------------------------------
    if ($nonMail -or (-not $receives -and -not $spf.Senders -and $liveKeys.Count -eq 0)) {
        $okNull = $x.NullMx
        $okSpf = ($spfRec -match '^(?i)v=spf1\s+-all\s*$')
        $okDm = ($dm.Record -and ([string]$dm.Tags['p']).ToLowerInvariant() -eq 'reject')
        $lev = ('Null MX: {0}; SPF v=spf1 -all: {1}; DMARC p=reject: {2}' -f $okNull, $okSpf, [bool]$okDm)
        if ($okNull -and $okSpf -and $okDm) { Add-ExtFinding $d 'Lockdown' 'Non-sending domain fully locked down' 'PASS' 'Non-sending domain lockdown' 'Best Practice' $lev }
        else {
            $fx = @()
            if (-not $okNull) { $fx += ('{0}.  IN  MX  0 .' -f $d) }
            if (-not $okSpf) { $fx += $spfFixNonMail }
            if (-not $okDm) { $fx += $dmFixNonMail }
            Add-ExtFinding $d 'Lockdown' 'Non-sending domain fully locked down' 'WARN' 'Non-sending domain lockdown' 'Best Practice' $lev 'This domain does not appear to send or receive email. Publish the three lockdown records so it cannot be used to spoof the organisation.' ($fx -join "`n") 'High'
        }
    }

    # --- Posture ------------------------------------------------------------
    $df = @($Findings | Where-Object { $_.Source -eq 'External' -and $_.Object -eq $d })
    $fails = @($df | Where-Object { $_.Status -eq 'FAIL' }).Count
    $warns = @($df | Where-Object { $_.Status -eq 'WARN' }).Count
    $mustF = @($df | Where-Object { $_.Status -eq 'FAIL' -and $_.Level -eq 'MUST' }).Count
    if ($mustF -ge 3 -or $fails -ge 5) { $x.Posture = 'Weak' }
    elseif ($mustF -eq 0 -and $fails -le 1 -and $warns -le 5) { $x.Posture = 'Good' }
    else { $x.Posture = 'Moderate' }
    return $x
}

# ===========================================================================
# MAIN
# ===========================================================================
Write-Host ('Email Security Assessment v{0} (read-only)' -f $ScriptVersion)
$connectedHere = $false
$ExtResults = @()
$ScanDomains = @()
$DomainOrigin = @{}
$AcceptedList = @()
$AcceptedNames = @()
$dkimByDomain = @{}
$AntiPhish = @(); $ContentFlt = @(); $InConn = @()
$rawExport = [ordered]@{}

# Stop early if a domain given with -Domains does not exist, so a typo does not produce a report
# for nothing (or trigger a Microsoft 365 sign-in first). DNS lookup failures are not treated as missing.
if ($RunExternal -and @($Domains).Count -gt 0) {
    $missing = @()
    foreach ($dn in @($Domains)) {
        $dnChk = ([string]$dn).Trim()
        if ($dnChk -notmatch '^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$') { $missing += ('{0} (not a valid domain name)' -f $dnChk); continue }
        $s = Resolve-Doh $dnChk 'SOA'; $n = Resolve-Doh $dnChk 'NS'
        if ($s.Status -eq 3 -or $n.Status -eq 3) { $missing += ('{0} (NXDOMAIN: not registered or not delegated)' -f $dnChk) }
    }
    if ($missing.Count -gt 0) {
        Write-Host ''
        Write-Host 'STOPPED: the following domain(s) do not exist in public DNS:' -ForegroundColor Red
        foreach ($m in $missing) { Write-Host ('  - ' + $m) -ForegroundColor Red }
        Write-Host 'Check the spelling (give the domain only, for example contoso.com, without https:// or www.) and run again.' -ForegroundColor Yellow
        throw ('Domain not found: ' + (($missing | ForEach-Object { ($_ -split ' ')[0] }) -join ', '))
    }
}

try {

if ($RunInternal) {
    try {
        if (-not $SkipConnect) {
            if (-not (Get-Module -ListAvailable -Name ExchangeOnlineManagement)) {
                $manual = 'Install it with: Install-Module ExchangeOnlineManagement -Scope CurrentUser (or run with -ExternalOnly).'
                Write-Host 'The ExchangeOnlineManagement module is required for the internal audit and is not installed.'
                $answer = ''
                if ([Environment]::UserInteractive) {
                    try { $answer = Read-Host 'Download and install it from the PowerShell Gallery for the current user now? (Y/N)' } catch { $answer = '' }
                }
                if ($answer -notmatch '^(?i)y(es)?$') {
                    throw ('The ExchangeOnlineManagement module is not installed and installation was not approved. ' + $manual)
                }
                try {
                    Write-Host 'Installing ExchangeOnlineManagement (CurrentUser scope)...'
                    if ($PSVersionTable.PSVersion.Major -lt 6) { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 }
                    Install-Module -Name ExchangeOnlineManagement -Scope CurrentUser -Repository PSGallery -Force -AllowClobber -ErrorAction Stop
                } catch {
                    throw ('Installing ExchangeOnlineManagement failed: ' + $_.Exception.Message + '. ' + $manual)
                }
                if (-not (Get-Module -ListAvailable -Name ExchangeOnlineManagement)) { throw ('ExchangeOnlineManagement still not found after install. ' + $manual) }
            }
            Import-Module ExchangeOnlineManagement -ErrorAction Stop
            $connectArgs = @{ ShowBanner = $false }
            if ($UserPrincipalName) { $connectArgs['UserPrincipalName'] = $UserPrincipalName }
            if ($UseDeviceAuthentication) { $connectArgs['Device'] = $true }
            Write-Host 'Connecting to Exchange Online (read-only audit)...'
            Connect-ExchangeOnline @connectArgs
            $connectedHere = $true
        } else {
            if (-not (Get-Command Get-OrganizationConfig -ErrorAction SilentlyContinue)) {
                try { Import-Module ExchangeOnlineManagement -ErrorAction Stop } catch { }
            }
            if (-not (Get-Command Get-OrganizationConfig -ErrorAction SilentlyContinue)) {
                throw '-SkipConnect was specified but no Exchange Online session is available. Connect first or omit -SkipConnect.'
            }
        }
        $InternalStatus = 'Connected'
    } catch {
        $msg = $_.Exception.Message
        if ($InternalOnly -or ($Domains.Count -eq 0 -and $AdditionalDomains.Count -eq 0)) { throw }
        Write-Warning ('Internal Microsoft 365 audit skipped: ' + $msg)
        Write-Warning 'Continuing with the external checks only. The report will state that the internal audit did not run.'
        $RunInternal = $false
        $InternalStatus = 'Failed'
        $InternalNote = $msg
    }
}

if ($RunInternal) {
# ---- Internal checks (12 areas, read-only Get-* only) ----------------------
# ---------------------------------------------------------------------------
# Collection (all read-only Get-* calls)
# ---------------------------------------------------------------------------
Write-Host 'Collecting tenant configuration...'
$OrgCfg       = Invoke-ReadOnlyCollect 'Get-OrganizationConfig' { Get-OrganizationConfig }
$AcceptedDom  = Invoke-ReadOnlyCollect 'Get-AcceptedDomain' { Get-AcceptedDomain }
$Dkim         = Invoke-ReadOnlyCollect 'Get-DkimSigningConfig' { Get-DkimSigningConfig }
$OutSpam      = Invoke-ReadOnlyCollect 'Get-HostedOutboundSpamFilterPolicy' { Get-HostedOutboundSpamFilterPolicy }
$RemoteDom    = Invoke-ReadOnlyCollect 'Get-RemoteDomain' { Get-RemoteDomain }
$ContentFlt   = Invoke-ReadOnlyCollect 'Get-HostedContentFilterPolicy' { Get-HostedContentFilterPolicy }
$ContentRule  = Invoke-ReadOnlyCollect 'Get-HostedContentFilterRule' { Get-HostedContentFilterRule }
$AntiPhish    = Invoke-ReadOnlyCollect 'Get-AntiPhishPolicy' { Get-AntiPhishPolicy }
$AntiPhishRl  = Invoke-ReadOnlyCollect 'Get-AntiPhishRule' { Get-AntiPhishRule }
$Malware      = Invoke-ReadOnlyCollect 'Get-MalwareFilterPolicy' { Get-MalwareFilterPolicy }
$SafeAtt      = Invoke-ReadOnlyCollect 'Get-SafeAttachmentPolicy' { Get-SafeAttachmentPolicy }
$SafeAttRule  = Invoke-ReadOnlyCollect 'Get-SafeAttachmentRule' { Get-SafeAttachmentRule }
$SafeLinks    = Invoke-ReadOnlyCollect 'Get-SafeLinksPolicy' { Get-SafeLinksPolicy }
$SafeLinksRl  = Invoke-ReadOnlyCollect 'Get-SafeLinksRule' { Get-SafeLinksRule }
$AtpO365      = Invoke-ReadOnlyCollect 'Get-AtpPolicyForO365' { Get-AtpPolicyForO365 }
$EopRules     = Invoke-ReadOnlyCollect 'Get-EOPProtectionPolicyRule' { Get-EOPProtectionPolicyRule }
$AtpRules     = Invoke-ReadOnlyCollect 'Get-ATPProtectionPolicyRule' { Get-ATPProtectionPolicyRule }
$Transport    = Invoke-ReadOnlyCollect 'Get-TransportRule' { Get-TransportRule }
$InConn       = Invoke-ReadOnlyCollect 'Get-InboundConnector' { Get-InboundConnector }
$OutConn      = Invoke-ReadOnlyCollect 'Get-OutboundConnector' { Get-OutboundConnector }
$AuthPolicy   = Invoke-ReadOnlyCollect 'Get-AuthenticationPolicy' { Get-AuthenticationPolicy }
$ExtOutlook   = Invoke-ReadOnlyCollect 'Get-ExternalInOutlook' { Get-ExternalInOutlook }
$TablSender   = Invoke-ReadOnlyCollect 'Get-TenantAllowBlockListItems (Sender)' { Get-TenantAllowBlockListItems -ListType Sender }
$TablUrl      = Invoke-ReadOnlyCollect 'Get-TenantAllowBlockListItems (Url)' { Get-TenantAllowBlockListItems -ListType Url }
$QuarPolicy   = Invoke-ReadOnlyCollect 'Get-QuarantinePolicy' { Get-QuarantinePolicy }
$AuditCfg     = Invoke-ReadOnlyCollect 'Get-AdminAuditLogConfig' { Get-AdminAuditLogConfig }

$CasMailboxes = @()
$CasTotal = 0
$CasCapped = $false
if ($IncludeMailboxProtocolScan) {
    Write-Host 'Scanning mailbox protocol settings (Get-CASMailbox)...'
    $CasMailboxes = Invoke-ReadOnlyCollect 'Get-CASMailbox' { Get-CASMailbox -ResultSize Unlimited }
    $CasTotal = @($CasMailboxes).Count
    if ($MailboxProtocolScanLimit -gt 0 -and $CasTotal -gt $MailboxProtocolScanLimit) {
        $CasMailboxes = @($CasMailboxes | Select-Object -First $MailboxProtocolScanLimit)
        $CasCapped = $true
    }
}

$Org = $null
if (@($OrgCfg).Count -gt 0) { $Org = @($OrgCfg)[0] }

$AcceptedList = @($AcceptedDom)
$AcceptedNames = @($AcceptedList | ForEach-Object { ([string](Get-Prop $_ 'DomainName')).ToLowerInvariant() })
$DefaultDomain = ''
foreach ($d in $AcceptedList) { if (Test-IsTrue (Get-Prop $d 'Default')) { $DefaultDomain = [string](Get-Prop $d 'DomainName') } }

if (-not $TenantLabel) {
    $TenantLabel = [string](Get-Prop $Org 'DisplayName')
    if (-not $TenantLabel) { $TenantLabel = $DefaultDomain }
    if (-not $TenantLabel) { $TenantLabel = [string](Get-Prop $Org 'Name') }
    if (-not $TenantLabel) { $TenantLabel = 'Microsoft 365 tenant' }
}

function Test-InternalDomain {
    param([string]$Domain)
    if (-not $Domain) { return $false }
    $d = $Domain.ToLowerInvariant()
    foreach ($a in $AcceptedNames) { if ($a -and ($d -eq $a -or $d.EndsWith('.' + $a))) { return $true } }
    return $false
}

# ===========================================================================
# 1. Tenant & accepted domains
# ===========================================================================
$A = 'Tenant and accepted domains'
if ($null -ne $Org) {
    Add-Finding -Area $A -Check 'Tenant identification' -Status INFO -Level 'Best Practice' `
        -Object $TenantLabel `
        -Evidence (Join-Evidence @(
            ('Organisation: ' + (ConvertTo-Text (Get-Prop $Org 'DisplayName'))),
            ('Default accepted domain: ' + $DefaultDomain),
            ('Accepted domains: ' + $AcceptedList.Count)))
} else {
    Add-Finding -Area $A -Check 'Tenant identification' -Status INFO -Level 'Best Practice' `
        -Evidence ('Get-OrganizationConfig unavailable: ' + (Get-CollectError 'Get-OrganizationConfig'))
}
if (Test-Collected 'Get-AcceptedDomain') {
    foreach ($d in $AcceptedList) {
        $dn = [string](Get-Prop $d 'DomainName')
        $dt = [string](Get-Prop $d 'DomainType')
        $isDef = Test-IsTrue (Get-Prop $d 'Default')
        $ev = Join-Evidence @(('DomainType: ' + $dt), $(if ($isDef) { 'Default domain' } else { '' }))
        if ($dt -ieq 'InternalRelay') {
            Add-Finding -Area $A -Check 'Accepted domain type' -Object $dn -Status WARN -Level 'Best Practice' -Control '15.2.44.C.01' `
                -Evidence $ev -ExternalRef 'V3, V6' `
                -Remediation 'Internal relay accepts mail for recipients that may not exist in Exchange Online and forwards unresolved recipients elsewhere. Confirm the hybrid or on-premises routing is still required and that the downstream system rejects unknown recipients; otherwise change the domain to Authoritative.'
        } else {
            Add-Finding -Area $A -Check 'Accepted domain type' -Object $dn -Status INFO -Level 'Best Practice' -Evidence $ev -ExternalRef 'V3, V7'
        }
    }
} else {
    Add-Finding -Area $A -Check 'Accepted domains' -Status INFO -Evidence ('Get-AcceptedDomain unavailable: ' + (Get-CollectError 'Get-AcceptedDomain'))
}

# ===========================================================================
# 2. DKIM signing
# ===========================================================================
$A = 'DKIM signing'
$dkimByDomain = @{}
foreach ($k in @($Dkim)) { $dkimByDomain[([string](Get-Prop $k 'Domain')).ToLowerInvariant()] = $k }
if (Test-Collected 'Get-DkimSigningConfig') {
    foreach ($d in $AcceptedList) {
        $dn = ([string](Get-Prop $d 'DomainName')).ToLowerInvariant()
        if ($dn.EndsWith('.onmicrosoft.com')) { continue }
        if (-not $dkimByDomain.ContainsKey($dn)) {
            Add-Finding -Area $A -Check 'DKIM configured for accepted domain' -Object $dn -Status FAIL -Level MUST -Control '15.2.50.C.01' -ExternalRef 'V8' `
                -Evidence 'No DKIM signing configuration exists for this accepted domain.' `
                -Remediation 'Publish the two DKIM CNAME records for the domain, then turn on DKIM signing with a 2048-bit key in the Defender portal (Email authentication settings > DKIM).'
        }
    }
    foreach ($k in @($Dkim)) {
        $dn = [string](Get-Prop $k 'Domain')
        $enabled = Test-IsTrue (Get-Prop $k 'Enabled')
        $status = [string](Get-Prop $k 'Status')
        $s1 = ConvertTo-Text (Get-Prop $k 'Selector1KeySize')
        $s2 = ConvertTo-Text (Get-Prop $k 'Selector2KeySize')
        $rot = ConvertTo-Text (Get-Prop $k 'RotateOnDate')
        $last = ConvertTo-Text (Get-Prop $k 'LastChecked')
        $sel1 = ConvertTo-Text (Get-Prop $k 'Selector1CNAME')
        $ev = Join-Evidence @(('Enabled: ' + (ConvertTo-Text $enabled)), $(if ($status) { 'Status: ' + $status } else { '' }),
            ('Selector1 key size: ' + $s1 + '-bit'), ('Selector2 key size: ' + $s2 + '-bit'),
            $(if ($rot) { 'RotateOnDate: ' + $rot } else { '' }), $(if ($last) { 'LastChecked: ' + $last } else { '' }))
        $isMoera = $dn.ToLowerInvariant().EndsWith('.onmicrosoft.com')
        if (-not $enabled) {
            if ($isMoera) {
                Add-Finding -Area $A -Check 'DKIM signing enabled' -Object $dn -Status INFO -Level MUST -Control '15.2.50.C.01' -Evidence $ev -ExternalRef 'V8'
            } else {
                Add-Finding -Area $A -Check 'DKIM signing enabled' -Object $dn -Status FAIL -Level MUST -Control '15.2.50.C.01' -Evidence $ev -ExternalRef 'V8' `
                    -Remediation 'Turn on DKIM signing for this domain (Defender portal > Email authentication settings > DKIM) after confirming the selector CNAME records resolve.'
            }
            continue
        }
        if ($status -and $status -notmatch 'Valid') {
            Add-Finding -Area $A -Check 'DKIM signing enabled' -Object $dn -Status WARN -Level MUST -Control '15.2.50.C.01' -Evidence $ev -ExternalRef 'V8' `
                -Remediation 'DKIM is enabled but its status is not Valid. Check that both selector CNAME records are published and have propagated.'
        } else {
            Add-Finding -Area $A -Check 'DKIM signing enabled' -Object $dn -Status PASS -Level MUST -Control '15.2.50.C.01' -Evidence $ev -ExternalRef 'V8'
        }
        $small = @()
        foreach ($pair in @(@('Selector1', $s1), @('Selector2', $s2))) {
            $n = 0
            if ($pair[1] -and [int]::TryParse([string]$pair[1], [ref]$n) -and $n -lt 2048) { $small += $pair[0] }
        }
        if ($small.Count -gt 0) {
            Add-Finding -Area $A -Check 'DKIM RSA key length 2048-bit minimum' -Object $dn -Status WARN -Level SHOULD -Control '17.2.12.C.06' -Evidence $ev -ExternalRef 'V8' `
                -Remediation ('Upgrade DKIM keys (' + ($small -join ' and ') + ' below 2048-bit) by rotating the DKIM signing configuration (Defender portal DKIM page, or Rotate-DkimSigningConfig -KeySize 2048). NZISM v4.0 recommends 3072, but Microsoft 365 does not currently support 3072-bit DKIM keys, so 2048 is the maximum available. Confirm the published selector records show the new key afterwards.')
        } elseif ($s1 -or $s2) {
            Add-Finding -Area $A -Check 'DKIM RSA key length 2048-bit minimum' -Object $dn -Status PASS -Level SHOULD -Control '17.2.12.C.06' -Evidence ($ev + '; NZISM v4.0: RSA 2048 acceptable; 3072 recommended but not currently supported by Microsoft 365 (2048 is its maximum)') -ExternalRef 'V8'
        }
        if ($sel1) {
            Add-Finding -Area $A -Check 'DKIM selectors' -Object $dn -Status INFO -Level 'Best Practice' -ExternalRef 'V8' `
                -Evidence (Join-Evidence @(('Selector1 CNAME: ' + $sel1), ('Selector2 CNAME: ' + (ConvertTo-Text (Get-Prop $k 'Selector2CNAME')))))
        }
    }
} else {
    Add-Finding -Area $A -Check 'DKIM signing configuration' -Status INFO -Level MUST -Control '15.2.50.C.01' -ExternalRef 'V8' `
        -Evidence ('Get-DkimSigningConfig unavailable: ' + (Get-CollectError 'Get-DkimSigningConfig'))
}

# ===========================================================================
# 3. Outbound spam & automatic external forwarding
# ===========================================================================
$A = 'Outbound spam and external forwarding'
if (Test-Collected 'Get-HostedOutboundSpamFilterPolicy') {
    foreach ($p in @($OutSpam)) {
        $pn = [string](Get-Prop $p 'Name')
        $afm = [string](Get-Prop $p 'AutoForwardingMode')
        $ev = 'AutoForwardingMode: ' + $afm
        if ($afm -ieq 'Off') {
            Add-Finding -Area $A -Check 'Automatic external forwarding disabled' -Object $pn -Status PASS -Level 'Best Practice' -Control 'Data exfiltration' -Evidence $ev
        } elseif ($afm -ieq 'On') {
            Add-Finding -Area $A -Check 'Automatic external forwarding disabled' -Object $pn -Status FAIL -Level 'Best Practice' -Control 'Data exfiltration' -Evidence $ev `
                -Remediation 'Set automatic forwarding to "Off - Forwarding is disabled" in the outbound anti-spam policy (Defender portal > Email & collaboration > Policies & rules > Threat policies > Anti-spam > outbound policy).'
        } else {
            Add-Finding -Area $A -Check 'Automatic external forwarding disabled' -Object $pn -Status WARN -Level 'Best Practice' -Control 'Data exfiltration' -Evidence $ev `
                -Remediation 'Automatic means forwarding is controlled by the system default, which currently blocks it, but the effective behaviour can change. Set AutoForwardingMode explicitly to Off unless outbound forwarding is a documented business requirement.'
        }
        $ext = Get-Prop $p 'RecipientLimitExternalPerHour'
        $intl = Get-Prop $p 'RecipientLimitInternalPerHour'
        $day = Get-Prop $p 'RecipientLimitPerDay'
        $act = ConvertTo-Text (Get-Prop $p 'ActionWhenThresholdReached')
        $ev2 = Join-Evidence @(('External recipients/hour: ' + (ConvertTo-Text $ext)), ('Internal recipients/hour: ' + (ConvertTo-Text $intl)),
            ('Recipients/day: ' + (ConvertTo-Text $day)), ('Action when threshold reached: ' + $act))
        $unlimited = $false
        foreach ($v in @($ext, $intl, $day)) { if ($null -ne $v -and ([string]$v) -eq '0') { $unlimited = $true } }
        if ($unlimited) {
            Add-Finding -Area $A -Check 'Outbound sending limits' -Object $pn -Status INFO -Level SHOULD -Control '15.2.40.C.02' -Evidence ($ev2 + ' (0 = service default)')
        } else {
            Add-Finding -Area $A -Check 'Outbound sending limits' -Object $pn -Status PASS -Level SHOULD -Control '15.2.40.C.02' -Evidence $ev2
        }
        $notify = Test-IsTrue (Get-Prop $p 'NotifyOutboundSpam')
        $bcc = Test-IsTrue (Get-Prop $p 'BccSuspiciousOutboundMail')
        $ev3 = Join-Evidence @(('NotifyOutboundSpam: ' + (ConvertTo-Text $notify)), ('NotifyOutboundSpamRecipients: ' + (ConvertTo-Text (Get-Prop $p 'NotifyOutboundSpamRecipients'))),
            ('BccSuspiciousOutboundMail: ' + (ConvertTo-Text $bcc)), ('BccSuspiciousOutboundAdditionalRecipients: ' + (ConvertTo-Text (Get-Prop $p 'BccSuspiciousOutboundAdditionalRecipients'))))
        if ($notify -or $bcc) {
            Add-Finding -Area $A -Check 'Outbound spam notifications to administrators' -Object $pn -Status PASS -Level SHOULD -Control '15.2.40.C.02' -Evidence $ev3
        } else {
            Add-Finding -Area $A -Check 'Outbound spam notifications to administrators' -Object $pn -Status WARN -Level SHOULD -Control '15.2.40.C.02' -Evidence $ev3 `
                -Remediation 'Turn on administrator notification (and optionally BCC) for suspicious outbound mail so compromised accounts are detected and blocked outbound mail is logged and reviewed.'
        }
    }
} else {
    Add-Finding -Area $A -Check 'Outbound spam filter policy' -Status INFO -Evidence ('Get-HostedOutboundSpamFilterPolicy unavailable: ' + (Get-CollectError 'Get-HostedOutboundSpamFilterPolicy'))
}

if (Test-Collected 'Get-RemoteDomain') {
    foreach ($rd in @($RemoteDom)) {
        $rn = [string](Get-Prop $rd 'Name')
        $dom = ConvertTo-Text (Get-Prop $rd 'DomainName')
        $fwd = Test-IsTrue (Get-Prop $rd 'AutoForwardEnabled')
        $oof = ConvertTo-Text (Get-Prop $rd 'AllowedOOFType')
        $ar = Test-IsTrue (Get-Prop $rd 'AutoReplyEnabled')
        $ev = Join-Evidence @(('DomainName: ' + $dom), ('AutoForwardEnabled: ' + (ConvertTo-Text $fwd)), ('AllowedOOFType: ' + $oof), ('AutoReplyEnabled: ' + (ConvertTo-Text $ar)))
        if ($fwd) {
            Add-Finding -Area $A -Check 'Remote domain allows auto-forwarding' -Object $rn -Status WARN -Level 'Best Practice' -Control 'Data exfiltration' -Evidence $ev `
                -Remediation 'Auto-forwarding to this remote domain is allowed at the remote domain level. Disable AutoForwardEnabled unless there is a documented requirement, and rely on the outbound anti-spam policy to block automatic forwarding.'
        } else {
            Add-Finding -Area $A -Check 'Remote domain allows auto-forwarding' -Object $rn -Status PASS -Level 'Best Practice' -Control 'Data exfiltration' -Evidence $ev
        }
        if ($dom -eq '*' -and $oof -ieq 'External' -and $ar) {
            Add-Finding -Area $A -Check 'External automatic replies to all domains' -Object $rn -Status INFO -Level 'Best Practice' -Evidence $ev `
                -Remediation 'External automatic replies to every domain can confirm valid addresses and leak internal detail. Consider limiting external OOF if not required.'
        }
    }
} else {
    Add-Finding -Area $A -Check 'Remote domains' -Status INFO -Evidence ('Get-RemoteDomain unavailable: ' + (Get-CollectError 'Get-RemoteDomain'))
}

# ===========================================================================
# 4. Inbound anti-spam & allow-list hygiene
# ===========================================================================
$A = 'Inbound anti-spam'
if (Test-Collected 'Get-HostedContentFilterPolicy') {
    foreach ($p in @($ContentFlt)) {
        $pn = [string](Get-Prop $p 'Name')
        $isDefault = Test-IsTrue (Get-Prop $p 'IsDefault')
        $ruleState = Get-RuleStateForPolicy $ContentRule $pn
        $scope = Join-Evidence @($(if ($isDefault) { 'Default policy' } else { 'Custom policy' }), $(if ($ruleState) { 'Rule state: ' + $ruleState } else { '' }))

        $hcp = ConvertTo-Text (Get-Prop $p 'HighConfidencePhishAction')
        $ph = ConvertTo-Text (Get-Prop $p 'PhishSpamAction')
        $hcs = ConvertTo-Text (Get-Prop $p 'HighConfidenceSpamAction')
        $sp = ConvertTo-Text (Get-Prop $p 'SpamAction')
        $bk = ConvertTo-Text (Get-Prop $p 'BulkSpamAction')
        $ev = Join-Evidence @($scope, ('HighConfidencePhish: ' + $hcp), ('Phish: ' + $ph), ('HighConfidenceSpam: ' + $hcs), ('Spam: ' + $sp), ('Bulk: ' + $bk),
            ('BulkThreshold: ' + (ConvertTo-Text (Get-Prop $p 'BulkThreshold'))))
        $delivering = @()
        foreach ($pair in @(@('HighConfidencePhish', $hcp), @('Phish', $ph), @('HighConfidenceSpam', $hcs), @('Spam', $sp))) {
            if ($pair[1] -match '^(MoveToJmf|AddXHeader|ModifySubject)$') { $delivering += ($pair[0] + '=' + $pair[1]) }
        }
        if ($delivering.Count -gt 0) {
            Add-Finding -Area $A -Check 'Spam and phish verdict actions' -Object $pn -Status WARN -Level SHOULD -Control '15.2.37.C.01' -Evidence $ev -ExternalRef 'V1, V9' `
                -Remediation ('These verdicts are delivered to Junk Email or modified rather than quarantined: ' + ($delivering -join ', ') + '. Prefer Quarantine for phish and high confidence verdicts, or apply the Standard/Strict preset security policies.')
        } else {
            Add-Finding -Area $A -Check 'Spam and phish verdict actions' -Object $pn -Status PASS -Level SHOULD -Control '15.2.37.C.01' -Evidence $ev -ExternalRef 'V1, V9'
        }

        $zap = Get-Prop $p 'ZapEnabled'
        $spamZap = Get-Prop $p 'SpamZapEnabled'
        $phishZap = Get-Prop $p 'PhishZapEnabled'
        $evz = Join-Evidence @(('ZapEnabled: ' + (ConvertTo-Text $zap)), ('SpamZapEnabled: ' + (ConvertTo-Text $spamZap)), ('PhishZapEnabled: ' + (ConvertTo-Text $phishZap)))
        if ($null -eq $zap) {
            Add-Finding -Area $A -Check 'Zero-hour auto purge (ZAP)' -Object $pn -Status INFO -Level SHOULD -Control '15.2.37.C.01' -Evidence 'ZapEnabled property not present.'
        } elseif ((Test-IsTrue $zap) -and ($null -eq $phishZap -or (Test-IsTrue $phishZap)) -and ($null -eq $spamZap -or (Test-IsTrue $spamZap))) {
            Add-Finding -Area $A -Check 'Zero-hour auto purge (ZAP)' -Object $pn -Status PASS -Level SHOULD -Control '15.2.37.C.01' -Evidence $evz
        } else {
            Add-Finding -Area $A -Check 'Zero-hour auto purge (ZAP)' -Object $pn -Status FAIL -Level SHOULD -Control '15.2.37.C.01' -Evidence $evz `
                -Remediation 'Turn ZAP on for spam and phishing in this anti-spam policy so messages later found to be malicious are removed from mailboxes.'
        }

        Add-Finding -Area $A -Check 'Inbound SPF / composite authentication handling' -Object $pn -Status INFO -Level MUST -Control '15.2.49.C.01' -ExternalRef 'V1' `
            -Evidence (Join-Evidence @(('MarkAsSpamSpfRecordHardFail: ' + (ConvertTo-Text (Get-Prop $p 'MarkAsSpamSpfRecordHardFail'))), 'Exchange Online evaluates SPF, DKIM, DMARC and composite authentication on inbound mail; enforcement of a sender DMARC policy is governed by the anti-phishing policy (see Anti-phishing).'))

        $as = @(Get-Prop $p 'AllowedSenders' | Where-Object { $_ })
        $ad = @(Get-Prop $p 'AllowedSenderDomains' | Where-Object { $_ })
        $bs = @(Get-Prop $p 'BlockedSenders' | Where-Object { $_ })
        $bd = @(Get-Prop $p 'BlockedSenderDomains' | Where-Object { $_ })
        $eva = Join-Evidence @(('AllowedSenders: ' + $as.Count), ('AllowedSenderDomains: ' + $ad.Count), ('BlockedSenders: ' + $bs.Count), ('BlockedSenderDomains: ' + $bd.Count))
        if ($as.Count -gt 0 -or $ad.Count -gt 0) {
            $vals = @()
            if ($as.Count -gt 0) { $vals += ('senders: ' + (ConvertTo-Text $as)) }
            if ($ad.Count -gt 0) { $vals += ('domains: ' + (ConvertTo-Text $ad)) }
            Add-Finding -Area $A -Check 'Allowed sender / domain lists' -Object $pn -Status FAIL -Level 'Best Practice' -Control 'Anti-spoofing' -Evidence ($eva + '; ' + ($vals -join '; ')) -ExternalRef 'V1' `
                -Remediation 'Allowed senders and domains in anti-spam policies bypass spam filtering and can let spoofed mail through. Remove them and, where an exception is genuinely needed, use the Tenant Allow/Block List or an advanced delivery policy with narrowly scoped conditions, reviewed regularly.'
        } else {
            Add-Finding -Area $A -Check 'Allowed sender / domain lists' -Object $pn -Status PASS -Level 'Best Practice' -Control 'Anti-spoofing' -Evidence $eva -ExternalRef 'V1'
        }

        $safety = Get-Prop $p 'InlineSafetyTipsEnabled'
        if ($null -ne $safety) {
            if (Test-IsTrue $safety) {
                Add-Finding -Area $A -Check 'Inline safety tips' -Object $pn -Status PASS -Level 'Best Practice' -Evidence ('InlineSafetyTipsEnabled: ' + (ConvertTo-Text $safety))
            } else {
                Add-Finding -Area $A -Check 'Inline safety tips' -Object $pn -Status WARN -Level 'Best Practice' -Evidence ('InlineSafetyTipsEnabled: ' + (ConvertTo-Text $safety)) `
                    -Remediation 'Turn on inline safety tips so users see warnings on suspicious messages.'
            }
        }
        Add-Finding -Area $A -Check 'Quarantine retention and end-user notifications' -Object $pn -Status INFO -Level SHOULD -Control '15.2.41.C.02' -ExternalRef 'V9' `
            -Evidence (Join-Evidence @(('QuarantineRetentionPeriod: ' + (ConvertTo-Text (Get-Prop $p 'QuarantineRetentionPeriod'))), ('EndUserSpamNotificationFrequency (days): ' + (ConvertTo-Text (Get-Prop $p 'EndUserSpamNotificationFrequency')))))
    }
} else {
    Add-Finding -Area $A -Check 'Inbound anti-spam policies' -Status INFO -Evidence ('Get-HostedContentFilterPolicy unavailable: ' + (Get-CollectError 'Get-HostedContentFilterPolicy'))
}

# ===========================================================================
# 5. Anti-phishing
# ===========================================================================
$A = 'Anti-phishing'
if (Test-Collected 'Get-AntiPhishPolicy') {
    foreach ($p in @($AntiPhish)) {
        $pn = [string](Get-Prop $p 'Name')
        $isDefault = Test-IsTrue (Get-Prop $p 'IsDefault')
        $ruleState = Get-RuleStateForPolicy $AntiPhishRl $pn
        $enabled = Get-Prop $p 'Enabled'
        $scope = Join-Evidence @($(if ($isDefault) { 'Default policy' } else { 'Custom policy' }), $(if ($ruleState) { 'Rule state: ' + $ruleState } else { '' }))
        if ($null -ne $enabled -and -not (Test-IsTrue $enabled) -and -not $isDefault) {
            Add-Finding -Area $A -Check 'Anti-phishing policy enabled' -Object $pn -Status WARN -Level MUST -Control '15.2.36.C.03' -Evidence ($scope + '; Enabled: False') `
                -Remediation 'This custom anti-phishing policy is disabled. Turn it on or remove it so the intended protection applies.'
        }

        $honor = Get-Prop $p 'HonorDmarcPolicy'
        if ($null -eq $honor) {
            Add-Finding -Area $A -Check 'Honour sender DMARC policy' -Object $pn -Status INFO -Level MUST -Control '15.2.36.C.03' -Evidence 'HonorDmarcPolicy property not present.' -ExternalRef 'V1'
        } elseif (Test-IsTrue $honor) {
            Add-Finding -Area $A -Check 'Honour sender DMARC policy' -Object $pn -Status PASS -Level MUST -Control '15.2.36.C.03' -ExternalRef 'V1' `
                -Evidence (Join-Evidence @($scope, 'HonorDmarcPolicy: True', ('DmarcRejectAction: ' + (ConvertTo-Text (Get-Prop $p 'DmarcRejectAction'))), ('DmarcQuarantineAction: ' + (ConvertTo-Text (Get-Prop $p 'DmarcQuarantineAction')))))
        } else {
            Add-Finding -Area $A -Check 'Honour sender DMARC policy' -Object $pn -Status FAIL -Level MUST -Control '15.2.36.C.03' -Evidence ($scope + '; HonorDmarcPolicy: False') -ExternalRef 'V1' `
                -Remediation 'Turn on "Honor DMARC record policy when the message is detected as spoof" so inbound mail that fails DMARC is handled according to the sender published p=quarantine or p=reject policy.'
        }

        foreach ($c in @(
            @('EnableSpoofIntelligence', 'Spoof intelligence', 'Turn on spoof intelligence.'),
            @('EnableMailboxIntelligence', 'Mailbox intelligence', 'Turn on mailbox intelligence.'),
            @('EnableMailboxIntelligenceProtection', 'Mailbox intelligence based impersonation protection', 'Turn on mailbox intelligence based impersonation protection and set its action to quarantine or move to Junk Email.'),
            @('EnableUnauthenticatedSender', 'Unauthenticated sender indicator (?)', 'Turn on the unauthenticated sender indicator so users can see when a sender could not be authenticated.'),
            @('EnableViaTag', 'Via tag for differing senders', 'Turn on the via tag.')
        )) {
            $v = Get-Prop $p $c[0]
            if ($null -eq $v) { continue }
            $ev = $c[0] + ': ' + (ConvertTo-Text $v)
            if ($c[0] -eq 'EnableMailboxIntelligenceProtection') { $ev = Join-Evidence @($ev, ('MailboxIntelligenceProtectionAction: ' + (ConvertTo-Text (Get-Prop $p 'MailboxIntelligenceProtectionAction')))) }
            if ($c[0] -eq 'EnableSpoofIntelligence') { $ev = Join-Evidence @($ev, ('AuthenticationFailAction: ' + (ConvertTo-Text (Get-Prop $p 'AuthenticationFailAction')))) }
            if (Test-IsTrue $v) {
                Add-Finding -Area $A -Check $c[1] -Object $pn -Status PASS -Level 'Best Practice' -Control 'Anti-spoofing' -Evidence $ev
            } else {
                Add-Finding -Area $A -Check $c[1] -Object $pn -Status WARN -Level 'Best Practice' -Control 'Anti-spoofing' -Evidence $ev -Remediation $c[2]
            }
        }

        $tu = Get-Prop $p 'EnableTargetedUserProtection'
        $td = Get-Prop $p 'EnableTargetedDomainsProtection'
        $od = Get-Prop $p 'EnableOrganizationDomainsProtection'
        if ($null -ne $tu -or $null -ne $td) {
            $users = @(Get-Prop $p 'TargetedUsersToProtect' | Where-Object { $_ })
            $doms = @(Get-Prop $p 'TargetedDomainsToProtect' | Where-Object { $_ })
            $ev = Join-Evidence @(('EnableTargetedUserProtection: ' + (ConvertTo-Text $tu)), ('TargetedUsersToProtect: ' + $users.Count),
                ('EnableTargetedDomainsProtection: ' + (ConvertTo-Text $td)), ('TargetedDomainsToProtect: ' + $doms.Count),
                ('EnableOrganizationDomainsProtection: ' + (ConvertTo-Text $od)),
                ('TargetedUserProtectionAction: ' + (ConvertTo-Text (Get-Prop $p 'TargetedUserProtectionAction'))),
                ('TargetedDomainProtectionAction: ' + (ConvertTo-Text (Get-Prop $p 'TargetedDomainProtectionAction'))))
            $userOk = (Test-IsTrue $tu) -and $users.Count -gt 0
            $domOk = ((Test-IsTrue $td) -and $doms.Count -gt 0) -or (Test-IsTrue $od)
            if ($userOk -and $domOk) {
                Add-Finding -Area $A -Check 'User and domain impersonation protection (Defender for Office 365)' -Object $pn -Status PASS -Level 'Best Practice' -Control 'Impersonation' -Evidence $ev
            } elseif ($userOk -or $domOk) {
                Add-Finding -Area $A -Check 'User and domain impersonation protection (Defender for Office 365)' -Object $pn -Status WARN -Level 'Best Practice' -Control 'Impersonation' -Evidence $ev `
                    -Remediation 'Configure both user impersonation (key staff such as executives and finance approvers) and domain impersonation (owned and partner domains), with quarantine as the action.'
            } else {
                Add-Finding -Area $A -Check 'User and domain impersonation protection (Defender for Office 365)' -Object $pn -Status WARN -Level 'Best Practice' -Control 'Impersonation' -Evidence $ev `
                    -Remediation 'No impersonation protection is configured in this policy. If the tenant is licensed for Defender for Office 365, turn on user and domain impersonation protection or apply the Standard/Strict preset. If not licensed, record this as a licensing gap.'
            }
        }

        $tips = @()
        foreach ($tp in @('EnableSimilarUsersSafetyTips','EnableSimilarDomainsSafetyTips','EnableUnusualCharactersSafetyTips','EnableFirstContactSafetyTips')) {
            if (Test-HasProp $p $tp) { $tips += ($tp + ': ' + (ConvertTo-Text (Get-Prop $p $tp))) }
        }
        if ($tips.Count -gt 0) {
            $off = @($tips | Where-Object { $_ -match ': False$' })
            if ($off.Count -eq 0) {
                Add-Finding -Area $A -Check 'Impersonation and first contact safety tips' -Object $pn -Status PASS -Level 'Best Practice' -Evidence ($tips -join '; ')
            } else {
                Add-Finding -Area $A -Check 'Impersonation and first contact safety tips' -Object $pn -Status WARN -Level 'Best Practice' -Evidence ($tips -join '; ') `
                    -Remediation 'Turn on the user, domain and unusual character impersonation safety tips and the first contact safety tip.'
            }
        }
        $thr = Get-Prop $p 'PhishThresholdLevel'
        if ($null -ne $thr) {
            $ev = 'PhishThresholdLevel: ' + (ConvertTo-Text $thr)
            $tn = 0
            if ([int]::TryParse([string]$thr, [ref]$tn) -and $tn -ge 2) {
                Add-Finding -Area $A -Check 'Phishing email threshold' -Object $pn -Status PASS -Level 'Best Practice' -Evidence $ev
            } else {
                Add-Finding -Area $A -Check 'Phishing email threshold' -Object $pn -Status WARN -Level 'Best Practice' -Evidence $ev `
                    -Remediation 'The phishing threshold is below 2 (Aggressive). Consider 2 or higher, as used by the Standard/Strict preset policies, after piloting.'
            }
        }
    }
} else {
    Add-Finding -Area $A -Check 'Anti-phishing policies' -Status INFO -Evidence ('Get-AntiPhishPolicy unavailable: ' + (Get-CollectError 'Get-AntiPhishPolicy'))
}

# ===========================================================================
# 6. Anti-malware
# ===========================================================================
$A = 'Anti-malware'
if (Test-Collected 'Get-MalwareFilterPolicy') {
    foreach ($p in @($Malware)) {
        $pn = [string](Get-Prop $p 'Name')
        $ff = Get-Prop $p 'EnableFileFilter'
        $ev = Join-Evidence @(('EnableFileFilter: ' + (ConvertTo-Text $ff)), ('FileTypeAction: ' + (ConvertTo-Text (Get-Prop $p 'FileTypeAction'))))
        if ($null -eq $ff) {
            Add-Finding -Area $A -Check 'Common attachment types filter' -Object $pn -Status INFO -Level SHOULD -Control '15.2.37.C.01' -Evidence 'EnableFileFilter property not present.' -ExternalRef 'V9'
        } elseif (Test-IsTrue $ff) {
            Add-Finding -Area $A -Check 'Common attachment types filter' -Object $pn -Status PASS -Level SHOULD -Control '15.2.37.C.01' -Evidence $ev -ExternalRef 'V9'
        } else {
            Add-Finding -Area $A -Check 'Common attachment types filter' -Object $pn -Status FAIL -Level SHOULD -Control '15.2.37.C.01' -Evidence $ev -ExternalRef 'V9' `
                -Remediation 'Turn on the common attachments filter in this anti-malware policy so executable and other high-risk attachment types are blocked.'
        }
        $zap = Get-Prop $p 'ZapEnabled'
        if ($null -ne $zap) {
            if (Test-IsTrue $zap) {
                Add-Finding -Area $A -Check 'Malware ZAP' -Object $pn -Status PASS -Level SHOULD -Control '15.2.37.C.01' -Evidence ('ZapEnabled: ' + (ConvertTo-Text $zap)) -ExternalRef 'V9'
            } else {
                Add-Finding -Area $A -Check 'Malware ZAP' -Object $pn -Status FAIL -Level SHOULD -Control '15.2.37.C.01' -Evidence ('ZapEnabled: ' + (ConvertTo-Text $zap)) -ExternalRef 'V9' `
                    -Remediation 'Turn on zero-hour auto purge for malware.'
            }
        }
        $intN = Test-IsTrue (Get-Prop $p 'EnableInternalSenderAdminNotifications')
        $extN = Test-IsTrue (Get-Prop $p 'EnableExternalSenderAdminNotifications')
        $evn = Join-Evidence @(('InternalSenderAdminNotifications: ' + (ConvertTo-Text $intN) + ' ' + (ConvertTo-Text (Get-Prop $p 'InternalSenderAdminAddress'))),
            ('ExternalSenderAdminNotifications: ' + (ConvertTo-Text $extN) + ' ' + (ConvertTo-Text (Get-Prop $p 'ExternalSenderAdminAddress'))))
        if ($intN -or $extN) {
            Add-Finding -Area $A -Check 'Administrator notification of malware detections' -Object $pn -Status PASS -Level SHOULD -Control '15.2.40.C.02' -Evidence $evn -ExternalRef 'V9'
        } else {
            Add-Finding -Area $A -Check 'Administrator notification of malware detections' -Object $pn -Status WARN -Level SHOULD -Control '15.2.40.C.02' -Evidence $evn -ExternalRef 'V9' `
                -Remediation 'Notify an administrator address when malware is detected from internal or external senders, so blocked mail is logged and followed up.'
        }
    }
} else {
    Add-Finding -Area $A -Check 'Anti-malware policies' -Status INFO -Evidence ('Get-MalwareFilterPolicy unavailable: ' + (Get-CollectError 'Get-MalwareFilterPolicy'))
}

# ===========================================================================
# 7. Defender for Office 365
# ===========================================================================
$A = 'Defender for Office 365'
$defenderUnavail = 'Defender for Office 365 cmdlet unavailable for this tenant or account (typically not licensed for Defender for Office 365 Plan 1/2, or insufficient read permissions).'

if (-not (Test-Collected 'Get-SafeAttachmentPolicy')) {
    Add-Finding -Area $A -Check 'Safe Attachments policies' -Status 'NOT LICENSED' -Level SHOULD -Control '15.2.37.C.01' -Evidence ($defenderUnavail + ' ' + (Get-CollectError 'Get-SafeAttachmentPolicy')) -ExternalRef 'V9' `
        -Remediation 'Confirm licensing. Without Safe Attachments, rely on the anti-malware common attachments filter and consider Defender for Office 365 Plan 1.'
} else {
    $sa = @($SafeAtt)
    if ($sa.Count -eq 0) {
        Add-Finding -Area $A -Check 'Safe Attachments policies' -Status WARN -Level SHOULD -Control '15.2.37.C.01' -Evidence 'No custom Safe Attachments policies. Check whether a preset security policy (Standard/Strict) or built-in protection provides Safe Attachments.' -ExternalRef 'V9' `
            -Remediation 'Apply the Standard or Strict preset security policy, or create a Safe Attachments policy for all recipients with action Block.'
    }
    foreach ($p in $sa) {
        $pn = [string](Get-Prop $p 'Name')
        $en = Get-Prop $p 'Enable'
        $act = ConvertTo-Text (Get-Prop $p 'Action')
        $ruleState = Get-RuleStateForPolicy $SafeAttRule $pn
        $ev = Join-Evidence @(('Enable: ' + (ConvertTo-Text $en)), ('Action: ' + $act), ('Redirect: ' + (ConvertTo-Text (Get-Prop $p 'Redirect'))), $(if ($ruleState) { 'Rule state: ' + $ruleState } else { '' }))
        if ((Test-IsTrue $en) -and $act -and $act -ine 'Allow') {
            if ($act -ieq 'Block') {
                Add-Finding -Area $A -Check 'Safe Attachments enabled' -Object $pn -Status PASS -Level SHOULD -Control '15.2.37.C.01' -Evidence $ev -ExternalRef 'V9'
            } else {
                Add-Finding -Area $A -Check 'Safe Attachments enabled' -Object $pn -Status WARN -Level SHOULD -Control '15.2.37.C.01' -Evidence $ev -ExternalRef 'V9' `
                    -Remediation 'Safe Attachments is on but the action is not Block. Block is recommended; Dynamic Delivery is acceptable where delivery delay matters.'
            }
        } else {
            Add-Finding -Area $A -Check 'Safe Attachments enabled' -Object $pn -Status FAIL -Level SHOULD -Control '15.2.37.C.01' -Evidence $ev -ExternalRef 'V9' `
                -Remediation 'Turn on this Safe Attachments policy with action Block, and make sure a rule applies it to all recipients.'
        }
    }
    if (Test-Collected 'Get-SafeAttachmentRule') {
        $txt = (@($SafeAttRule) | ForEach-Object { (ConvertTo-Text (Get-Prop $_ 'Name')) + '=' + (ConvertTo-Text (Get-Prop $_ 'State')) }) -join ', '
        Add-Finding -Area $A -Check 'Safe Attachments policy rules' -Status INFO -Level SHOULD -Control '15.2.37.C.01' -ExternalRef 'V9' `
            -Evidence (Join-Evidence @(('Rules: ' + @($SafeAttRule).Count), $txt))
    }
}

if (-not (Test-Collected 'Get-SafeLinksPolicy')) {
    Add-Finding -Area $A -Check 'Safe Links policies' -Status 'NOT LICENSED' -Level SHOULD -Control '15.2.38.C.01' -Evidence ($defenderUnavail + ' ' + (Get-CollectError 'Get-SafeLinksPolicy')) -ExternalRef 'V9' `
        -Remediation 'Confirm licensing. Safe Links checks URLs at click time; without it, rely on built-in phishing protection and user reporting.'
} else {
    $sl = @($SafeLinks)
    if ($sl.Count -eq 0) {
        Add-Finding -Area $A -Check 'Safe Links policies' -Status WARN -Level SHOULD -Control '15.2.38.C.01' -Evidence 'No custom Safe Links policies. Check whether a preset security policy (Standard/Strict) or built-in protection provides Safe Links.' -ExternalRef 'V9' `
            -Remediation 'Apply the Standard or Strict preset security policy, or create a Safe Links policy for all recipients.'
    }
    foreach ($p in $sl) {
        $pn = [string](Get-Prop $p 'Name')
        $email = Get-Prop $p 'EnableSafeLinksForEmail'
        $ruleState = Get-RuleStateForPolicy $SafeLinksRl $pn
        $ev = Join-Evidence @(('EnableSafeLinksForEmail: ' + (ConvertTo-Text $email)), ('IsEnabled: ' + (ConvertTo-Text (Get-Prop $p 'IsEnabled'))),
            ('EnableSafeLinksForTeams: ' + (ConvertTo-Text (Get-Prop $p 'EnableSafeLinksForTeams'))),
            ('EnableSafeLinksForOffice: ' + (ConvertTo-Text (Get-Prop $p 'EnableSafeLinksForOffice'))), ('ScanUrls: ' + (ConvertTo-Text (Get-Prop $p 'ScanUrls'))),
            ('EnableForInternalSenders: ' + (ConvertTo-Text (Get-Prop $p 'EnableForInternalSenders'))),
            ('AllowClickThrough: ' + (ConvertTo-Text (Get-Prop $p 'AllowClickThrough'))),
            ('TrackClicks: ' + (ConvertTo-Text (Get-Prop $p 'TrackClicks'))),
            $(if ($ruleState) { 'Rule state: ' + $ruleState } else { '' }))
        $on = (Test-IsTrue $email) -or (Test-IsTrue (Get-Prop $p 'IsEnabled'))
        if ($on) {
            $weak = @()
            if ((Test-HasProp $p 'AllowClickThrough') -and (Test-IsTrue (Get-Prop $p 'AllowClickThrough'))) { $weak += 'click-through to blocked URLs allowed' }
            if ((Test-HasProp $p 'EnableForInternalSenders') -and -not (Test-IsTrue (Get-Prop $p 'EnableForInternalSenders'))) { $weak += 'internal senders not scanned' }
            if ($weak.Count -gt 0) {
                Add-Finding -Area $A -Check 'Safe Links enabled for email' -Object $pn -Status WARN -Level SHOULD -Control '15.2.38.C.01' -Evidence $ev -ExternalRef 'V9' `
                    -Remediation ('Safe Links is on but: ' + ($weak -join ', ') + '. Disallow click-through to blocked URLs and apply Safe Links to internal senders.')
            } else {
                Add-Finding -Area $A -Check 'Safe Links enabled for email' -Object $pn -Status PASS -Level SHOULD -Control '15.2.38.C.01' -Evidence $ev -ExternalRef 'V9'
            }
        } else {
            Add-Finding -Area $A -Check 'Safe Links enabled for email' -Object $pn -Status FAIL -Level SHOULD -Control '15.2.38.C.01' -Evidence $ev -ExternalRef 'V9' `
                -Remediation 'Turn on Safe Links for email messages in this policy and make sure a rule applies it to all recipients.'
        }
    }
}

if (Test-Collected 'Get-AtpPolicyForO365') {
    $g = $null
    if (@($AtpO365).Count -gt 0) { $g = @($AtpO365)[0] }
    if ($null -ne $g) {
        $ev = Join-Evidence @(('EnableATPForSPOTeamsODB: ' + (ConvertTo-Text (Get-Prop $g 'EnableATPForSPOTeamsODB'))),
            ('EnableSafeDocs: ' + (ConvertTo-Text (Get-Prop $g 'EnableSafeDocs'))), ('AllowSafeDocsOpen: ' + (ConvertTo-Text (Get-Prop $g 'AllowSafeDocsOpen'))))
        if (Test-IsTrue (Get-Prop $g 'EnableATPForSPOTeamsODB')) {
            Add-Finding -Area $A -Check 'Safe Attachments for SharePoint, OneDrive and Teams' -Status PASS -Level SHOULD -Control '15.2.37.C.01' -Evidence $ev -ExternalRef 'V9'
        } else {
            Add-Finding -Area $A -Check 'Safe Attachments for SharePoint, OneDrive and Teams' -Status WARN -Level SHOULD -Control '15.2.37.C.01' -Evidence $ev -ExternalRef 'V9' `
                -Remediation 'Turn on Safe Attachments for SharePoint, OneDrive and Microsoft Teams in the Defender portal global settings.'
        }
    }
} else {
    Add-Finding -Area $A -Check 'Safe Attachments for SharePoint, OneDrive and Teams' -Status 'NOT LICENSED' -Level SHOULD -Control '15.2.37.C.01' -Evidence ($defenderUnavail + ' ' + (Get-CollectError 'Get-AtpPolicyForO365')) -ExternalRef 'V9'
}

foreach ($pr in @(@('Get-EOPProtectionPolicyRule', $EopRules, 'Built-in / preset EOP protection policy rules'), @('Get-ATPProtectionPolicyRule', $AtpRules, 'Preset Defender for Office 365 protection policy rules'))) {
    if (Test-Collected $pr[0]) {
        $rules = @($pr[1])
        $txt = ($rules | ForEach-Object { (ConvertTo-Text (Get-Prop $_ 'Name')) + '=' + (ConvertTo-Text (Get-Prop $_ 'State')) }) -join ', '
        Add-Finding -Area $A -Check $pr[2] -Status INFO -Level 'Best Practice' -Evidence (Join-Evidence @(('Rules: ' + $rules.Count), $txt)) `
            -Remediation 'Preset policies can protect recipients not covered by custom policies; check preset policy assignments when interpreting custom policy findings.'
    } elseif ($pr[0] -eq 'Get-ATPProtectionPolicyRule') {
        Add-Finding -Area $A -Check $pr[2] -Status 'NOT LICENSED' -Level 'Best Practice' -Evidence ($defenderUnavail + ' ' + (Get-CollectError $pr[0]))
    } else {
        Add-Finding -Area $A -Check $pr[2] -Status INFO -Level 'Best Practice' -Evidence ($pr[0] + ' unavailable: ' + (Get-CollectError $pr[0]))
    }
}

# ===========================================================================
# 8. Transport (mail flow) rules
# ===========================================================================
$A = 'Transport rules'
if (Test-Collected 'Get-TransportRule') {
    $rules = @($Transport)
    Add-Finding -Area $A -Check 'Transport rules present' -Status INFO -Level 'Best Practice' -Evidence ('Rules: ' + $rules.Count + '; enabled: ' + @($rules | Where-Object { ([string](Get-Prop $_ 'State')) -ieq 'Enabled' }).Count)
    foreach ($tr in $rules) {
        $rn = [string](Get-Prop $tr 'Name')
        $state = [string](Get-Prop $tr 'State')
        $enabled = ($state -ieq 'Enabled')
        $issues = @()
        $scl = Get-Prop $tr 'SetSCL'
        $sclBypass = ($null -ne $scl -and ([string]$scl) -eq '-1')
        if ($sclBypass) { $issues += 'bypasses spam filtering (SetSCL -1)' }
        foreach ($rp in @('RedirectMessageTo','BlindCopyTo','CopyTo','AddToRecipients')) {
            $vals = @(Get-Prop $tr $rp | Where-Object { $_ })
            $ext = @($vals | Where-Object { $dd = Get-DomainPart ([string]$_); $dd -and -not (Test-InternalDomain $dd) })
            if ($ext.Count -gt 0) { $issues += ($rp + ' to external address(es): ' + (ConvertTo-Text $ext)) }
        }
        $dh = @(Get-Prop $tr 'DeleteMessageHeader' | Where-Object { $_ })
        if ($dh.Count -gt 0) { $issues += ('deletes header(s): ' + (ConvertTo-Text $dh)) }
        $shn = ConvertTo-Text (Get-Prop $tr 'SetHeaderName')
        if ($shn -and $shn -match '(?i)^(Authentication-Results|ARC-|Received-SPF|X-MS-Exchange-Organization-SCL)') { $issues += ('modifies authentication header: ' + $shn) }
        $senderIp = @(Get-Prop $tr 'SenderIpRanges' | Where-Object { $_ })
        if ($senderIp.Count -gt 0 -and $sclBypass) { $issues += ('scoped by sender IP range(s): ' + (ConvertTo-Text $senderIp)) }
        if ($issues.Count -eq 0) { continue }
        $ev = Join-Evidence @(('State: ' + $state), ('Mode: ' + (ConvertTo-Text (Get-Prop $tr 'Mode'))), ('Priority: ' + (ConvertTo-Text (Get-Prop $tr 'Priority'))), ($issues -join '; '))
        if ($enabled) {
            Add-Finding -Area $A -Check 'Risky transport rule' -Object $rn -Status FAIL -Level 'Best Practice' -Control 'Filtering bypass / exfiltration' -Evidence $ev `
                -Remediation 'Review this rule with its owner. Remove spam filter bypasses (SCL -1) unless tightly scoped to authenticated internal systems, remove external redirects or BCCs that are not approved, and do not delete or alter authentication headers. Disable unused rules.'
        } else {
            Add-Finding -Area $A -Check 'Risky transport rule (disabled)' -Object $rn -Status INFO -Level 'Best Practice' -Control 'Filtering bypass / exfiltration' -Evidence $ev `
                -Remediation 'Disabled rule with risky actions; delete it if no longer needed so it cannot be turned on again unnoticed.'
        }
    }
    $risky = @($Findings | Where-Object { $_.Area -eq $A -and $_.Check -like 'Risky transport rule*' })
    if ($risky.Count -eq 0) {
        Add-Finding -Area $A -Check 'Transport rule security review' -Status PASS -Level 'Best Practice' -Control 'Filtering bypass / exfiltration' `
            -Evidence 'No rules bypass spam filtering (SCL -1), redirect or BCC externally, or delete/modify authentication headers.'
    }
} else {
    Add-Finding -Area $A -Check 'Transport rules' -Status INFO -Evidence ('Get-TransportRule unavailable: ' + (Get-CollectError 'Get-TransportRule'))
}

# ===========================================================================
# 9. Connectors & TLS
# ===========================================================================
$A = 'Connectors and TLS'
if (Test-Collected 'Get-InboundConnector') {
    $conns = @($InConn)
    Add-Finding -Area $A -Check 'Inbound connectors present' -Status INFO -Level MUST -Control '15.2.44.C.01' -Evidence ('Inbound connectors: ' + $conns.Count) -ExternalRef 'V6'
    foreach ($c in $conns) {
        $cn = [string](Get-Prop $c 'Name')
        $en = Test-IsTrue (Get-Prop $c 'Enabled')
        $type = ConvertTo-Text (Get-Prop $c 'ConnectorType')
        $reqTls = Test-IsTrue (Get-Prop $c 'RequireTls')
        $tls = ConvertTo-Text (Get-Prop $c 'TlsSettings')
        $rip = Test-IsTrue (Get-Prop $c 'RestrictDomainsToIPAddresses')
        $rcert = Test-IsTrue (Get-Prop $c 'RestrictDomainsToCertificate')
        $ips = @(Get-Prop $c 'SenderIPAddresses' | Where-Object { $_ })
        $doms = @(Get-Prop $c 'SenderDomains' | Where-Object { $_ })
        $treat = Test-IsTrue (Get-Prop $c 'TreatMessagesAsInternal')
        $ev = Join-Evidence @(('Enabled: ' + (ConvertTo-Text $en)), ('ConnectorType: ' + $type), ('RequireTls: ' + (ConvertTo-Text $reqTls)), $(if ($tls) { 'TlsSettings: ' + $tls } else { '' }),
            ('RestrictDomainsToIPAddresses: ' + (ConvertTo-Text $rip)), ('SenderIPAddresses: ' + (ConvertTo-Text $ips)),
            ('RestrictDomainsToCertificate: ' + (ConvertTo-Text $rcert)), ('SenderDomains: ' + (ConvertTo-Text $doms)), ('TreatMessagesAsInternal: ' + (ConvertTo-Text $treat)))
        if (-not $en) {
            Add-Finding -Area $A -Check 'Inbound connector (disabled)' -Object $cn -Status INFO -Level MUST -Control '15.2.44.C.01' -Evidence $ev -ExternalRef 'V6'
            continue
        }
        $restricted = ($rip -and $ips.Count -gt 0) -or $rcert
        if (-not $restricted) {
            Add-Finding -Area $A -Check 'Inbound connector sender restriction (open relay risk)' -Object $cn -Status FAIL -Level MUST -Control '15.2.44.C.01' -Evidence $ev -ExternalRef 'V6' `
                -Remediation 'This enabled inbound connector does not restrict senders to specific IP addresses or a certificate. Restrict it to the partner or on-premises IP ranges, or to the partner certificate, so it cannot be used as an open relay.'
        } else {
            Add-Finding -Area $A -Check 'Inbound connector sender restriction (open relay risk)' -Object $cn -Status PASS -Level MUST -Control '15.2.44.C.01' -Evidence $ev -ExternalRef 'V6'
        }
        if ($reqTls) {
            Add-Finding -Area $A -Check 'Inbound connector requires TLS' -Object $cn -Status PASS -Level MUST -Control '15.2.46.C.01' -Evidence $ev -ExternalRef 'V6'
        } else {
            Add-Finding -Area $A -Check 'Inbound connector requires TLS' -Object $cn -Status WARN -Level MUST -Control '15.2.46.C.01' -Evidence $ev -ExternalRef 'V6' `
                -Remediation 'Require TLS on this inbound connector so mail from the partner or on-premises system travels over an encrypted channel.'
        }
        if ($treat) {
            Add-Finding -Area $A -Check 'Inbound connector treats messages as internal' -Object $cn -Status WARN -Level 'Best Practice' -Control 'Anti-spoofing' -Evidence $ev -ExternalRef 'V6' `
                -Remediation 'TreatMessagesAsInternal lets mail arriving on this connector skip external sender protections. Confirm it is only used for trusted hybrid mail flow.'
        }
    }
} else {
    Add-Finding -Area $A -Check 'Inbound connectors' -Status INFO -Evidence ('Get-InboundConnector unavailable: ' + (Get-CollectError 'Get-InboundConnector')) -ExternalRef 'V6'
}

if (Test-Collected 'Get-OutboundConnector') {
    $conns = @($OutConn)
    Add-Finding -Area $A -Check 'Outbound connectors present' -Status INFO -Level SHOULD -Control '15.2.47.C.01' -Evidence ('Outbound connectors: ' + $conns.Count) -ExternalRef 'V6'
    foreach ($c in $conns) {
        $cn = [string](Get-Prop $c 'Name')
        $en = Test-IsTrue (Get-Prop $c 'Enabled')
        $tls = ConvertTo-Text (Get-Prop $c 'TlsSettings')
        $hosts = @(Get-Prop $c 'SmartHosts' | Where-Object { $_ })
        $rcpt = @(Get-Prop $c 'RecipientDomains' | Where-Object { $_ })
        $ev = Join-Evidence @(('Enabled: ' + (ConvertTo-Text $en)), ('ConnectorType: ' + (ConvertTo-Text (Get-Prop $c 'ConnectorType'))), ('TlsSettings: ' + $(if ($tls) { $tls } else { '(none / opportunistic)' })),
            ('SmartHosts: ' + (ConvertTo-Text $hosts)), ('RecipientDomains: ' + (ConvertTo-Text $rcpt)), ('UseMXRecord: ' + (ConvertTo-Text (Get-Prop $c 'UseMXRecord'))),
            ('AllAcceptedDomains: ' + (ConvertTo-Text (Get-Prop $c 'AllAcceptedDomains'))))
        if (-not $en) {
            Add-Finding -Area $A -Check 'Outbound connector (disabled)' -Object $cn -Status INFO -Level SHOULD -Control '15.2.47.C.01' -Evidence $ev -ExternalRef 'V6'
        } elseif ($tls -match 'DomainValidation|CertificateValidation') {
            Add-Finding -Area $A -Check 'Outbound connector enforces TLS validation' -Object $cn -Status PASS -Level SHOULD -Control '15.2.47.C.01' -Evidence $ev -ExternalRef 'V6'
        } else {
            Add-Finding -Area $A -Check 'Outbound connector enforces TLS validation' -Object $cn -Status WARN -Level SHOULD -Control '15.2.47.C.01' -Evidence $ev -ExternalRef 'V6' `
                -Remediation 'This outbound connector does not enforce TLS with domain or certificate validation. Where the partner supports it, require TLS with certificate validation, or domain validation against the partner mail certificate.'
        }
    }
} else {
    Add-Finding -Area $A -Check 'Outbound connectors' -Status INFO -Evidence ('Get-OutboundConnector unavailable: ' + (Get-CollectError 'Get-OutboundConnector')) -ExternalRef 'V6'
}

# ===========================================================================
# 10. Authentication, legacy protocols & Direct Send
# ===========================================================================
$A = 'Authentication, legacy protocols and Direct Send'
if ($null -ne $Org) {
    $oauth = Get-Prop $Org 'OAuth2ClientProfileEnabled'
    if ($null -ne $oauth) {
        if (Test-IsTrue $oauth) {
            Add-Finding -Area $A -Check 'Modern authentication enabled' -Status PASS -Level MUST -Control '15.2.46.C.01' -Evidence ('OAuth2ClientProfileEnabled: ' + (ConvertTo-Text $oauth))
        } else {
            Add-Finding -Area $A -Check 'Modern authentication enabled' -Status FAIL -Level MUST -Control '15.2.46.C.01' -Evidence ('OAuth2ClientProfileEnabled: ' + (ConvertTo-Text $oauth)) `
                -Remediation 'Turn on modern authentication for Exchange Online so clients use OAuth instead of Basic authentication.'
        }
    }
    $smtpOff = Get-Prop $Org 'SmtpClientAuthenticationDisabled'
    if ($null -ne $smtpOff) {
        if (Test-IsTrue $smtpOff) {
            Add-Finding -Area $A -Check 'SMTP AUTH disabled tenant-wide' -Status PASS -Level MUST -Control '15.2.46.C.01' -Evidence 'SmtpClientAuthenticationDisabled: True'
        } else {
            Add-Finding -Area $A -Check 'SMTP AUTH disabled tenant-wide' -Status WARN -Level MUST -Control '15.2.46.C.01' -Evidence ('SmtpClientAuthenticationDisabled: ' + (ConvertTo-Text $smtpOff)) `
                -Remediation 'SMTP AUTH is enabled for the organisation. Disable it tenant-wide and re-enable it only on the specific mailboxes that need authenticated SMTP submission, with additional protection such as Conditional Access where available.'
        }
    }
    if (Test-HasProp $Org 'RejectDirectSend') {
        $rds = Get-Prop $Org 'RejectDirectSend'
        if (Test-IsTrue $rds) {
            Add-Finding -Area $A -Check 'Direct Send rejected' -Status PASS -Level 'Best Practice' -Control 'Anti-spoofing' -Evidence 'RejectDirectSend: True' -ExternalRef 'V3, V5'
        } else {
            Add-Finding -Area $A -Check 'Direct Send rejected' -Status WARN -Level 'Best Practice' -Control 'Anti-spoofing' -Evidence ('RejectDirectSend: ' + (ConvertTo-Text $rds)) -ExternalRef 'V3, V5' `
                -Remediation 'Direct Send lets unauthenticated devices or apps deliver mail to internal recipients as internal senders and is abused for internal phishing. Inventory legitimate Direct Send sources, move them to authenticated submission or a connector, then reject Direct Send.'
        }
    } else {
        Add-Finding -Area $A -Check 'Direct Send rejected' -Status INFO -Level 'Best Practice' -Control 'Anti-spoofing' -Evidence 'RejectDirectSend property not exposed in this tenant or module version. Review Direct Send use through message trace.' -ExternalRef 'V3, V5'
    }
    $defAuth = ConvertTo-Text (Get-Prop $Org 'DefaultAuthenticationPolicy')
    if ($defAuth) { $defAuthEv = 'DefaultAuthenticationPolicy: ' + $defAuth } else { $defAuthEv = 'No organisation default authentication policy set (Basic authentication is blocked by default for Exchange Online).' }
    Add-Finding -Area $A -Check 'Default authentication policy' -Status INFO -Level MUST -Control '15.2.46.C.01' -Evidence $defAuthEv
}

if (Test-Collected 'Get-AuthenticationPolicy') {
    $pols = @($AuthPolicy)
    if ($pols.Count -eq 0) {
        Add-Finding -Area $A -Check 'Authentication policies block Basic authentication' -Status PASS -Level MUST -Control '15.2.46.C.01' -Evidence 'No authentication policies defined; Exchange Online blocks Basic authentication by default.'
    }
    $basicProps = @('AllowBasicAuthActiveSync','AllowBasicAuthAutodiscover','AllowBasicAuthImap','AllowBasicAuthMapi','AllowBasicAuthOfflineAddressBook','AllowBasicAuthOutlookService','AllowBasicAuthPop','AllowBasicAuthPowershell','AllowBasicAuthReportingWebServices','AllowBasicAuthRpc','AllowBasicAuthSmtp','AllowBasicAuthWebServices','AllowBasicAuth')
    foreach ($p in $pols) {
        $pn = [string](Get-Prop $p 'Name')
        $allowed = @()
        $seen = @()
        foreach ($bp in $basicProps) {
            if (Test-HasProp $p $bp) {
                $seen += ($bp + ': ' + (ConvertTo-Text (Get-Prop $p $bp)))
                if (Test-IsTrue (Get-Prop $p $bp)) { $allowed += $bp }
            }
        }
        if ($allowed.Count -gt 0) {
            Add-Finding -Area $A -Check 'Authentication policies block Basic authentication' -Object $pn -Status FAIL -Level MUST -Control '15.2.46.C.01' -Evidence ($seen -join '; ') `
                -Remediation ('This authentication policy allows Basic authentication for: ' + ($allowed -join ', ') + '. Block Basic authentication for all protocols.')
        } else {
            if ($seen.Count -gt 0) { $evb = $seen -join '; ' } else { $evb = 'No Basic authentication allowances set.' }
            Add-Finding -Area $A -Check 'Authentication policies block Basic authentication' -Object $pn -Status PASS -Level MUST -Control '15.2.46.C.01' -Evidence $evb
        }
    }
} else {
    Add-Finding -Area $A -Check 'Authentication policies block Basic authentication' -Status INFO -Level MUST -Control '15.2.46.C.01' -Evidence ('Get-AuthenticationPolicy unavailable: ' + (Get-CollectError 'Get-AuthenticationPolicy'))
}

if ($IncludeMailboxProtocolScan) {
    if (Test-Collected 'Get-CASMailbox') {
        $smtpOn = @(); $popOn = @(); $imapOn = @(); $asOn = @()
        $orgSmtpDisabled = Test-IsTrue (Get-Prop $Org 'SmtpClientAuthenticationDisabled')
        foreach ($m in @($CasMailboxes)) {
            $id = ConvertTo-Text (Get-Prop $m 'PrimarySmtpAddress')
            if (-not $id) { $id = ConvertTo-Text (Get-Prop $m 'DisplayName') }
            if (Test-HasProp $m 'SmtpClientAuthenticationDisabled') {
                $ms = Get-Prop $m 'SmtpClientAuthenticationDisabled'
                if ($null -eq $ms -or ([string]$ms).Trim() -eq '') { if (-not $orgSmtpDisabled) { $smtpOn += $id } }
                elseif (-not (Test-IsTrue $ms)) { $smtpOn += $id }
            }
            if (Test-IsTrue (Get-Prop $m 'PopEnabled')) { $popOn += $id }
            if (Test-IsTrue (Get-Prop $m 'ImapEnabled')) { $imapOn += $id }
            if (Test-IsTrue (Get-Prop $m 'ActiveSyncEnabled')) { $asOn += $id }
        }
        $capNote = 'Mailboxes examined: ' + @($CasMailboxes).Count + ' of ' + $CasTotal
        if ($CasCapped) { $capNote += ' (limit reached; rerun with -MailboxProtocolScanLimit 0 to scan all)' }
        if ($smtpOn.Count -gt 0) {
            Add-Finding -Area $A -Check 'Per-mailbox SMTP AUTH exceptions' -Status WARN -Level MUST -Control '15.2.46.C.01' -Evidence ($capNote + '; SMTP AUTH enabled for ' + $smtpOn.Count + ' mailbox(es): ' + (($smtpOn | Select-Object -First 50) -join ', ')) `
                -Remediation 'Review each mailbox with SMTP AUTH enabled, disable it where not required, and protect remaining accounts (dedicated accounts and strong authentication).'
        } else {
            Add-Finding -Area $A -Check 'Per-mailbox SMTP AUTH exceptions' -Status PASS -Level MUST -Control '15.2.46.C.01' -Evidence ($capNote + '; no mailbox has SMTP AUTH enabled.')
        }
        Add-Finding -Area $A -Check 'Per-mailbox POP / IMAP / ActiveSync enabled' -Status INFO -Level 'Best Practice' -Evidence ($capNote + '; POP enabled: ' + $popOn.Count + '; IMAP enabled: ' + $imapOn.Count + '; ActiveSync enabled: ' + $asOn.Count + '. POP/IMAP use modern authentication where supported; disable protocols that are not needed.')
    } else {
        Add-Finding -Area $A -Check 'Per-mailbox protocol scan' -Status INFO -Evidence ('Get-CASMailbox unavailable: ' + (Get-CollectError 'Get-CASMailbox'))
    }
} else {
    Add-Finding -Area $A -Check 'Per-mailbox protocol exceptions' -Status INFO -Level 'Best Practice' -Evidence 'Not scanned (run with -IncludeMailboxProtocolScan to check per-mailbox SMTP AUTH, POP and IMAP overrides).'
}

# ===========================================================================
# 11. External sender tagging, Tenant Allow/Block List, quarantine
# ===========================================================================
$A = 'External sender tagging, allow/block lists and quarantine'
if (Test-Collected 'Get-ExternalInOutlook') {
    $e = $null
    if (@($ExtOutlook).Count -gt 0) { $e = @($ExtOutlook)[0] }
    $en = Get-Prop $e 'Enabled'
    $ev = Join-Evidence @(('Enabled: ' + (ConvertTo-Text $en)), ('AllowList: ' + (ConvertTo-Text (Get-Prop $e 'AllowList'))))
    if (Test-IsTrue $en) {
        Add-Finding -Area $A -Check 'External sender tagging in Outlook' -Status PASS -Level 'Best Practice' -Evidence $ev
    } else {
        Add-Finding -Area $A -Check 'External sender tagging in Outlook' -Status WARN -Level 'Best Practice' -Evidence $ev `
            -Remediation 'Turn on native external sender identification in Outlook so users can see when mail comes from outside the organisation.'
    }
} else {
    Add-Finding -Area $A -Check 'External sender tagging in Outlook' -Status INFO -Level 'Best Practice' -Evidence ('Get-ExternalInOutlook unavailable: ' + (Get-CollectError 'Get-ExternalInOutlook'))
}

foreach ($tl in @(@('Get-TenantAllowBlockListItems (Sender)', $TablSender, 'senders'), @('Get-TenantAllowBlockListItems (Url)', $TablUrl, 'URLs'))) {
    if (-not (Test-Collected $tl[0])) {
        Add-Finding -Area $A -Check ('Tenant Allow/Block List (' + $tl[2] + ')') -Status INFO -Level 'Best Practice' -Evidence ($tl[0] + ' unavailable: ' + (Get-CollectError $tl[0]))
        continue
    }
    $items = @($tl[1])
    $allows = @($items | Where-Object { (ConvertTo-Text (Get-Prop $_ 'Action')) -ieq 'Allow' })
    $blocks = @($items | Where-Object { (ConvertTo-Text (Get-Prop $_ 'Action')) -ieq 'Block' })
    $noExpiry = @($allows | Where-Object { $x = Get-Prop $_ 'ExpirationDate'; ($null -eq $x) -or ([string]$x -match '(?i)never') })
    $vals = @($allows | ForEach-Object { ConvertTo-Text (Get-Prop $_ 'Value') } | Select-Object -First 40)
    $ev = Join-Evidence @(('Entries: ' + $items.Count), ('Allow: ' + $allows.Count), ('Block: ' + $blocks.Count), ('Allow entries without expiry: ' + $noExpiry.Count), $(if ($vals.Count -gt 0) { 'Allowed values: ' + ($vals -join ', ') } else { '' }))
    if ($allows.Count -eq 0) {
        Add-Finding -Area $A -Check ('Tenant Allow/Block List (' + $tl[2] + ')') -Status PASS -Level 'Best Practice' -Control 'Anti-spoofing' -Evidence $ev
    } elseif ($noExpiry.Count -gt 0) {
        Add-Finding -Area $A -Check ('Tenant Allow/Block List (' + $tl[2] + ')') -Status WARN -Level 'Best Practice' -Control 'Anti-spoofing' -Evidence $ev `
            -Remediation 'Allow entries bypass filtering. Review each allow entry, remove those no longer needed, and give the rest an expiry date with a documented owner.'
    } else {
        Add-Finding -Area $A -Check ('Tenant Allow/Block List (' + $tl[2] + ')') -Status WARN -Level 'Best Practice' -Control 'Anti-spoofing' -Evidence $ev `
            -Remediation 'Allow entries bypass filtering. Confirm each is still required and scoped as narrowly as possible.'
    }
}

if (Test-Collected 'Get-QuarantinePolicy') {
    foreach ($q in @($QuarPolicy)) {
        $qn = [string](Get-Prop $q 'Name')
        $eup = Get-Prop $q 'EndUserQuarantinePermissionsValue'
        if ($null -eq $eup) { $eup = Get-Prop $q 'EndUserQuarantinePermissions' }
        $ev = Join-Evidence @(('EndUserQuarantinePermissions: ' + (ConvertTo-Text $eup)), ('End-user spam notifications: ' + (ConvertTo-Text (Get-Prop $q 'ESNEnabled'))))
        Add-Finding -Area $A -Check 'Quarantine policy' -Object $qn -Status INFO -Level SHOULD -Control '15.2.41.C.02' -Evidence $ev -ExternalRef 'V9' `
            -Remediation 'For high confidence phishing and malware, end users should not be able to release quarantined messages themselves; use request-release or admin-only release.'
    }
} else {
    Add-Finding -Area $A -Check 'Quarantine policies' -Status INFO -Level SHOULD -Control '15.2.41.C.02' -Evidence ('Get-QuarantinePolicy unavailable: ' + (Get-CollectError 'Get-QuarantinePolicy')) -ExternalRef 'V9'
}

# ===========================================================================
# 12. Audit logging
# ===========================================================================
$A = 'Audit logging'
if (Test-Collected 'Get-AdminAuditLogConfig') {
    $ac = $null
    if (@($AuditCfg).Count -gt 0) { $ac = @($AuditCfg)[0] }
    $u = Get-Prop $ac 'UnifiedAuditLogIngestionEnabled'
    $ev = Join-Evidence @(('UnifiedAuditLogIngestionEnabled: ' + (ConvertTo-Text $u)), ('AdminAuditLogEnabled: ' + (ConvertTo-Text (Get-Prop $ac 'AdminAuditLogEnabled'))))
    if (Test-IsTrue $u) {
        Add-Finding -Area $A -Check 'Unified audit log ingestion' -Status PASS -Level SHOULD -Control '15.2.45.C.01' -Evidence $ev -ExternalRef 'V9'
    } else {
        Add-Finding -Area $A -Check 'Unified audit log ingestion' -Status FAIL -Level SHOULD -Control '15.2.45.C.01' -Evidence $ev -ExternalRef 'V9' `
            -Remediation 'Turn on unified audit log ingestion so mailbox, admin and mail flow activity is recorded for investigation and regular audit.'
    }
} else {
    Add-Finding -Area $A -Check 'Unified audit log ingestion' -Status INFO -Level SHOULD -Control '15.2.45.C.01' -Evidence ('Get-AdminAuditLogConfig unavailable: ' + (Get-CollectError 'Get-AdminAuditLogConfig')) -ExternalRef 'V9'
}
if ($null -ne $Org -and (Test-HasProp $Org 'AuditDisabled')) {
    $ad = Get-Prop $Org 'AuditDisabled'
    if (Test-IsTrue $ad) {
        Add-Finding -Area $A -Check 'Mailbox auditing by default' -Status FAIL -Level SHOULD -Control '15.2.45.C.01' -Evidence 'AuditDisabled: True' `
            -Remediation 'Mailbox auditing is turned off for the organisation. Turn mailbox auditing on by default.'
    } else {
        Add-Finding -Area $A -Check 'Mailbox auditing by default' -Status PASS -Level SHOULD -Control '15.2.45.C.01' -Evidence 'AuditDisabled: False'
    }
}

$InternalStatus = 'Completed'
}
# ---- end of internal checks ------------------------------------------------

if ($InternalStatus -eq 'Completed') {
    $rawExport = [ordered]@{}
    $rawExport['Get-OrganizationConfig'] = ConvertTo-SafeRaw $OrgCfg @('Name','DisplayName','DefaultAuthenticationPolicy','OAuth2ClientProfileEnabled','SmtpClientAuthenticationDisabled','RejectDirectSend','AuditDisabled')
    $rawExport['Get-AcceptedDomain'] = ConvertTo-SafeRaw $AcceptedDom @('DomainName','DomainType','Default','MatchSubDomains','OutboundOnly')
    $rawExport['Get-DkimSigningConfig'] = ConvertTo-SafeRaw $Dkim @('Domain','Enabled','Status','Selector1KeySize','Selector2KeySize','Selector1CNAME','Selector2CNAME','KeyCreationTime','LastChecked','RotateOnDate')
    $rawExport['Get-HostedOutboundSpamFilterPolicy'] = ConvertTo-SafeRaw $OutSpam @('Name','AutoForwardingMode','RecipientLimitExternalPerHour','RecipientLimitInternalPerHour','RecipientLimitPerDay','ActionWhenThresholdReached','NotifyOutboundSpam','NotifyOutboundSpamRecipients','BccSuspiciousOutboundMail','BccSuspiciousOutboundAdditionalRecipients')
    $rawExport['Get-RemoteDomain'] = ConvertTo-SafeRaw $RemoteDom @('Name','DomainName','AutoForwardEnabled','AllowedOOFType','AutoReplyEnabled')
    $rawExport['Get-HostedContentFilterPolicy'] = ConvertTo-SafeRaw $ContentFlt @('Name','IsDefault','HighConfidencePhishAction','PhishSpamAction','HighConfidenceSpamAction','SpamAction','BulkSpamAction','BulkThreshold','ZapEnabled','SpamZapEnabled','PhishZapEnabled','AllowedSenders','AllowedSenderDomains','BlockedSenders','BlockedSenderDomains','InlineSafetyTipsEnabled','QuarantineRetentionPeriod','EndUserSpamNotificationFrequency','MarkAsSpamSpfRecordHardFail')
    $rawExport['Get-HostedContentFilterRule'] = ConvertTo-SafeRaw $ContentRule @('Name','State','Priority','HostedContentFilterPolicy')
    $rawExport['Get-AntiPhishPolicy'] = ConvertTo-SafeRaw $AntiPhish @('Name','IsDefault','Enabled','HonorDmarcPolicy','DmarcRejectAction','DmarcQuarantineAction','EnableSpoofIntelligence','AuthenticationFailAction','EnableUnauthenticatedSender','EnableViaTag','EnableMailboxIntelligence','EnableMailboxIntelligenceProtection','MailboxIntelligenceProtectionAction','EnableTargetedUserProtection','TargetedUsersToProtect','EnableTargetedDomainsProtection','TargetedDomainsToProtect','EnableOrganizationDomainsProtection','EnableSimilarUsersSafetyTips','EnableSimilarDomainsSafetyTips','EnableUnusualCharactersSafetyTips','EnableFirstContactSafetyTips','PhishThresholdLevel')
    $rawExport['Get-AntiPhishRule'] = ConvertTo-SafeRaw $AntiPhishRl @('Name','State','Priority','AntiPhishPolicy')
    $rawExport['Get-MalwareFilterPolicy'] = ConvertTo-SafeRaw $Malware @('Name','IsDefault','EnableFileFilter','FileTypeAction','ZapEnabled','EnableInternalSenderAdminNotifications','InternalSenderAdminAddress','EnableExternalSenderAdminNotifications','ExternalSenderAdminAddress')
    $rawExport['Get-SafeAttachmentPolicy'] = ConvertTo-SafeRaw $SafeAtt @('Name','Enable','Action','Redirect','RedirectAddress','QuarantineTag')
    $rawExport['Get-SafeAttachmentRule'] = ConvertTo-SafeRaw $SafeAttRule @('Name','State','Priority','SafeAttachmentPolicy')
    $rawExport['Get-SafeLinksPolicy'] = ConvertTo-SafeRaw $SafeLinks @('Name','IsEnabled','EnableSafeLinksForEmail','EnableSafeLinksForTeams','EnableSafeLinksForOffice','ScanUrls','EnableForInternalSenders','AllowClickThrough','TrackClicks','DeliverMessageAfterScan')
    $rawExport['Get-SafeLinksRule'] = ConvertTo-SafeRaw $SafeLinksRl @('Name','State','Priority','SafeLinksPolicy')
    $rawExport['Get-AtpPolicyForO365'] = ConvertTo-SafeRaw $AtpO365 @('Name','EnableATPForSPOTeamsODB','EnableSafeDocs','AllowSafeDocsOpen')
    $rawExport['Get-EOPProtectionPolicyRule'] = ConvertTo-SafeRaw $EopRules @('Name','State','Priority')
    $rawExport['Get-ATPProtectionPolicyRule'] = ConvertTo-SafeRaw $AtpRules @('Name','State','Priority')
    $rawExport['Get-TransportRule'] = ConvertTo-SafeRaw $Transport @('Name','State','Mode','Priority','SetSCL','RedirectMessageTo','BlindCopyTo','CopyTo','AddToRecipients','DeleteMessageHeader','SetHeaderName','SetHeaderValue','SenderIpRanges')
    $rawExport['Get-InboundConnector'] = ConvertTo-SafeRaw $InConn @('Name','Enabled','ConnectorType','RequireTls','TlsSettings','RestrictDomainsToIPAddresses','RestrictDomainsToCertificate','SenderIPAddresses','SenderDomains','TreatMessagesAsInternal','CloudServicesMailEnabled')
    $rawExport['Get-OutboundConnector'] = ConvertTo-SafeRaw $OutConn @('Name','Enabled','ConnectorType','TlsSettings','TlsDomain','SmartHosts','RecipientDomains','UseMXRecord','AllAcceptedDomains','CloudServicesMailEnabled')
    $rawExport['Get-AuthenticationPolicy'] = ConvertTo-SafeRaw $AuthPolicy @('Name','AllowBasicAuthActiveSync','AllowBasicAuthImap','AllowBasicAuthPop','AllowBasicAuthSmtp','AllowBasicAuthWebServices','AllowBasicAuthMapi','AllowBasicAuthPowershell','AllowBasicAuthRpc','AllowBasicAuthOfflineAddressBook','AllowBasicAuthAutodiscover')
    $rawExport['Get-ExternalInOutlook'] = ConvertTo-SafeRaw $ExtOutlook @('Enabled','AllowList')
    $rawExport['TenantAllowBlockList'] = [ordered]@{
        Sender = ConvertTo-SafeRaw $TablSender @('Value','Action','ExpirationDate','LastUsedDate','Notes')
        Url    = ConvertTo-SafeRaw $TablUrl @('Value','Action','ExpirationDate','LastUsedDate','Notes')
    }
    $rawExport['Get-QuarantinePolicy'] = ConvertTo-SafeRaw $QuarPolicy @('Name','EndUserQuarantinePermissionsValue','EndUserQuarantinePermissions','ESNEnabled')
    $rawExport['Get-AdminAuditLogConfig'] = ConvertTo-SafeRaw $AuditCfg @('UnifiedAuditLogIngestionEnabled','AdminAuditLogEnabled')
    if ($IncludeMailboxProtocolScan) {
        $rawExport['Get-CASMailbox'] = ConvertTo-SafeRaw $CasMailboxes @('DisplayName','PrimarySmtpAddress','SmtpClientAuthenticationDisabled','PopEnabled','ImapEnabled','MAPIEnabled','EwsEnabled','ActiveSyncEnabled')
    }
}

# ---------------------------------------------------------------------------
# Domain list
# ---------------------------------------------------------------------------
if ($RunExternal) {
    if ($Domains.Count -gt 0) {
        foreach ($dn in $Domains) { if ($ScanDomains -notcontains $dn) { $ScanDomains += $dn; $DomainOrigin[$dn] = 'Specified' } }
    } elseif ($InternalStatus -eq 'Completed') {
        foreach ($dn in $AcceptedNames) {
            if (-not $dn -or $dn -like '*.onmicrosoft.com' -or $dn -like '*.microsoftonline.com') { continue }
            if ($ScanDomains -notcontains $dn) { $ScanDomains += $dn; $DomainOrigin[$dn] = 'Tenant accepted domain' }
        }
    }
    foreach ($dn in $AdditionalDomains) { if ($ScanDomains -notcontains $dn) { $ScanDomains += $dn; $DomainOrigin[$dn] = 'Additional' } }
    if ($InternalStatus -eq 'Completed') {
        foreach ($dn in $ScanDomains) { if ($AcceptedNames -contains $dn) { $DomainOrigin[$dn] = ($DomainOrigin[$dn] + ' (tenant accepted domain)').Replace('Tenant accepted domain (tenant accepted domain)', 'Tenant accepted domain') } }
    }
    if ($ScanDomains.Count -eq 0) { Write-Warning 'No domains to scan externally.' }
    Write-Host ('Running external checks on {0} domain(s)...' -f $ScanDomains.Count)
    foreach ($dn in $ScanDomains) {
        $res = @(Invoke-ExternalDomainScan $dn)
        $ExtResults += ,($res[-1])
    }
}

if (-not $TenantLabel) {
    if ($ScanDomains.Count -gt 0) { $TenantLabel = $ScanDomains[0] } else { $TenantLabel = 'Organisation' }
}

# ---------------------------------------------------------------------------
# Cross-correlation (external DNS vs internal tenant configuration)
# ---------------------------------------------------------------------------
if ($RunExternal -and $InternalStatus -eq 'Completed') {
    $A = 'Cross-correlation (external vs internal)'
    $extByDom = @{}
    foreach ($e in $ExtResults) { $extByDom[$e.Domain] = $e }
    foreach ($adom in $AcceptedList) {
        $dn = ([string](Get-Prop $adom 'DomainName')).ToLowerInvariant()
        if (-not $dn -or $dn -like '*.onmicrosoft.com') { continue }
        if (-not $extByDom.ContainsKey($dn)) {
            Add-Finding -Source Correlation -Area $A -Check 'Accepted domain covered by external scan' -Object $dn -Status INFO -Level 'Best Practice' -Control '15.2.36.C.01' -Evidence 'Accepted domain was not in the -Domains list, so its public DNS posture was not assessed.' -Remediation 'Re-run without -Domains (auto-discovery) or add this domain.'
            continue
        }
        $e = $extByDom[$dn]
        if (-not $e.Registered) {
            Add-Finding -Source Correlation -Area $A -Check 'Accepted domain resolves publicly' -Object $dn -Status WARN -Level 'Best Practice' -Control '15.2.36.C.01' -Evidence ('Accepted domain in the tenant but public DNS returns: ' + $e.Role) -Remediation 'Remove stale accepted domains, or restore the registration/delegation.'
            continue
        }
        $live = @($e.Dkim | Where-Object { $_.KeyType -eq 'RSA' -or $_.KeyType -eq 'Ed25519' })
        $missing = @()
        if (@($e.Spf.Records).Count -ne 1) { $missing += 'SPF' }
        if (-not $e.Dmarc.Record) { $missing += 'DMARC' }
        if ($live.Count -eq 0) { $missing += 'DKIM' }
        if ($missing.Count -eq 0) {
            Add-Finding -Source Correlation -Area $A -Check 'Tenant domain has external SPF, DKIM and DMARC' -Object $dn -Status PASS -Level MUST -Control '15.2.36.C.01' -Evidence 'SPF, DKIM and DMARC all published for this accepted domain.'
        } else {
            $st = 'WARN'; if ($missing -contains 'SPF' -or $missing -contains 'DMARC') { $st = 'FAIL' }
            Add-Finding -Source Correlation -Area $A -Check 'Tenant domain has external SPF, DKIM and DMARC' -Object $dn -Status $st -Level MUST -Control '15.2.36.C.01' -Evidence ('Accepted domain missing externally: ' + ($missing -join ', ')) -Remediation 'Every accepted domain needs SPF, DKIM and DMARC. If the domain never sends mail, apply the non-sending lockdown records; otherwise publish the missing records (see the external findings for exact values).'
        }
        $kc = $null
        if ($dkimByDomain.ContainsKey($dn)) { $kc = $dkimByDomain[$dn] }
        if ($null -ne $kc) {
            $enabled = Test-IsTrue (Get-Prop $kc 'Enabled')
            $notes = @(); $mismatch = $false; $compared = $false
            foreach ($n in 1, 2) {
                $tsz = 0; try { $tsz = [int](Get-Prop $kc ('Selector{0}KeySize' -f $n)) } catch { }
                $ek = @($e.Dkim | Where-Object { $_.Selector -eq ('selector{0}' -f $n) }) | Select-Object -First 1
                $eb = 0; if ($null -ne $ek) { $eb = [int]$ek.Bits }
                $notes += ('selector{0}: tenant {1}-bit, DNS {2}' -f $n, $tsz, $(if ($eb -gt 0) { [string]$eb + '-bit' } else { 'no key' }))
                if ($tsz -gt 0 -and $eb -gt 0) { $compared = $true; if ($tsz -ne $eb) { $mismatch = $true } }
            }
            if ($mismatch) {
                Add-Finding -Source Correlation -Area $A -Check 'DKIM key size matches between tenant and DNS' -Object $dn -Status WARN -Level 'Best Practice' -Control '17.2.12.C.06' -Evidence ($notes -join '; ') -Remediation 'The key size Exchange Online reports differs from the key published in DNS. A rotation may be pending, or the selector CNAMEs point at the wrong tenant. Check Get-DkimSigningConfig -Identity <domain> | Format-List Selector*CNAME,*KeySize,RotateOnDate and compare with the DNS CNAMEs.' -Priority Medium
            } elseif ($compared) {
                Add-Finding -Source Correlation -Area $A -Check 'DKIM key size matches between tenant and DNS' -Object $dn -Status PASS -Level 'Best Practice' -Control '17.2.12.C.06' -Evidence ($notes -join '; ')
            }
            $msSel = @($e.Dkim | Where-Object { ($_.Selector -eq 'selector1' -or $_.Selector -eq 'selector2') -and ($_.KeyType -eq 'RSA') })
            if ($enabled -and $msSel.Count -eq 0) {
                Add-Finding -Source Correlation -Area $A -Check 'DKIM enabled in tenant and selectors published' -Object $dn -Status FAIL -Level MUST -Control '15.2.50.C.01' -Evidence ('Signing enabled in Exchange Online but selector1/selector2 CNAMEs do not resolve to keys in public DNS. ' + ($notes -join '; ')) -Remediation 'Publish the selector1/selector2 CNAME records shown by Get-DkimSigningConfig (Selector1CNAME / Selector2CNAME).'
            } elseif (-not $enabled -and $msSel.Count -gt 0) {
                Add-Finding -Source Correlation -Area $A -Check 'DKIM enabled in tenant and selectors published' -Object $dn -Status FAIL -Level MUST -Control '15.2.50.C.01' -Evidence 'Selector CNAMEs and keys are published in DNS but DKIM signing is disabled in Exchange Online.' -Remediation 'Turn on DKIM signing for the domain in the Defender portal (Email authentication settings > DKIM).'
            } elseif ($enabled) {
                Add-Finding -Source Correlation -Area $A -Check 'DKIM enabled in tenant and selectors published' -Object $dn -Status PASS -Level MUST -Control '15.2.50.C.01' -Evidence ('Enabled; ' + ($notes -join '; '))
            }
        }
        $spfRec = ''
        if (@($e.Spf.Records).Count -ge 1) { $spfRec = [string]@($e.Spf.Records)[0] }
        $usesM365 = ($e.Provider -match 'Microsoft') -or ($null -ne $kc -and (Test-IsTrue (Get-Prop $kc 'Enabled')))
        if ($spfRec -and $usesM365 -and $spfRec -notmatch '(?i)spf\.protection\.outlook\.com' -and $spfRec -notmatch '(?i)redirect=') {
            Add-Finding -Source Correlation -Area $A -Check 'SPF authorises Exchange Online' -Object $dn -Status WARN -Level MUST -Control '15.2.49.C.01' -Evidence ('SPF: ' + $spfRec) -Remediation 'The domain uses Microsoft 365 but SPF does not include spf.protection.outlook.com. Add include:spf.protection.outlook.com unless all outbound mail leaves through another gateway.'
        }
        if (@($e.Mx).Count -gt 0 -and -not $e.NullMx -and $e.Provider -notmatch 'Microsoft') {
            $hasIn = (@($InConn | Where-Object { Test-IsTrue (Get-Prop $_ 'Enabled') }).Count -gt 0)
            if ($hasIn) {
                Add-Finding -Source Correlation -Area $A -Check 'Third-party MX aligned with inbound connector' -Object $dn -Status INFO -Level SHOULD -Control '15.2.46.C.02' -Evidence ('MX points to ' + $e.Provider + '; enabled inbound connectors exist.') -Remediation 'Confirm Enhanced Filtering for Connectors is configured and that a connector rule rejects mail not arriving through the gateway (prevents direct-to-EOP bypass).'
            } else {
                Add-Finding -Source Correlation -Area $A -Check 'Third-party MX aligned with inbound connector' -Object $dn -Status WARN -Level SHOULD -Control '15.2.46.C.02' -Evidence ('MX points to ' + $e.Provider + ' but there is no enabled inbound connector.') -Remediation 'Create a partner inbound connector restricted to the gateway IPs or certificate and enable Enhanced Filtering, so attackers cannot send straight to the tenant EOP endpoint and skip the gateway.'
            }
        }
    }
    $enforced = @($ExtResults | Where-Object { $_.Registered -and $_.Dmarc.Record -and (([string]$_.Dmarc.Tags['p']) -match '(?i)^(reject|quarantine)$') })
    if ($enforced.Count -gt 0) {
        $enfNames = (@($enforced | ForEach-Object { $_.Domain }) -join ', ')
        $bad = @()
        foreach ($ap in @($AntiPhish)) {
            if ((Test-HasProp $ap 'HonorDmarcPolicy') -and -not (Test-IsTrue (Get-Prop $ap 'HonorDmarcPolicy'))) { $bad += [string](Get-Prop $ap 'Name') }
        }
        if (@($AntiPhish).Count -gt 0) {
            if ($bad.Count -gt 0) {
                Add-Finding -Source Correlation -Area $A -Check 'External DMARC enforcement honoured inbound' -Object ($bad -join ', ') -Status FAIL -Level MUST -Control '15.2.36.C.03' -Evidence ('Domains publish DMARC enforcement (' + $enfNames + ') but anti-phishing policy has HonorDmarcPolicy = False, so spoofed mail claiming those domains may be delivered internally.') -Remediation 'Set HonorDmarcPolicy to True with DmarcRejectAction Reject and DmarcQuarantineAction Quarantine in every anti-phishing policy (Defender portal > Policies > Anti-phishing).' -Priority High
            } else {
                Add-Finding -Source Correlation -Area $A -Check 'External DMARC enforcement honoured inbound' -Object 'Anti-phishing policies' -Status PASS -Level MUST -Control '15.2.36.C.03' -Evidence ('All anti-phishing policies honour DMARC; enforced domains: ' + $enfNames)
            }
        }
        foreach ($cf in @($ContentFlt)) {
            $asd = @(@(Get-Prop $cf 'AllowedSenderDomains') | Where-Object { $_ } | ForEach-Object { Get-DomainPart ([string]$_) })
            $asn = @(@(Get-Prop $cf 'AllowedSenders') | Where-Object { $_ } | ForEach-Object { Get-DomainPart ([string]$_) })
            $own = @(@($asd) + @($asn) | Where-Object { $AcceptedNames -contains $_ } | Select-Object -Unique)
            $pn = [string](Get-Prop $cf 'Name')
            if ($own.Count -gt 0) {
                Add-Finding -Source Correlation -Area $A -Check 'Own domains not allow-listed (DMARC bypass)' -Object $pn -Status FAIL -Level MUST -Control '15.2.36.C.03' -Evidence ('Allowed senders/domains include the organisation''s own domains: ' + ($own -join ', ')) -Remediation 'Remove the organisation''s own domains from AllowedSenderDomains/AllowedSenders. Allow-listing your own domain lets spoofed mail skip spam, spoof and DMARC checks.' -Priority Critical
            } elseif ($asd.Count -gt 0) {
                Add-Finding -Source Correlation -Area $A -Check 'Allowed sender domains bypass DMARC' -Object $pn -Status WARN -Level MUST -Control '15.2.36.C.03' -Evidence ('AllowedSenderDomains: ' + ($asd -join ', ') + '. Mail from these domains skips spam filtering even if it fails DMARC.') -Remediation 'Replace allowed sender domains with Tenant Allow/Block List entries or advanced delivery, and remove entries that are no longer needed.'
            }
        }
    }
}

# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------
function Get-Counts {
    param($Items)
    $c = [ordered]@{ 'PASS' = 0; 'WARN' = 0; 'FAIL' = 0; 'INFO' = 0; 'NOT LICENSED' = 0 }
    foreach ($f in @($Items)) { if ($null -ne $f) { $c[$f.Status] = [int]$c[$f.Status] + 1 } }
    return $c
}
function Get-Score {
    param($Counts)
    $s = [int]$Counts['PASS'] + [int]$Counts['WARN'] + [int]$Counts['FAIL']
    if ($s -eq 0) { return 0 }
    return [int][math]::Round(100 * ([int]$Counts['PASS'] + 0.5 * [int]$Counts['WARN']) / $s)
}
function Get-Posture {
    param($Items)
    $c = Get-Counts $Items
    $mf = @($Items | Where-Object { $_.Status -eq 'FAIL' -and $_.Level -eq 'MUST' }).Count
    $crit = @($Items | Where-Object { $_.Status -eq 'FAIL' -and $_.Priority -eq 'Critical' }).Count
    $tot = [int]$c['PASS'] + [int]$c['WARN'] + [int]$c['FAIL']
    if ($tot -eq 0) { return 'Not assessed' }
    $sc = Get-Score $c
    if ($crit -gt 0 -or $sc -lt 55 -or $mf -ge 5) { return 'Weak' }
    if ($sc -ge 80 -and $mf -eq 0) { return 'Good' }
    return 'Moderate'
}
function Get-PostureClass {
    param([string]$P)
    switch ($P) { 'Good' { return 't-success' } 'Moderate' { return 't-warning' } 'Weak' { return 't-danger' } default { return 't-neutral' } }
}

$ExtFindings = @($Findings | Where-Object { $_.Source -eq 'External' })
$IntFindings = @($Findings | Where-Object { $_.Source -eq 'Internal' })
$XFindings   = @($Findings | Where-Object { $_.Source -eq 'Correlation' })
$IntAll      = @($IntFindings) + @($XFindings)
$countsAll = Get-Counts $Findings
$countsExt = Get-Counts $ExtFindings
$countsInt = Get-Counts $IntAll
$scoreAll = Get-Score $countsAll; $scoreExt = Get-Score $countsExt; $scoreInt = Get-Score $countsInt
$postureAll = Get-Posture $Findings; $postureExt = Get-Posture $ExtFindings; $postureInt = Get-Posture $IntAll
$mustFails = @($Findings | Where-Object { $_.Status -eq 'FAIL' -and $_.Level -eq 'MUST' }).Count

# ---------------------------------------------------------------------------
# Unified NZISM v4.0 chapter 15.2 and chapter 17 matrix
# ---------------------------------------------------------------------------
$nzismControls = @(
    @{ Control = '15.2.36.C.01'; Level = 'MUST';   Title = 'DMARC prerequisites: policy, domain inventory, SPF/DKIM in place, monitored reports' },
    @{ Control = '15.2.36.C.02'; Level = 'MUST';   Title = 'DMARC p=reject on all agency domains (including subdomains)' },
    @{ Control = '15.2.36.C.03'; Level = 'MUST';   Title = "Handle received email per the sender's published DMARC policy" },
    @{ Control = '15.2.36.C.04'; Level = 'MUST';   Title = 'Review DMARC reports regularly and fix anomalies' },
    @{ Control = '15.2.36.C.05'; Level = 'SHOULD'; Title = 'Generate DMARC aggregate and failure reports' },
    @{ Control = '15.2.49.C.01'; Level = 'MUST';   Title = 'Identify mail servers with SPF; mark, block or identify inbound SPF failures' },
    @{ Control = '15.2.49.C.02'; Level = 'MUST';   Title = 'SPF with a hard fail qualifier' },
    @{ Control = '15.2.49.C.03'; Level = 'SHOULD'; Title = 'Follow RFC 7208 (syntax, single record, 10-lookup limit)' },
    @{ Control = '15.2.50.C.01'; Level = 'MUST';   Title = 'DKIM-sign all email sent from agency domains' },
    @{ Control = '15.2.50.C.02'; Level = 'MUST';   Title = 'Use DKIM together with SPF' },
    @{ Control = '17.2.12.C.06'; Level = 'SHOULD'; Title = 'RSA key length 2048, 3072 or 4096 bits; 3072 recommended (DKIM keys, TLS certificates)' },
    @{ Control = '17.2.12.C.05'; Level = 'SHOULD'; Title = 'EdDSA curves Ed25519 or Ed448' },
    @{ Control = '17.2.12.C.04'; Level = 'SHOULD'; Title = 'ECDSA curves P-224 to P-521; P-384 recommended' },
    @{ Control = '17.4.12.C.01'; Level = 'MUST NOT'; Title = 'Do not use any version of SSL' },
    @{ Control = '17.4.12.C.02'; Level = 'MUST NOT'; Title = 'Do not use TLS 1.0 or TLS 1.1' },
    @{ Control = '17.4.12.C.03'; Level = 'SHOULD'; Title = 'Use TLS 1.3' },
    @{ Control = '17.4.12.C.04'; Level = 'SHOULD'; Title = 'Use Perfect Forward Secrecy when possible' },
    @{ Control = '17.4.12.C.05'; Level = 'MAY'; Title = 'TLS 1.2 allowed only to the end of 2031' },
    @{ Control = '15.2.47.C.01'; Level = 'MUST';   Title = 'Opportunistic TLS (RFC 3207) on mail servers and connectors' },
    @{ Control = '15.2.48.C.01'; Level = 'SHOULD'; Title = 'Enable MTA-STS' },
    @{ Control = '15.2.48.C.02'; Level = 'MUST';   Title = 'TLS 1.2 or later when using MTA-STS' },
    @{ Control = '15.2.48.C.03'; Level = 'SHOULD'; Title = 'Enable TLS reporting (TLS-RPT)' },
    @{ Control = '15.2.37.C.01'; Level = 'SHOULD'; Title = 'Gateway filtering of malicious, unidentified, deny-listed and unscannable content' },
    @{ Control = '15.2.38.C.01'; Level = 'SHOULD'; Title = 'Check / strip active links and URLs at the email server' },
    @{ Control = '15.2.40.C.02'; Level = 'SHOULD'; Title = 'Log and alert on blocked outbound email' },
    @{ Control = '15.2.41.C.02'; Level = 'SHOULD'; Title = 'Tell intended recipients about blocked email' },
    @{ Control = '15.2.44.C.01'; Level = 'MUST';   Title = 'Disable open relaying' },
    @{ Control = '15.2.45.C.01'; Level = 'SHOULD'; Title = 'Regular email server audits (audit logging)' },
    @{ Control = '15.2.46.C.01'; Level = 'MUST';   Title = 'Authenticated, encrypted channel for remote email sending' },
    @{ Control = '15.2.46.C.02'; Level = 'SHOULD'; Title = 'Send email through a centralised gateway' },
    @{ Control = '15.2.46.C.03'; Level = 'SHOULD'; Title = 'Backup gateways kept to the same standard' },
    @{ Control = 'Non-sending domain lockdown'; Level = 'Best Practice'; Title = 'Null MX, v=spf1 -all and DMARC p=reject on domains that send no mail' },
    @{ Control = 'DNSSEC'; Level = 'Recommended'; Title = 'DNSSEC signing (Secure Government Email guidance; prerequisite for DANE)' },
    @{ Control = 'Anti-spoofing'; Level = 'Best Practice'; Title = 'No allow lists that bypass spoofing and spam protection' },
    @{ Control = 'Impersonation'; Level = 'Best Practice'; Title = 'User and domain impersonation protection' },
    @{ Control = 'Data exfiltration'; Level = 'Best Practice'; Title = 'Automatic external forwarding blocked' },
    @{ Control = 'Filtering bypass / exfiltration'; Level = 'Best Practice'; Title = 'No risky mail flow rules' }
)
$rank = @{ 'FAIL' = 5; 'WARN' = 4; 'NOT LICENSED' = 3; 'PASS' = 2; 'INFO' = 1 }
function Get-Verdict {
    param($Rel, [string]$Scope, [bool]$Ran)
    if (-not $Ran) { return @('Not run', '') }
    $rel = @($Rel)
    if ($rel.Count -eq 0) { return @('n/a', '') }
    $worst = ''
    foreach ($f in $rel) { if (-not $worst -or $rank[$f.Status] -gt $rank[$worst]) { $worst = $f.Status } }
    if ($worst -eq 'INFO' -and @($rel | Where-Object { $_.Status -eq 'PASS' }).Count -gt 0) { $worst = 'PASS' }
    switch ($worst) {
        'PASS' { return @('Compliant', 'PASS') }
        'WARN' { return @('Partial', 'WARN') }
        'FAIL' { return @('Non-compliant', 'FAIL') }
        'NOT LICENSED' { return @('Not licensed', 'NOT LICENSED') }
        default { if ($Scope -eq 'External') { return @('Not verifiable externally', 'INFO') } else { return @('Informational', 'INFO') } }
    }
}
function Get-FixLocation {
    # Where to make the change, assuming Microsoft 365. Matched on check name first, then area.
    param([string]$Source, [string]$Area, [string]$Check)
    $dns = 'Your public DNS host (where the domain''s records are managed). Microsoft 365 admin center (admin.microsoft.com) > Settings > Domains > select the domain > DNS records lists the values Microsoft expects.'
    $def = 'Microsoft Defender portal (security.microsoft.com) > Email & collaboration > Policies & rules > Threat policies'
    $eac = 'Exchange admin center (admin.exchange.microsoft.com)'
    $rules = @(
        @('Allow.*(list|domain)|allow-listed', ($def + ' > Anti-spam > Inbound policy > Allowed and blocked senders and domains. Remove entries that are not needed, especially your own domains.')),
        @('connector', ($eac + ' > Mail flow > Connectors. Open the connector and edit its sender restriction, TLS and enabled settings.')),
        @('DKIM key size|DKIM enabled in tenant', ('Defender portal > Email & collaboration > Policies & rules > Threat policies > Email authentication settings > DKIM, plus the CNAME records at your DNS host.')),
        @('Direct Send', ('Exchange Online PowerShell: Set-OrganizationConfig -RejectDirectSend $true. There is no portal switch for this setting at present. Check Exchange admin center > Mail flow > Connectors first so legitimate devices are not blocked.')),
        @('POP|IMAP|ActiveSync|SMTP AUTH exceptions|Per-mailbox', ($eac + ' > Recipients > Mailboxes > select the mailbox > Manage email apps settings. For bulk changes use Set-CASMailbox.')),
        @('SMTP AUTH disabled', ('Microsoft 365 admin center > Settings > Org settings > Services > Modern authentication (SMTP AUTH is shown on the Mail flow tab of the same page). Or: Set-TransportConfig -SmtpClientAuthenticationDisabled $true.')),
        @('Modern authentication', 'Microsoft 365 admin center > Settings > Org settings > Services > Modern authentication. Or: Set-OrganizationConfig -OAuth2ClientProfileEnabled $true.'),
        @('authentication polic', 'Microsoft 365 admin center > Settings > Org settings > Services > Modern authentication (legacy authentication policies are retired; remove any policy that allows Basic authentication).'),
        @('Remote domain|auto-?forward|automatic replies', ('Auto-forwarding: ' + $def + ' > Anti-spam > Outbound policy. Remote domains: ' + $eac + ' > Mail flow > Remote domains.')),
        @('External sender tagging', 'Exchange Online PowerShell: Set-ExternalInOutlook -Enabled $true. There is no portal switch at present.'),
        @('Quarantine', ($def + ' > Quarantine policies (global settings: Quarantine policies > Global settings).')),
        @('Transport rule', ($eac + ' > Mail flow > Rules. Review the rule and narrow or remove the risky condition or action.'))
    )
    foreach ($r in $rules) { if ($Check -match $r[0]) { return $r[1] } }
    $areaMap = @(
        @('^Registration$', 'Your domain registrar and DNS host. Not configured in Microsoft 365.'),
        @('^DNSSEC$', 'Your DNS host (enable signing) and your domain registrar (publish the DS record). Not configurable in Microsoft 365. Once the domain is signed, Exchange Online inbound DANE can be used with the mx.microsoft MX endpoint.'),
        @('^MX$', ($dns + ' Change the MX records.')),
        @('^SPF$', ($dns + ' Edit the TXT record that starts v=spf1. The Microsoft include is spf.protection.outlook.com.')),
        @('^DMARC$', ($dns + ' Edit the TXT record at _dmarc.<domain>. For inbound DMARC handling, see Defender portal > Threat policies > Anti-phishing > Honor DMARC record policy.')),
        @('^DKIM$', ('Defender portal > Email & collaboration > Policies & rules > Threat policies > Email authentication settings > DKIM (turn signing on and rotate keys), plus the selector1/selector2 CNAME records at your DNS host.')),
        @('^MTA-STS$', 'Two places: a TXT record at _mta-sts.<domain> at your DNS host, and the policy file at https://mta-sts.<domain>/.well-known/mta-sts.txt on a web host you control (for example Azure Static Web Apps or Azure Front Door). Exchange Online does not host the policy for you.'),
        @('^TLS-RPT$', 'Your DNS host: TXT record at _smtp._tls.<domain>.'),
        @('^CAA$', 'Your DNS host: CAA records at the domain apex.'),
        @('^BIMI$', 'Your DNS host: TXT record at default._bimi.<domain>. Requires DMARC at quarantine or reject.'),
        @('^DANE$', 'Your DNS host (TLSA record, DNSSEC required). For Exchange Online use the mx.microsoft MX endpoint, which publishes DANE for you; for third-party gateways, ask the vendor.'),
        @('^STARTTLS$', 'The inbound mail gateway. Exchange Online manages TLS itself; for a third-party gateway (Mimecast, Proofpoint and similar) use the vendor admin console.'),
        @('^Lockdown$', ($dns + ' Publish SPF -all, DMARC p=reject and a null MX for domains that send no mail.')),
        @('^Tenant', 'Microsoft 365 admin center > Settings > Domains.'),
        @('^DKIM signing', 'Defender portal > Email & collaboration > Policies & rules > Threat policies > Email authentication settings > DKIM.'),
        @('^Outbound spam', ($def + ' > Anti-spam > Outbound policy.')),
        @('^Inbound anti-spam', ($def + ' > Anti-spam > Inbound policy.')),
        @('^Anti-phishing', ($def + ' > Anti-phishing.')),
        @('^Anti-malware', ($def + ' > Anti-malware.')),
        @('^Defender for Office', ($def + ' > Safe Attachments / Safe Links. Both need a Defender for Office 365 licence.')),
        @('^Transport rules', ($eac + ' > Mail flow > Rules.')),
        @('^Connectors', ($eac + ' > Mail flow > Connectors.')),
        @('^Audit logging', 'Microsoft Purview portal (purview.microsoft.com) > Audit (turn on auditing). Mailbox auditing: Exchange Online PowerShell Set-OrganizationConfig -AuditDisabled $false.'),
        @('^Cross-correlation', ($dns + ' and the Defender portal. See the remediation text for which applies.'))
    )
    foreach ($r in $areaMap) { if ($Area -match $r[0]) { return $r[1] } }
    return ''
}

function Format-Ids {
    param($Rel, [int]$Max = 10)
    $ids = @(@($Rel) | ForEach-Object { $_.Id })
    if ($ids.Count -le $Max) { return ($ids -join ', ') }
    return ((($ids | Select-Object -First $Max) -join ', ') + (' (+{0} more)' -f ($ids.Count - $Max)))
}
$matrix = @()
foreach ($c in $nzismControls) {
    $re = @($ExtFindings | Where-Object { $_.Control -eq $c.Control })
    $ri = @($IntAll | Where-Object { $_.Control -eq $c.Control })
    $ve = Get-Verdict $re 'External' ([bool]$RunExternal)
    $vi = Get-Verdict $ri 'Internal' ($InternalStatus -eq 'Completed')
    $vo = Get-Verdict (@($re) + @($ri)) 'Overall' $true
    if ($vo[0] -eq 'n/a') { $vo = @('Not assessed', '') }
    $matrix += [pscustomobject][ordered]@{ Control = $c.Control; Level = $c.Level; Title = $c.Title; External = $ve[0]; ExternalStatus = $ve[1]; Internal = $vi[0]; InternalStatus = $vi[1]; Overall = $vo[0]; OverallStatus = $vo[1]; Findings = (Format-Ids (@($re) + @($ri)) 12) }
}

# ---------------------------------------------------------------------------
# Roadmap (grouped so the same fix across several domains is one item)
# ---------------------------------------------------------------------------
$prioRank = @{ 'Critical' = 0; 'High' = 1; 'Medium' = 2; 'Low' = 3 }
$levelRank = @{ 'MUST' = 0; 'SHOULD' = 1; 'Recommended' = 2; 'Best Practice' = 3; '' = 4 }
$actionable = @($Findings | Where-Object { $_.Status -eq 'FAIL' -or $_.Status -eq 'WARN' })
$groups = [ordered]@{}
foreach ($f in $actionable) {
    $key = $f.Source + '|' + $f.Check + '|' + $f.Status + '|' + $f.Priority
    if (-not $groups.Contains($key)) { $groups[$key] = [System.Collections.Generic.List[object]]::new() }
    $groups[$key].Add($f)
}
$Roadmap = @()
foreach ($k in $groups.Keys) {
    $items = @($groups[$k])
    $f0 = $items[0]
    $objs = @($items | ForEach-Object { $_.Object } | Where-Object { $_ } | Select-Object -Unique)
    $fixes = @($items | ForEach-Object { $_.Fix } | Where-Object { $_ } | Select-Object -Unique)
    $rems = @($items | ForEach-Object { $_.Remediation } | Where-Object { $_ } | Select-Object -Unique)
    $Roadmap += [pscustomobject][ordered]@{
        Ids = (Format-Ids $items 8); Source = $f0.Source; Priority = $f0.Priority; Level = $f0.Level; Control = $f0.Control; Status = $f0.Status
        Check = $f0.Check; Area = $f0.Area; IdList = @($items | ForEach-Object { $_.Id }); Where = (Get-FixLocation $f0.Source $f0.Area $f0.Check); Issues = @($items | ForEach-Object { $o = ''; if ($_.Object) { $o = $_.Object + ': ' }; $e = [string]$_.Evidence; if ($e.Length -gt 240) { $e = $e.Substring(0,237) + '...' }; $o + $e }); Objects = ($objs -join ', '); Remediation = ($rems -join ' '); Fix = ($fixes -join "`n`n")
        Sort = ('{0}{1}{2}' -f $prioRank[$f0.Priority], $levelRank[$f0.Level], $(if ($f0.Status -eq 'FAIL') { 0 } else { 1 }))
    }
}
$Roadmap = @($Roadmap | Sort-Object Sort, Source, Check)
$RoadmapRef = @{}
$rmi = 0
foreach ($r in $Roadmap) { $rmi++; $r | Add-Member -NotePropertyName No -NotePropertyValue $rmi; foreach ($i in $r.IdList) { $RoadmapRef[$i] = $rmi } }

# ---------------------------------------------------------------------------
# Output files: CSV and JSON
# ---------------------------------------------------------------------------
if ($OutputDirDefault) {
    # Folder name includes the primary domain: the first -Domains value, else the tenant default accepted domain, else the first scanned domain.
    $primaryDomain = ''
    if (@($Domains).Count -gt 0) { $primaryDomain = [string]@($Domains)[0] }
    elseif ($DefaultDomain) { $primaryDomain = $DefaultDomain }
    elseif ($ScanDomains.Count -gt 0) { $primaryDomain = [string]$ScanDomains[0] }
    $primaryDomain = ($primaryDomain.Trim().ToLowerInvariant() -replace '[^a-z0-9.-]', '_').Trim('.')
    $dirName = 'Email-Security-Assessment_'
    if ($primaryDomain) { $dirName += $primaryDomain + '_' }
    $OutputDir = Join-Path (Get-Location).Path ($dirName + $RunStamp)
}
[void][System.IO.Directory]::CreateDirectory($OutputDir)
$OutputDir = (Resolve-Path -LiteralPath $OutputDir).Path
$htmlPath = Join-Path $OutputDir 'Email_Security_Assessment.html'
$pdfPath  = Join-Path $OutputDir 'Email_Security_Assessment.pdf'
$csvPath  = Join-Path $OutputDir 'Email_Security_Findings.csv'
$jsonPath = Join-Path $OutputDir 'Email_Security_Raw.json'
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)

function ConvertTo-CsvField {
    param($Value)
    $s = ''
    if ($null -ne $Value) { $s = [string]$Value }
    return '"' + $s.Replace('"', '""') + '"'
}
$csvCols = @('Id','Source','Area','Check','Object','Status','Control','Level','Priority','Evidence','Remediation','Fix')
$csvLines = [System.Collections.Generic.List[string]]::new()
$csvLines.Add((($csvCols | ForEach-Object { ConvertTo-CsvField $_ }) -join ','))
foreach ($f in $Findings) { $csvLines.Add((($csvCols | ForEach-Object { ConvertTo-CsvField $f.$_ }) -join ',')) }
[System.IO.File]::WriteAllLines($csvPath, $csvLines, $utf8NoBom)

$json = [ordered]@{
    schema        = 'email-security-assessment/v1'
    scriptVersion = $ScriptVersion
    generatedAt   = $RunTimeIso
    reportDate    = $ReportDate
    organisation  = $TenantLabel
    scope         = [ordered]@{ external = [bool]$RunExternal; internal = $InternalStatus; internalNote = $InternalNote; domains = @($ScanDomains); domainOrigin = $DomainOrigin; startTlsTested = (-not $SkipStartTls) }
    summary       = [ordered]@{
        overall  = [ordered]@{ posture = $postureAll; score = $scoreAll; counts = $countsAll; mustFailures = $mustFails }
        external = [ordered]@{ posture = $postureExt; score = $scoreExt; counts = $countsExt }
        internal = [ordered]@{ posture = $postureInt; score = $scoreInt; counts = $countsInt }
    }
    dohResolverUse = $script:DohStats
    domains       = @($ExtResults)
    tenant        = [ordered]@{ acceptedDomains = @($AcceptedNames); collection = $Collection; raw = $rawExport }
    nzismMatrix   = @($matrix)
    roadmap       = @($Roadmap | Select-Object Ids, Source, Priority, Level, Control, Status, Check, Objects, Remediation, Fix)
    findings      = @($Findings)
}
[System.IO.File]::WriteAllText($jsonPath, ($json | ConvertTo-Json -Depth 10), $utf8NoBom)

# ---------------------------------------------------------------------------
# HTML report (design from the external email security review stylesheet)
# ---------------------------------------------------------------------------
function HtmlEnc { param($Value) if ($null -eq $Value) { return '' }; return [System.Net.WebUtility]::HtmlEncode([string]$Value) }
function Get-StatusClass {
    param([string]$Status)
    switch ($Status) { 'PASS' { return 't-success' } 'WARN' { return 't-warning' } 'FAIL' { return 't-danger' } default { return 't-neutral' } }
}
function Get-StatusSpan { param([string]$Status, [string]$Text = '') if (-not $Text) { $Text = $Status }; return ('<span class="st {0}">{1}</span>' -f (Get-StatusClass $Status), (HtmlEnc $Text)) }
function Get-Worst {
    param($Items)
    $w = ''
    foreach ($f in @($Items)) { if ($null -ne $f -and (-not $w -or $rank[$f.Status] -gt $rank[$w])) { $w = $f.Status } }
    if ($w -eq 'INFO' -and @(@($Items) | Where-Object { $_.Status -eq 'PASS' }).Count -gt 0) { $w = 'PASS' }
    return $w
}

$css = @'
@page { size: A4; margin: 18mm 15mm 18mm 15mm;
  @top-left { content: "__LABEL__ Email Security Assessment"; font: 8.5pt "DejaVu Sans", Arial, sans-serif; color: #666; }
  @top-right { content: "External DNS + Internal Microsoft 365 | NZISM v4.0 15.2 / 17"; font: 8.5pt "DejaVu Sans", Arial, sans-serif; color: #666; }
  @bottom-right { content: "Page " counter(page) " of " counter(pages); font: 8.5pt "DejaVu Sans", Arial, sans-serif; color: #666; }
  @bottom-left { content: "__DATE__"; font: 8.5pt "DejaVu Sans", Arial, sans-serif; color: #666; } }
@page :first { @top-left { content: none } @top-right { content: none } @bottom-left { content: none } @bottom-right { content: none } }
* { box-sizing: border-box; }
html { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
body { font-family: "DejaVu Sans", Arial, sans-serif; font-size: 9.6pt; line-height: 1.42; color: #1c1c1c; margin: 0; }
.cover { height: 250mm; display: flex; flex-direction: column; justify-content: center; page-break-after: always; }
.cover .kicker { color: #555; font-size: 11pt; letter-spacing: .04em; }
.cover h1 { font-size: 27pt; white-space: normal; margin: 6mm 0 4mm; line-height: 1.15; color: #14213d; border: none; }
.cover .meta { font-size: 12pt; margin-top: 4mm; }
.cover .sub { font-size: 10.5pt; color: #444; margin-top: 8mm; max-width: 150mm; }
.cover .posture { font-size: 14pt; margin-top: 6mm; }
.toc { page-break-after: always; }
.toc h1 { font-size: 17pt; color: #14213d; }
.toc ol { padding-left: 6mm; } .toc li { margin: 1.6mm 0; font-size: 11pt; }
.toc a { color: #14213d; text-decoration: none; }
.toc a::after { content: leader('.') target-counter(attr(href), page); }
h1 { font-size: 16pt; color: #14213d; margin: 7mm 0 3mm; border-bottom: 1.2pt solid #14213d; padding-bottom: 1.5mm; page-break-after: avoid; break-after: avoid; }
h2 { font-size: 12pt; color: #1f3a68; margin: 5mm 0 2mm; page-break-after: avoid; break-after: avoid; }
h3 { font-size: 10.2pt; color: #14213d; margin: 4mm 0 1.5mm; page-break-after: avoid; break-after: avoid; }
p { margin: 0 0 2.5mm; orphans: 3; widows: 3; }
ol, ul { margin: 0 0 3mm; padding-left: 6mm; } li { margin: 0 0 1.4mm; }
a { color: #1a4fa0; word-break: break-all; }
table { width: 100%; border-collapse: collapse; margin: 2mm 0 4mm; font-size: 8.3pt; table-layout: fixed; }
th, td { border: 0.5pt solid #b9bec7; padding: 1.3mm 1.6mm; vertical-align: top; text-align: left; overflow-wrap: break-word; word-wrap: break-word; }
th { background: #e8ecf3; color: #14213d; font-weight: bold; }
tr { page-break-inside: avoid; break-inside: avoid; }
thead { display: table-header-group; }
.st { font-weight: 600; }
.t-success { color: #1d7a3a; } .t-warning { color: #9a6400; } .t-danger { color: #b3261e; } .t-neutral { color: #555; }
pre { font-family: "DejaVu Sans Mono", Consolas, monospace; font-size: 7.6pt; line-height: 1.4; background: #f3f4f7; border: 0.5pt solid #c9ced8; border-radius: 1.5mm; padding: 2.5mm 3mm; white-space: pre-wrap; overflow-wrap: break-word; word-break: break-all; margin: 2mm 0 3.5mm; }
.metrics { display: flex; gap: 3mm; margin: 2mm 0 4mm; }
.metric { flex: 1; border: 0.6pt solid #c9ced8; border-radius: 2mm; padding: 2.5mm; }
.mv { font-size: 14pt; font-weight: bold; } .ml { font-weight: 600; margin-top: 1mm; } .md { color: #555; font-size: 8pt; margin-top: .5mm; }
.callout { border-left: 3pt solid #1f3a68; background: #f1f4fa; padding: 2.5mm 3.5mm; margin: 2mm 0 3.5mm; }
.callout.warning { border-left-color: #b26a00; background: #fdf5e8; }
ul.sources { list-style: none; padding-left: 0; } ul.sources li { margin-bottom: 2.2mm; } .site { color: #666; }
table.matrix { font-size: 7.8pt; }
table.matrix td:first-child { font-weight: 600; }
.small { font-size: 8.3pt; color: #444; }
.part { page-break-before: always; break-before: page; }
.rm { page-break-inside: avoid; break-inside: avoid; border-top: 0.5pt solid #d5d9e0; padding-top: 1mm; }
.rm pre { margin-top: 1mm; }
@media screen { body { max-width: 190mm; margin: 10mm auto; } }
'@
$css = $css.Replace('__LABEL__', $TenantLabel.Replace('\', '\\').Replace('"', '\"')).Replace('__DATE__', $ReportDate.Replace('"', ''))

$sb = [System.Text.StringBuilder]::new()
function AddLine { param([string]$Text) [void]$sb.AppendLine($Text) }
function Write-FindingTable {
    param($Items, [bool]$ShowObject = $true, [bool]$ShowRemediation = $false)
    $items = @($Items)
    if ($items.Count -eq 0) { AddLine '<p class="small">No findings.</p>'; return }
    if ($ShowObject) { AddLine '<table><colgroup><col style="width:7%"><col style="width:21%"><col style="width:15%"><col style="width:10%"><col style="width:13%"><col style="width:34%"></colgroup><thead><tr><th>ID</th><th>Check</th><th>Object</th><th>Status</th><th>Control</th><th>Evidence</th></tr></thead><tbody>' }
    else { AddLine '<table><colgroup><col style="width:7%"><col style="width:24%"><col style="width:10%"><col style="width:15%"><col style="width:44%"></colgroup><thead><tr><th>ID</th><th>Check</th><th>Status</th><th>Control</th><th>Evidence</th></tr></thead><tbody>' }
    foreach ($f in $items) {
        $idCell = '<span id="f-' + (HtmlEnc $f.Id) + '">' + (HtmlEnc $f.Id) + '</span>'
        if ($RoadmapRef.ContainsKey($f.Id)) { $idCell += ('<br><a class="small" href="#R{0}">Fix: R{0}</a>' -f $RoadmapRef[$f.Id]) }
        $ctl = (HtmlEnc $f.Control); if ($f.Level) { $ctl += ('<br><span class="small">' + (HtmlEnc $f.Level) + '</span>') }
        if ($ShowObject) { AddLine ('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td><td>{5}</td></tr>' -f $idCell, (HtmlEnc $f.Check), (HtmlEnc $f.Object), (Get-StatusSpan $f.Status), $ctl, (HtmlEnc $f.Evidence)) }
        else { AddLine ('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td></tr>' -f $idCell, (HtmlEnc $f.Check), (Get-StatusSpan $f.Status), $ctl, (HtmlEnc $f.Evidence)) }
    }
    AddLine '</tbody></table>'
}

function Get-DomainCell {
    # Short text + status for the comparison matrix.
    param($E, [string]$Area)
    $df = @($ExtFindings | Where-Object { $_.Object -eq $E.Domain -and $_.Area -eq $Area })
    $w = Get-Worst $df
    $t = ''
    switch ($Area) {
        'SPF' {
            if (@($E.Spf.Records).Count -ge 1) { $t = ('{0}, {1} lookups' -f $(if ($E.Spf.AllQualifier) { $E.Spf.AllQualifier } else { 'no all' }), $E.Spf.Lookups) }
            elseif (@($E.Spf.Malformed).Count -gt 0) { $t = 'Malformed (ignored)' } else { $t = 'Missing' }
        }
        'DMARC' { if ($E.Dmarc.Record) { $t = ('p={0}' -f $E.Dmarc.Tags['p']); if ($E.Dmarc.Tags.Contains('sp')) { $t += (', sp=' + $E.Dmarc.Tags['sp']) }; if (-not $E.Dmarc.Tags.Contains('rua')) { $t += ', no rua' } } else { $t = 'Missing' } }
        'DKIM' { $k = @($E.Dkim); if ($k.Count -gt 0) { $t = (@($k | ForEach-Object { '{0} {1}' -f $_.Selector, $(if ($_.Bits -gt 0) { $_.Bits } else { $_.KeyType }) }) -join ', ') } else { $t = 'None found' } }
        'MTA-STS' {
            if (@($E.Mx).Count -eq 0 -or $E.NullMx) { $t = 'n/a (no inbound mail)' }
            elseif (@($E.MtaSts.Txt).Count -eq 0) { $t = 'Missing' }
            elseif ($E.MtaSts.HttpStatus -ge 300 -and $E.MtaSts.HttpStatus -lt 400) { $t = ('Policy redirects (HTTP {0})' -f $E.MtaSts.HttpStatus) }
            elseif ($E.MtaSts.HttpStatus -eq 200) { $t = ('mode ' + $E.MtaSts.Mode) } else { $t = 'Policy unreachable' }
        }
        'TLS-RPT' { if (@($E.Mx).Count -eq 0 -or $E.NullMx) { $t = 'n/a' } elseif (@($E.TlsRpt).Count -gt 0) { $t = 'Published' } else { $t = 'Missing' } }
        'STARTTLS' {
            if ($null -eq $E.StartTls) { $t = 'n/a' }
            elseif (-not $E.StartTls.Tested) { $t = 'Skipped' }
            elseif (-not $E.StartTls.Reachable) { $t = 'Not testable (port 25)' }
            elseif ($E.StartTls.StartTls) { $t = $E.StartTls.Protocol } else { $t = 'Not offered' }
        }
        'DNSSEC' { if (@($E.Dnssec.DS).Count -gt 0 -and $E.Dnssec.AD) { $t = 'Signed, validating' } elseif (@($E.Dnssec.DS).Count -gt 0) { $t = 'Broken (no AD)' } else { $t = 'Not signed' } }
        'DANE' { if ($E.Tlsa -and @($E.Tlsa.Records).Count -gt 0) { $t = 'TLSA published' } elseif (@($E.Mx).Count -eq 0 -or $E.NullMx) { $t = 'n/a' } else { $t = 'Not in use' } }
        'CAA' { if (@($E.Caa).Count -gt 0) { $t = ('{0} record(s)' -f @($E.Caa).Count) } else { $t = 'None' } }
        'BIMI' { if (@($E.Bimi).Count -gt 0) { $t = 'Published' } else { $t = 'None' } }
        'MX' { if ($E.NullMx) { $t = 'Null MX' } elseif (@($E.Mx).Count -gt 0) { $t = $E.Provider } else { $t = 'No MX' } }
        'Lockdown' { if ($df.Count -eq 0) { $t = 'n/a (mail domain)' } elseif ($w -eq 'PASS') { $t = 'Locked down' } else { $t = 'Incomplete' } }
    }
    return @($t, $w)
}

# --- Cover -----------------------------------------------------------------
AddLine ('<!doctype html><html lang="en-NZ"><head><meta charset="utf-8"><title>' + (HtmlEnc $TenantLabel) + ' Email Security Assessment</title><style>')
AddLine $css
AddLine '</style></head><body>'
$scopeExt = 'Not run'
if ($RunExternal) { $scopeExt = ('{0} domain(s): {1}' -f $ScanDomains.Count, ($ScanDomains -join ', ')) }
$scopeInt = 'Not run (-ExternalOnly)'
if ($InternalStatus -eq 'Completed') { $scopeInt = 'Microsoft 365 tenant (Exchange Online / Defender for Office 365), read-only' }
elseif ($InternalStatus -eq 'Failed') { $scopeInt = 'Not completed: sign-in or module unavailable' }
elseif ($InternalOnly) { $scopeInt = 'Microsoft 365 tenant' }
AddLine '<section class="cover">'
AddLine '<div class="kicker">EMAIL SECURITY ASSESSMENT &middot; NZISM v4.0 CHAPTER 15.2</div>'
AddLine ('<h1>' + (HtmlEnc $TenantLabel) + '<br>Email Security Assessment</h1>')
AddLine ('<div class="meta">' + (HtmlEnc $ReportDate) + '</div>')
AddLine ('<div class="meta"><b>External scope:</b> ' + (HtmlEnc $scopeExt) + '</div>')
AddLine ('<div class="meta"><b>Internal scope:</b> ' + (HtmlEnc $scopeInt) + '</div>')
AddLine ('<div class="posture">Overall posture: <span class="st {0}">{1}</span> &middot; score {2}% &middot; {3} MUST-level failure(s)</div>' -f (Get-PostureClass $postureAll), (HtmlEnc $postureAll), $scoreAll, $mustFails)
AddLine '<div class="sub">A read-only assessment combining public DNS and mail transport checks (SPF, DKIM, DMARC, MTA-STS, TLS-RPT, DNSSEC, DANE, CAA, BIMI, STARTTLS) with the internal Microsoft 365 mail security configuration, mapped to the New Zealand Information Security Manual (NZISM) v4.0 (December 2026) chapter 15.2 Email Infrastructure MUST and SHOULD controls. No settings were changed.</div>'
AddLine '</section>'

# --- Contents ---------------------------------------------------------------
AddLine '<section class="toc"><h1>Contents</h1><ol>'
foreach ($t in @(@('s1','Executive summary'), @('s2','Scope and method'), @('s3','Domain comparison matrix'), @('s4','Part 1: External DNS and email transport security'), @('s5','Part 2: Internal Microsoft 365 tenant security'), @('s6','Part 3: Unified NZISM v4.0 compliance matrix (chapter 15.2 and chapter 17)'), @('s7','Part 4: Prioritised remediation roadmap'), @('s8','Limits of this assessment'), @('s9','Sources'))) {
    AddLine ('<li><a href="#{0}">{1}</a></li>' -f $t[0], (HtmlEnc $t[1]))
}
AddLine '</ol></section>'

# --- 1 Executive summary ------------------------------------------------------
AddLine '<section id="s1"><h1>1. Executive summary</h1>'
AddLine '<div class="metrics">'
AddLine ('<div class="metric"><div class="mv {0}">{1}</div><div class="ml">Overall posture</div><div class="md">Score {2}% across {3} scored checks</div></div>' -f (Get-PostureClass $postureAll), (HtmlEnc $postureAll), $scoreAll, ([int]$countsAll['PASS'] + [int]$countsAll['WARN'] + [int]$countsAll['FAIL']))
AddLine ('<div class="metric"><div class="mv {0}">{1}</div><div class="ml">External (DNS)</div><div class="md">PASS {2} &middot; WARN {3} &middot; FAIL {4} &middot; INFO {5}</div></div>' -f (Get-PostureClass $postureExt), (HtmlEnc $(if ($RunExternal) { $postureExt } else { 'Not run' })), $countsExt['PASS'], $countsExt['WARN'], $countsExt['FAIL'], $countsExt['INFO'])
AddLine ('<div class="metric"><div class="mv {0}">{1}</div><div class="ml">Internal (Microsoft 365)</div><div class="md">PASS {2} &middot; WARN {3} &middot; FAIL {4} &middot; INFO {5} &middot; NOT LICENSED {6}</div></div>' -f (Get-PostureClass $postureInt), (HtmlEnc $(if ($InternalStatus -eq 'Completed') { $postureInt } else { 'Not run' })), $countsInt['PASS'], $countsInt['WARN'], $countsInt['FAIL'], $countsInt['INFO'], $countsInt['NOT LICENSED'])
AddLine ('<div class="metric"><div class="mv {0}">{1}</div><div class="ml">MUST failures</div><div class="md">NZISM MUST-level controls failed</div></div>' -f $(if ($mustFails -gt 0) { 't-danger' } else { 't-success' }), $mustFails)
AddLine '</div>'
if ($InternalStatus -eq 'Failed') { AddLine ('<div class="callout warning"><b>Internal audit not completed.</b> ' + (HtmlEnc $InternalNote) + ' Only external findings are included; re-run with Exchange Online access for the full view.</div>') }
elseif (-not $RunInternal -and $ExternalOnly) { AddLine '<div class="callout">This run used <b>-ExternalOnly</b>: internal Microsoft 365 controls are shown as Not run. Re-run without -ExternalOnly for the complete view.</div>' }
if (-not $RunExternal) { AddLine '<div class="callout">This run used <b>-InternalOnly</b>: public DNS and transport controls are shown as Not run.</div>' }
$extOk = @($ExtResults | Where-Object { $_.Registered })
if ($ExtResults.Count -gt 0) {
    AddLine '<h2>Domain posture at a glance</h2><table><colgroup><col style="width:26%"><col style="width:30%"><col style="width:28%"><col style="width:16%"></colgroup><thead><tr><th>Domain</th><th>Mail role</th><th>Mail provider</th><th>Posture</th></tr></thead><tbody>'
    foreach ($e in $ExtResults) {
        $pp = $e.Posture; if (-not $e.Registered) { $pp = 'Not registered' }
        AddLine ('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td><span class="st {3}">{4}</span></td></tr>' -f (HtmlEnc $e.Domain), (HtmlEnc $e.Role), (HtmlEnc $(if ($e.Provider) { $e.Provider } else { '-' })), (Get-PostureClass $e.Posture), (HtmlEnc $pp))
    }
    AddLine '</tbody></table>'
}
AddLine '<h2>Key findings</h2>'
$key = @($Roadmap | Where-Object { $_.Priority -eq 'Critical' -or $_.Priority -eq 'High' } | Select-Object -First 12)
if ($key.Count -eq 0) { $key = @($Roadmap | Select-Object -First 8) }
if ($key.Count -eq 0) { AddLine '<p>No failures or warnings were found.</p>' }
else {
    AddLine '<ol>'
    foreach ($r in $key) { AddLine ('<li><b>{0}</b> ({1}, {2}{3}): {4} <span class="small">[{5}]</span></li>' -f (HtmlEnc $r.Check), (HtmlEnc $r.Priority), (HtmlEnc $r.Source), $(if ($r.Control) { ', ' + (HtmlEnc $r.Control) } else { '' }), (HtmlEnc $r.Objects), (HtmlEnc $r.Ids)) }
    AddLine '</ol>'
}
AddLine '</section>'

# --- 2 Scope and method -------------------------------------------------------
AddLine '<section id="s2"><h1>2. Scope and method</h1>'
AddLine ('<p>Assessment generated {0} by Invoke-EmailSecurityAssessment.ps1 v{1}. All checks are read-only.</p>' -f (HtmlEnc $RunTimeIso), $ScriptVersion)
if ($ScanDomains.Count -gt 0) {
    AddLine '<table><colgroup><col style="width:30%"><col style="width:34%"><col style="width:36%"></colgroup><thead><tr><th>Domain</th><th>Source</th><th>Registration / role</th></tr></thead><tbody>'
    foreach ($e in $ExtResults) { AddLine ('<tr><td>{0}</td><td>{1}</td><td>{2}</td></tr>' -f (HtmlEnc $e.Domain), (HtmlEnc $DomainOrigin[$e.Domain]), (HtmlEnc $e.Role)) }
    AddLine '</tbody></table>'
}
AddLine '<ul>'
AddLine ('<li><b>External:</b> DNS-over-HTTPS queries (Cloudflare {0}, Google fallback {1}, failed {2}) for NS, SOA, DS/DNSKEY and the AD flag, MX, SPF (recursive lookup count), DMARC, DKIM ({3} selectors per domain, keys parsed from DER), MTA-STS (policy fetched with redirects disabled), TLS-RPT, BIMI, CAA, TLSA, and a live SMTP STARTTLS probe of the primary MX{4}.</li>' -f $script:DohStats['Cloudflare'], $script:DohStats['Google'], $script:DohStats['Failed'], ($DefaultDkimSelectors.Count + @($DkimSelectors | Where-Object { $_ }).Count), $(if ($SkipStartTls) { ' (skipped with -SkipStartTls)' } else { '' }))
AddLine ('<li><b>Internal:</b> {0}</li>' -f $(if ($InternalStatus -eq 'Completed') { 'Exchange Online PowerShell Get-* cmdlets only, across 12 areas, plus cross-correlation against the external results.' + $(if ($IncludeMailboxProtocolScan) { ' Per-mailbox protocol scan included.' } else { '' }) } else { 'Not run.' }))
AddLine '<li><b>Status meanings:</b> PASS meets the control; WARN partially meets it or is a hardening gap; FAIL does not meet it; INFO context or cannot be verified from here; NOT LICENSED feature unavailable for the tenant or account.</li>'
AddLine '</ul></section>'

# --- 3 Domain comparison matrix -------------------------------------------------
AddLine '<section id="s3"><h1>3. Domain comparison matrix</h1>'
if ($ExtResults.Count -eq 0) { AddLine '<p>External checks were not run.</p>' }
else {
    $areas = @('MX','SPF','DMARC','DKIM','MTA-STS','TLS-RPT','STARTTLS','DNSSEC','DANE','CAA','BIMI','Lockdown')
    for ($i = 0; $i -lt $ExtResults.Count; $i += 4) {
        $chunk = @($ExtResults[$i..([math]::Min($i + 3, $ExtResults.Count - 1))])
        $w = [math]::Floor(80 / $chunk.Count)
        $cg = '<col style="width:20%">' + (('<col style="width:{0}%">' -f $w) * $chunk.Count)
        AddLine ('<table class="matrix"><colgroup>{0}</colgroup><thead><tr><th>Control</th>{1}</tr></thead><tbody>' -f $cg, ((@($chunk | ForEach-Object { '<th>' + (HtmlEnc $_.Domain) + '</th>' })) -join ''))
        AddLine ('<tr><td>Posture</td>{0}</tr>' -f ((@($chunk | ForEach-Object { $pp = $_.Posture; if (-not $_.Registered) { $pp = 'Not registered' }; '<td><span class="st ' + (Get-PostureClass $_.Posture) + '">' + (HtmlEnc $pp) + '</span></td>' })) -join ''))
        AddLine ('<tr><td>Mail role</td>{0}</tr>' -f ((@($chunk | ForEach-Object { '<td>' + (HtmlEnc $_.Role) + '</td>' })) -join ''))
        foreach ($ar in $areas) {
            $cells = @()
            foreach ($e in $chunk) {
                if (-not $e.Registered) { $cells += '<td class="t-neutral">-</td>'; continue }
                $cv = Get-DomainCell $e $ar
                $cells += ('<td><span class="st {0}">{1}</span></td>' -f (Get-StatusClass $cv[1]), (HtmlEnc $cv[0]))
            }
            AddLine ('<tr><td>{0}</td>{1}</tr>' -f (HtmlEnc $ar), ($cells -join ''))
        }
        AddLine '</tbody></table>'
    }
}
AddLine '</section>'

# --- Part 1 External ---------------------------------------------------------
AddLine '<section id="s4" class="part"><h1>Part 1: External DNS and email transport security</h1>'
if ($ExtResults.Count -eq 0) { AddLine '<p>External checks were not run.</p>' }
$dn = 0
foreach ($e in $ExtResults) {
    $dn++
    AddLine ('<h2 class="dom">1.{0} {1}</h2>' -f $dn, (HtmlEnc $e.Domain))
    $df = @($ExtFindings | Where-Object { $_.Object -eq $e.Domain })
    if (-not $e.Registered) {
        AddLine ('<div class="callout warning"><b>{0}</b>: {1}</div>' -f (HtmlEnc $e.Domain), (HtmlEnc $e.Role))
        Write-FindingTable $df $false
        continue
    }
    AddLine ('<p>Mail role: <b>{0}</b>. Provider: {1}. Posture: <span class="st {2}">{3}</span>.</p>' -f (HtmlEnc $e.Role), (HtmlEnc $(if ($e.Provider) { $e.Provider } else { 'none' })), (Get-PostureClass $e.Posture), (HtmlEnc $e.Posture))
    AddLine '<table><colgroup><col style="width:16%"><col style="width:58%"><col style="width:26%"></colgroup><thead><tr><th>Record</th><th>Published value</th><th>Result</th></tr></thead><tbody>'
    $rows = @()
    $rows += ,@('NS', ($e.Ns -join ', '), '')
    $mxTxt = (@($e.Mx | ForEach-Object { '{0} {1}' -f $_.Preference, $(if ($_.Host) { $_.Host } else { '.' }) }) -join '; '); if (-not $mxTxt) { $mxTxt = 'none' }
    $rows += ,@('MX', $mxTxt, 'MX')
    $spfTxt = (@($e.Spf.Records) -join ' | '); if (@($e.Spf.Malformed).Count -gt 0) { $spfTxt = (($spfTxt + ' | MALFORMED: ' + (@($e.Spf.Malformed) -join ' | ')).Trim(' ', '|')) }; if (-not $spfTxt) { $spfTxt = 'none' }
    $rows += ,@('SPF', $spfTxt, 'SPF')
    $dmTxt = $e.Dmarc.Record; if (-not $dmTxt) { $dmTxt = 'none' } elseif ($e.Dmarc.InheritedFrom) { $dmTxt += (' (from ' + $e.Dmarc.InheritedFrom + ')') }
    $rows += ,@('DMARC', $dmTxt, 'DMARC')
    $dkTxt = (@($e.Dkim | ForEach-Object { '{0}: {1}{2}' -f $_.Selector, $_.Label, $(if ($_.Cname) { ' via CNAME ' + $_.Cname } else { '' }) }) -join '; ')
    if (-not $dkTxt) { $dkTxt = ('none of {0} probed selectors' -f $e.DkimProbed) }
    $rows += ,@('DKIM', $dkTxt, 'DKIM')
    $msTxt = 'none'
    if (@($e.MtaSts.Txt).Count -gt 0) { $msTxt = ('TXT "{0}"; policy fetch HTTP {1}{2}' -f $e.MtaSts.Txt[0], $e.MtaSts.HttpStatus, $(if ($e.MtaSts.Location) { ' -> ' + $e.MtaSts.Location } else { '' })) }
    $rows += ,@('MTA-STS', $msTxt, 'MTA-STS')
    $rows += ,@('TLS-RPT', $(if (@($e.TlsRpt).Count -gt 0) { $e.TlsRpt[0] } else { 'none' }), 'TLS-RPT')
    $rows += ,@('DNSSEC', ('DS {0}; DNSKEY {1}; AD {2}' -f @($e.Dnssec.DS).Count, $e.Dnssec.DnskeyCount, $e.Dnssec.AD), 'DNSSEC')
    if ($e.Tlsa -and $e.Tlsa.Name) { $rows += ,@('DANE / TLSA', ($e.Tlsa.Name + ': ' + $(if (@($e.Tlsa.Records).Count -gt 0) { @($e.Tlsa.Records) -join '; ' } else { 'none' })), 'DANE') }
    $rows += ,@('CAA', $(if (@($e.Caa).Count -gt 0) { @($e.Caa) -join '; ' } else { 'none' }), 'CAA')
    $rows += ,@('BIMI', $(if (@($e.Bimi).Count -gt 0) { $e.Bimi[0] } else { 'none' }), 'BIMI')
    if ($null -ne $e.StartTls) {
        $stTxt = ''
        if (-not $e.StartTls.Tested) { $stTxt = $e.StartTls.Note }
        elseif (-not $e.StartTls.Reachable) { $stTxt = ('{0}: {1}' -f $e.StartTls.Host, $e.StartTls.Note) }
        else { $stTxt = ('{0}: banner "{1}"; STARTTLS {2}; {3} {4}' -f $e.StartTls.Host, $e.StartTls.Banner, $e.StartTls.StartTls, $e.StartTls.Protocol, $e.StartTls.Cipher) }
        $rows += ,@('STARTTLS (25)', $stTxt, 'STARTTLS')
    }
    foreach ($r in $rows) {
        $res = ''
        if ($r[2]) {
            $af = @($df | Where-Object { $_.Area -eq $r[2] })
            $w = Get-Worst $af
            if ($w) {
                $bad = @($af | Where-Object { $_.Status -eq $w } | ForEach-Object { $_.Check } | Select-Object -Unique)
                $res = (Get-StatusSpan $w) + ' <span class="small">' + (HtmlEnc ($bad -join '; ')) + '</span>'
            }
        }
        AddLine ('<tr><td>{0}</td><td>{1}</td><td>{2}</td></tr>' -f (HtmlEnc $r[0]), (HtmlEnc $r[1]), $res)
    }
    AddLine '</tbody></table>'
    if (@($e.Spf.Tree).Count -gt 0) {
        AddLine ('<h3>SPF lookup analysis ({0} of 10 DNS lookups)</h3>' -f $e.Spf.Lookups)
        AddLine '<table><colgroup><col style="width:8%"><col style="width:42%"><col style="width:30%"><col style="width:8%"><col style="width:12%"></colgroup><thead><tr><th>Depth</th><th>Term</th><th>In record of</th><th>Lookups</th><th>Note</th></tr></thead><tbody>'
        foreach ($t in @($e.Spf.Tree)) { AddLine ('<tr><td>{0}</td><td>{1}{2}</td><td>{3}</td><td>{4}</td><td>{5}</td></tr>' -f $t.Depth, ('&nbsp;&nbsp;' * [int]$t.Depth), (HtmlEnc $t.Mechanism), (HtmlEnc $t.Domain), $t.Lookups, (HtmlEnc $t.Note)) }
        AddLine '</tbody></table>'
    }
    AddLine '<h3>Findings</h3>'
    Write-FindingTable $df $false
}
AddLine '</section>'

# --- Part 2 Internal --------------------------------------------------------------
AddLine '<section id="s5" class="part"><h1>Part 2: Internal Microsoft 365 tenant security</h1>'
if ($InternalStatus -ne 'Completed') {
    $why = 'The internal audit was not run (-ExternalOnly).'
    if ($InternalStatus -eq 'Failed') { $why = 'The internal audit could not run: ' + $InternalNote }
    AddLine ('<div class="callout warning">' + (HtmlEnc $why) + ' Controls that can only be verified inside the tenant (DMARC handling of inbound mail, filtering, Safe Links/Attachments, connectors and TLS, SMTP AUTH, forwarding, audit logging) are shown as Not run in Part 3.</div>')
} else {
    AddLine ('<p>Tenant: <b>{0}</b>. Accepted domains: {1}.</p>' -f (HtmlEnc $TenantLabel), (HtmlEnc ($AcceptedNames -join ', ')))
    $areasInt = @($IntFindings | ForEach-Object { $_.Area } | Select-Object -Unique)
    $an = 0
    foreach ($ar in $areasInt) {
        $an++
        $af = @($IntFindings | Where-Object { $_.Area -eq $ar })
        $ac = Get-Counts $af
        AddLine ('<h2>2.{0} {1} <span class="small">(PASS {2}, WARN {3}, FAIL {4}, NOT LICENSED {5})</span></h2>' -f $an, (HtmlEnc $ar), $ac['PASS'], $ac['WARN'], $ac['FAIL'], $ac['NOT LICENSED'])
        Write-FindingTable $af $true
    }
    $an++
    AddLine ('<h2>2.{0} Cross-correlation: external DNS versus tenant configuration</h2>' -f $an)
    AddLine '<p class="small">Checks that only make sense with both views: tenant domains missing public records, DKIM key sizes that differ between DNS and Exchange Online, and inbound policies that undermine published DMARC enforcement.</p>'
    if ($RunExternal) { Write-FindingTable $XFindings $true } else { AddLine '<p>External checks were not run, so no cross-correlation was possible.</p>' }
    $an++
    AddLine ('<h2>2.{0} Data collection status</h2>' -f $an)
    AddLine '<table><colgroup><col style="width:42%"><col style="width:14%"><col style="width:8%"><col style="width:36%"></colgroup><thead><tr><th>Cmdlet (read-only)</th><th>Status</th><th>Items</th><th>Note</th></tr></thead><tbody>'
    foreach ($k in $Collection.Keys) { $cv = $Collection[$k]; AddLine ('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td></tr>' -f (HtmlEnc $k), (HtmlEnc $cv.Status), $cv.Count, (HtmlEnc $cv.Error)) }
    AddLine '</tbody></table>'
}
AddLine '</section>'

# --- Part 3 NZISM matrix --------------------------------------------------------
AddLine '<section id="s6" class="part"><h1>Part 3: Unified NZISM v4.0 compliance matrix (chapter 15.2 and chapter 17)</h1>'
AddLine '<p class="small">Chapter 15.2 control numbers and wording follow the earlier NZISM v3.9 email security review format and were not re-verified against the v4.0 text of chapter 15.2. Chapter 17 control numbers (17.2.x, 17.4.x) were verified against the NZISM v4.0 (December 2026) text on nzism.gcsb.govt.nz. Different NZISM versions number this section differently, so confirm numbering against nzism.gcsb.govt.nz before quoting externally. Controls that apply only to CONFIDENTIAL and higher systems are omitted. External verdicts are the worst result across all assessed domains; see Section 3 for each domain. Best Practice and Recommended rows are not numbered NZISM MUST/SHOULD controls.</p>'
AddLine '<table class="matrix"><colgroup><col style="width:13%"><col style="width:8%"><col style="width:27%"><col style="width:13%"><col style="width:13%"><col style="width:12%"><col style="width:14%"></colgroup><thead><tr><th>Control</th><th>Level</th><th>Requirement</th><th>External</th><th>Internal</th><th>Overall</th><th>Findings</th></tr></thead><tbody>'
foreach ($m in $matrix) {
    AddLine ('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td><span class="st {3}">{4}</span></td><td><span class="st {5}">{6}</span></td><td><span class="st {7}">{8}</span></td><td class="small">{9}</td></tr>' -f (HtmlEnc $m.Control), (HtmlEnc $m.Level), (HtmlEnc $m.Title), (Get-StatusClass $m.ExternalStatus), (HtmlEnc $m.External), (Get-StatusClass $m.InternalStatus), (HtmlEnc $m.Internal), (Get-StatusClass $m.OverallStatus), (HtmlEnc $m.Overall), (HtmlEnc $m.Findings))
}
AddLine '</tbody></table>'
$mc = @($matrix | Where-Object { $_.Level -eq 'MUST' })
AddLine ('<p>MUST controls: {0} compliant, {1} partial, {2} non-compliant, {3} not verifiable or not assessed.</p>' -f @($mc | Where-Object { $_.Overall -eq 'Compliant' }).Count, @($mc | Where-Object { $_.Overall -eq 'Partial' }).Count, @($mc | Where-Object { $_.Overall -eq 'Non-compliant' }).Count, @($mc | Where-Object { $_.Overall -notmatch '^(Compliant|Partial|Non-compliant)$' }).Count)
AddLine '</section>'

# --- Part 4 Roadmap ---------------------------------------------------------------
AddLine '<section id="s7" class="part"><h1>Part 4: Prioritised remediation roadmap</h1>'
AddLine '<p class="small">Grouped so one fix that applies to several domains or policies appears once. DNS records are shown in zone-file form; replace placeholders in angle brackets. Make internal changes in the Defender portal or with Exchange Online PowerShell after change approval: this script itself never changes anything.</p>'
$phases = @(
    @{ Title = 'Quick wins / Critical (days)'; Prios = @('Critical', 'High') },
    @{ Title = 'Short-term (weeks)'; Prios = @('Medium') },
    @{ Title = 'Medium-term (months)'; Prios = @('Low') }
)
$rn = 0
foreach ($ph in $phases) {
    $items = @($Roadmap | Where-Object { $ph.Prios -contains $_.Priority })
    AddLine ('<h2>{0} <span class="small">({1} item(s))</span></h2>' -f (HtmlEnc $ph.Title), $items.Count)
    if ($items.Count -eq 0) { AddLine '<p class="small">Nothing in this phase.</p>'; continue }
    foreach ($r in $items) {
        $rn = $r.No
        AddLine ('<div class="rm" id="R{0}">' -f $rn)
        AddLine ('<h3>R{0}. {1} <span class="st {2}">({3})</span></h3>' -f $rn, (HtmlEnc $r.Check), (Get-StatusClass $r.Status), (HtmlEnc ($r.Priority + ', ' + $r.Status)))
        AddLine ('<p class="small"><b>Applies to:</b> {0} &middot; <b>Scope:</b> {1} &middot; <b>Control:</b> {2} ({3}) &middot; <b>Findings:</b> {4}</p>' -f (HtmlEnc $(if ($r.Objects) { $r.Objects } else { 'Tenant' })), (HtmlEnc $r.Source), (HtmlEnc $r.Control), (HtmlEnc $r.Level), ((@($r.IdList | ForEach-Object { '<a href="#f-' + $_ + '">' + $_ + '</a>' }) -join ', ')))
        if (@($r.Issues).Count -gt 0) {
            $shown = @($r.Issues | Select-Object -First 6)
            $more = ''; if (@($r.Issues).Count -gt 6) { $more = (' (+{0} more, see the findings above)' -f (@($r.Issues).Count - 6)) }
            AddLine ('<p><b>What needs fixing:</b></p><ul class="small">' + (($shown | ForEach-Object { '<li>' + (HtmlEnc $_) + '</li>' }) -join '') + '</ul>' + $more)
        }
        if ($r.Where) { AddLine ('<p><b>Where to fix it:</b> ' + (HtmlEnc $r.Where) + '</p>') }
        if ($r.Remediation) { AddLine ('<p><b>What to do:</b> ' + (HtmlEnc $r.Remediation) + '</p>') }
        if ($r.Fix) { AddLine ('<pre>' + (HtmlEnc $r.Fix) + '</pre>') }
        AddLine '</div>'
    }
}
AddLine '</section>'

# --- Limits and sources ------------------------------------------------------------
AddLine '<section id="s8"><h1>Limits of this assessment</h1><ul>'
AddLine '<li>External checks see only what is published in public DNS and on the internet. DKIM selectors with random names (for example Amazon SES Easy DKIM) cannot be discovered by probing; DMARC aggregate reports show every real sender.</li>'
AddLine '<li>The STARTTLS probe needs outbound TCP 25. Many corporate, cloud and ISP networks block or intercept it; such results are reported as INFO rather than as failures.</li>'
AddLine '<li>Internal checks reflect configuration at the time of the run and the permissions of the account used. Features shown as NOT LICENSED may be licensed but not visible to that account.</li>'
AddLine '<li>Process controls (who reviews DMARC and TLS reports, sender inventory ownership, governance alignment to NZISM / Secure Government Email) cannot be verified from configuration and should be confirmed with the organisation.</li>'
AddLine '<li>Post-quantum planning (NZISM v4.0 chapter 17): RSA, ECDSA, EdDSA and other classical asymmetric algorithms are still approved, but v4.0 lists algorithms that are not quantum safe as disallowed after 2035, and TLS 1.2 may be used only to the end of 2031. DKIM (RFC 6376/8463) and SMTP TLS certificates currently rely on these classical algorithms, and no post-quantum DKIM signature standard is deployed. Treat 2048-bit RSA DKIM keys as acceptable now, prefer 3072-bit where supported (Microsoft 365 DKIM does not currently support 3072-bit keys; 2048-bit is its maximum), and track provider post-quantum roadmaps (ML-DSA, ML-KEM).</li>'
AddLine '</ul></section>'
AddLine '<section id="s9"><h1>Sources</h1><ul class="sources">'
foreach ($s in @(
    @('https://nzism.gcsb.govt.nz/ism-document', 'NZISM v4.0 (December 2026), chapter 15.2 Email Infrastructure and chapter 17 Cryptography', 'nzism.gcsb.govt.nz'),
    @('https://www.rfc-editor.org/rfc/rfc7208', 'RFC 7208: Sender Policy Framework (SPF)', 'rfc-editor.org'),
    @('https://www.rfc-editor.org/rfc/rfc7489', 'RFC 7489: DMARC', 'rfc-editor.org'),
    @('https://www.rfc-editor.org/rfc/rfc6376', 'RFC 6376: DKIM signatures', 'rfc-editor.org'),
    @('https://www.rfc-editor.org/rfc/rfc8461', 'RFC 8461: SMTP MTA Strict Transport Security (MTA-STS)', 'rfc-editor.org'),
    @('https://www.rfc-editor.org/rfc/rfc8460', 'RFC 8460: SMTP TLS Reporting', 'rfc-editor.org'),
    @('https://www.rfc-editor.org/rfc/rfc7505', 'RFC 7505: Null MX', 'rfc-editor.org'),
    @('https://learn.microsoft.com/en-us/defender-office-365/recommended-settings-for-eop-and-office365', 'Microsoft: recommended settings for EOP and Defender for Office 365', 'learn.microsoft.com'),
    @('https://learn.microsoft.com/en-us/defender-office-365/email-authentication-dkim-configure', 'Microsoft: configure DKIM', 'learn.microsoft.com'),
    @('https://learn.microsoft.com/en-us/purview/how-smtp-dane-works', 'Microsoft: SMTP DANE with DNSSEC in Exchange Online', 'learn.microsoft.com')
)) { AddLine ('<li><a href="{0}">{1}</a> <span class="site">({2})</span></li>' -f $s[0], (HtmlEnc $s[1]), $s[2]) }
AddLine '</ul></section>'
AddLine '</body></html>'
[System.IO.File]::WriteAllText($htmlPath, $sb.ToString(), $utf8NoBom)

# ---------------------------------------------------------------------------
# PDF rendering: Edge -> Chrome/Chromium -> WeasyPrint -> wkhtmltopdf
# ---------------------------------------------------------------------------
function Find-PdfRenderers {
    $found = [System.Collections.Generic.List[object]]::new()
    $seen = @{}
    function Add-R { param([string]$Kind, [string]$Name, [string]$Path) if ($Path -and -not $seen.ContainsKey($Path) -and (Test-Path -LiteralPath $Path)) { $seen[$Path] = $true; $found.Add([pscustomobject]@{ Kind = $Kind; Name = $Name; Path = $Path }) } }
    $pf = $env:ProgramFiles; $pf86 = [Environment]::GetEnvironmentVariable('ProgramFiles(x86)'); $lad = $env:LOCALAPPDATA
    if ($PdfRenderer -eq 'Auto' -or $PdfRenderer -eq 'Edge') {
        foreach ($b in @($pf86, $pf, $lad)) { if ($b) { Add-R 'Chromium' 'Microsoft Edge' (Join-Path $b 'Microsoft\Edge\Application\msedge.exe') } }
        foreach ($p in @('/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge', '/usr/bin/microsoft-edge', '/usr/bin/microsoft-edge-stable', '/opt/microsoft/msedge/msedge')) { Add-R 'Chromium' 'Microsoft Edge' $p }
        foreach ($c in @('msedge', 'microsoft-edge', 'microsoft-edge-stable')) { $g = Get-Command $c -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1; if ($g) { Add-R 'Chromium' 'Microsoft Edge' $g.Source } }
    }
    if ($PdfRenderer -eq 'Auto' -or $PdfRenderer -eq 'Chrome') {
        foreach ($b in @($pf, $pf86, $lad)) { if ($b) { Add-R 'Chromium' 'Google Chrome' (Join-Path $b 'Google\Chrome\Application\chrome.exe') } }
        foreach ($p in @('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/Applications/Chromium.app/Contents/MacOS/Chromium')) { Add-R 'Chromium' 'Google Chrome' $p }
        foreach ($c in @('chrome', 'google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser')) { $g = Get-Command $c -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1; if ($g) { Add-R 'Chromium' ('Chrome/Chromium (' + $c + ')') $g.Source } }
    }
    if ($PdfRenderer -eq 'Auto' -or $PdfRenderer -eq 'WeasyPrint') {
        $g = Get-Command weasyprint -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1; if ($g) { Add-R 'WeasyPrint' 'WeasyPrint' $g.Source }
    }
    if ($PdfRenderer -eq 'Auto' -or $PdfRenderer -eq 'Wkhtmltopdf') {
        foreach ($b in @($pf, $pf86)) { if ($b) { Add-R 'Wkhtmltopdf' 'wkhtmltopdf' (Join-Path $b 'wkhtmltopdf\bin\wkhtmltopdf.exe') } }
        $g = Get-Command wkhtmltopdf -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1; if ($g) { Add-R 'Wkhtmltopdf' 'wkhtmltopdf' $g.Source }
    }
    return ,$found
}

function Invoke-External {
    param([string]$Path, [string]$Arguments, [int]$TimeoutSec = 180)
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $Path
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    $errTask = $proc.StandardError.ReadToEndAsync()
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    if (-not $proc.WaitForExit($TimeoutSec * 1000)) {
        try { $proc.Kill($true) } catch { try { $proc.Kill() } catch { } }
        return 'timeout'
    }
    return ('exit ' + $proc.ExitCode)
}

$PdfStatus = 'Skipped (-SkipPdf)'
if (-not $SkipPdf) {
    $PdfStatus = 'No PDF renderer found'
    if (Test-Path -LiteralPath $pdfPath) { [System.IO.File]::Delete($pdfPath) }
    $renderers = Find-PdfRenderers
    $chromiumStalled = $false
    foreach ($r in $renderers) {
        if ($r.Kind -eq 'Chromium' -and $chromiumStalled) { continue }
        Write-Host ('Rendering PDF with {0}...' -f $r.Name)
        try {
            if ($r.Kind -eq 'Chromium') {
                $uri = ([System.Uri]$htmlPath).AbsoluteUri
                foreach ($mode in @('--headless=new', '--headless')) {
                    $prof = Join-Path ([System.IO.Path]::GetTempPath()) ('esa-pdf-' + [guid]::NewGuid().ToString('N'))
                    $cargs = @($mode, '--disable-gpu', '--no-pdf-header-footer', '--print-to-pdf-no-header', '--no-first-run', '--no-default-browser-check', '--disable-extensions', '--disable-dev-shm-usage', ('--user-data-dir="{0}"' -f $prof), ('--print-to-pdf="{0}"' -f $pdfPath))
                    if (-not $IsWin) { $cargs += '--no-sandbox' }
                    $cargs += ('"{0}"' -f $uri)
                    $rc = Invoke-External -Path $r.Path -Arguments ($cargs -join ' ') -TimeoutSec $PdfTimeoutSec
                    try { if (Test-Path -LiteralPath $prof) { [System.IO.Directory]::Delete($prof, $true) } } catch { }
                    if ((Test-Path -LiteralPath $pdfPath) -and (Get-Item -LiteralPath $pdfPath).Length -gt 1000) { break }
                    if ($rc -eq 'timeout') { $chromiumStalled = $true; Write-Warning ('{0} headless did not finish within {1}s; trying the next renderer.' -f $r.Name, $PdfTimeoutSec); break }
                }
            } elseif ($r.Kind -eq 'WeasyPrint') {
                [void](Invoke-External -Path $r.Path -Arguments ('"{0}" "{1}"' -f $htmlPath, $pdfPath) -TimeoutSec ($PdfTimeoutSec * 2))
            } else {
                [void](Invoke-External -Path $r.Path -Arguments ('--enable-local-file-access --print-media-type -q "{0}" "{1}"' -f $htmlPath, $pdfPath) -TimeoutSec ($PdfTimeoutSec * 2))
            }
        } catch { Write-Verbose ('Renderer {0} failed: {1}' -f $r.Name, $_.Exception.Message) }
        if ((Test-Path -LiteralPath $pdfPath) -and (Get-Item -LiteralPath $pdfPath).Length -gt 1000) { $PdfStatus = ('Rendered with ' + $r.Name); break }
    }
    if (-not (Test-Path -LiteralPath $pdfPath)) {
        Write-Warning 'No PDF renderer was found or rendering failed. Open the HTML report in Microsoft Edge or Google Chrome and use Print > Save as PDF (A4, margins Default, headers and footers off, background graphics on), or install WeasyPrint (pip install weasyprint) and re-run.'
    }
}

Write-Host ''
Write-Host ('Email security assessment complete: ' + $TenantLabel)
Write-Host ('Overall: {0} (score {1}%)  PASS {2}  WARN {3}  FAIL {4}  INFO {5}  NOT LICENSED {6}  MUST failures {7}' -f $postureAll, $scoreAll, $countsAll['PASS'], $countsAll['WARN'], $countsAll['FAIL'], $countsAll['INFO'], $countsAll['NOT LICENSED'], $mustFails)
Write-Host ('External: {0} ({1} domains)   Internal: {2}' -f $(if ($RunExternal) { $postureExt } else { 'not run' }), $ScanDomains.Count, $(if ($InternalStatus -eq 'Completed') { $postureInt } else { $InternalStatus }))
if (Test-Path -LiteralPath $pdfPath) { Write-Host ('PDF:  ' + $pdfPath + '  [' + $PdfStatus + ']') } else { Write-Host ('PDF:  not created [' + $PdfStatus + ']') }
Write-Host ('HTML: ' + $htmlPath)
Write-Host ('CSV:  ' + $csvPath)
Write-Host ('JSON: ' + $jsonPath)

} finally {
    if ($DisconnectOnExit -and ($connectedHere -or ($SkipConnect -and $InternalStatus -eq 'Completed'))) {
        try { Disconnect-ExchangeOnline -Confirm:$false } catch { Write-Verbose 'Disconnect failed or not connected.' }
    }
}
