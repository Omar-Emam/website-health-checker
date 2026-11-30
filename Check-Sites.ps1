#Requires -Version 7.2
<#
.SYNOPSIS
    Website health and SSL certificate checker.

.DESCRIPTION
    For each URL in the input file: DNS -> TCP -> TLS certificate -> HTTP.
    Prints a table, writes JSON + CSV, and exits with:
      0 = all OK, 1 = worst is WARNING, 2 = any CRITICAL, 3 = input file missing or empty.

.EXAMPLE
    pwsh ./Check-Sites.ps1
    pwsh ./Check-Sites.ps1 -InputFile ./urls.txt -OutputDir ./output
    pwsh ./Check-Sites.ps1 -WebhookUrl https://webhook.site/<id>     # or set WEBHOOK_URL
#>
[CmdletBinding()]
param(
    [string]$InputFile    = (Join-Path $PSScriptRoot 'urls.txt'),
    [string]$OutputDir    = (Join-Path $PSScriptRoot 'output'),
    [int]$TimeoutSec      = 10,   # DNS, connection, TLS and the whole HTTP check (all redirects together)
    [int]$ProbeTimeoutSec = 5,    # HTTPS probe on port 443 for http:// URLs
    [int]$SlowMs          = 2000, # time to first byte (incl. redirects) above this = WARNING
    [int]$CertWarnDays    = 30,   # this many days or fewer left = WARNING
    [int]$MaxRedirects    = 10,   # more hops than this = CRITICAL
    [int]$Retries         = 1,    # re-check a URL this many times if it had a temporary-type problem (0 = off)
    [int]$RetryDelaySec   = 2,    # wait before a re-check
    # Where to send an alert when any URL is CRITICAL. A webhook URL is a secret: pass it here
    # or in the WEBHOOK_URL environment variable, never in the code. Empty = no alert.
    [string]$WebhookUrl   = $env:WEBHOOK_URL
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Result object and findings
# ---------------------------------------------------------------------------
function New-Result {
    param([string]$Url, [string]$Note)
    [pscustomobject]@{
        Url        = $Url
        Note       = $Note      # e.g. "no scheme in input file"
        Host       = $null
        IP         = $null      # all addresses, comma-separated
        HttpStatus = $null
        ResponseMs = $null      # time to first byte of the final page, including all redirect hops
        DownloadMs    = $null   # time to download the final page body (information only)
        DownloadBytes = $null
        DownloadNote  = $null   # set when the download did not finish
        FinalUrl   = $null
        Redirects  = 0
        Hops       = [System.Collections.Generic.List[object]]::new()
        Certs      = [System.Collections.Generic.List[object]]::new()   # Role: Url / Redirect / Probe
        Attempts   = 1
        RetryNote  = $null      # what happened on the first attempt, when retried
        Status     = $null
        Findings   = [System.Collections.Generic.List[object]]::new()
    }
}

# -Transient marks problems that can be temporary (slow, timeout, no connection, 5xx).
# Only those trigger a retry; certain problems (expired cert, 404, DNS name does not exist) do not.
function Add-Finding {
    param($Result, [ValidateSet('WARNING','CRITICAL')][string]$Severity, [string]$Message, [switch]$Transient)
    $Result.Findings.Add([pscustomobject]@{ Severity = $Severity; Message = $Message; Transient = [bool]$Transient })
}

# Deepest exception message: .NET often wraps the real error (AggregateException, HttpRequestException...)
function Get-RootMessage {
    param($Exception)
    $e = $Exception
    while ($e.InnerException) { $e = $e.InnerException }
    $e.Message
}

# Progress messages, shown only with -Verbose: .\Check-Sites.ps1 -Verbose
# The timestamp shows how long each step took.
function Write-Step {
    param([string]$Message)
    Write-Verbose "$((Get-Date).ToString('HH:mm:ss.fff'))  $Message"
}

# ---------------------------------------------------------------------------
# Input file
# Blank lines and '#' comments are ignored.
# A line with no scheme ("github.com") becomes two checks: https:// and http://
# A missing or empty file exits with code 3 (UNKNOWN, the Nagios convention)
# so a scheduler can tell "checker broken" apart from "site broken".
# ---------------------------------------------------------------------------
function Read-UrlList {
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        Write-Host "ERROR: input file not found: $Path" -ForegroundColor Red
        Write-Host "Create a text file with one URL per line, or pass -InputFile <path>."
        exit 3
    }

    $lines = @(Get-Content -LiteralPath $Path |
               ForEach-Object { $_.Trim() } |
               Where-Object { $_ -and -not $_.StartsWith('#') })

    if ($lines.Count -eq 0) {
        Write-Host "ERROR: input file is empty (no URLs after removing blank lines and # comments): $Path" -ForegroundColor Red
        exit 3
    }

    foreach ($line in $lines) {
        if ($line -match '^[a-zA-Z][a-zA-Z0-9+.-]*://') {
            [pscustomobject]@{ Url = $line; Note = $null }
        } else {
            $n = "No scheme in input file ('$line'); checked as both https and http"
            [pscustomobject]@{ Url = "https://$line"; Note = $n }
            [pscustomobject]@{ Url = "http://$line";  Note = $n }
        }
    }
}

# ---------------------------------------------------------------------------
# 1. DNS: hostname -> all IP addresses
# ---------------------------------------------------------------------------
function Test-Dns {
    param($Result)
    try {
        $task = [System.Net.Dns]::GetHostAddressesAsync($Result.Host)
        if (-not $task.Wait($TimeoutSec * 1000)) { throw "DNS lookup timed out after $TimeoutSec s" }
        $addresses = @($task.Result)
        if ($addresses.Count -eq 0) { throw 'no addresses returned' }
        # IPv4 first, then IPv6, all of them
        $Result.IP = (@($addresses | Sort-Object { $_.AddressFamily -ne 'InterNetwork' }) |
                      ForEach-Object { $_.IPAddressToString }) -join ', '
        Write-Step "  DNS: $($Result.Host) -> $($Result.IP)"
        return $true
    }
    catch {
        $msg = Get-RootMessage $_.Exception
        Write-Step "  DNS: $($Result.Host) does not resolve ($msg)"
        # "No such host" = the name does not exist: certain, no retry.
        # A DNS timeout = the DNS server did not answer in time: temporary, retry.
        $isTimeout = $msg -match 'timed out'
        Add-Finding $Result CRITICAL "DNS does not resolve ($msg)" -Transient:$isTimeout
        return $false
    }
}

# ---------------------------------------------------------------------------
# 2+3. TCP connect + TLS handshake with our own validation callback.
# Never throws. FailedAt tells you which layer failed: 'connect' or 'tls'.
# ---------------------------------------------------------------------------
function Get-CertInfo {
    param([string]$HostName, [int]$Port = 443, [int]$TimeoutMs = 10000, [string]$Role = 'Url')

    $info = [ordered]@{
        Role = $Role; Host = $HostName; Available = $false; FailedAt = $null; Error = $null
        Subject = $null; Issuer = $null; NotAfter = $null; DaysLeft = $null; SanNames = $null
        Trusted = $null; HostnameMatch = $null; PolicyErrors = $null; ChainStatus = $null
    }

    $state = @{ Errors = $null; Chain = @() }
    $callback = [System.Net.Security.RemoteCertificateValidationCallback]{
        param($sender, $certificate, $chain, $sslPolicyErrors)
        $state.Errors = $sslPolicyErrors
        $state.Chain  = @($chain.ChainStatus | ForEach-Object { $_.Status.ToString() })
        return $true    # accept anyway, so we can read the cert; the errors are kept in $state
    }.GetNewClosure()

    Write-Step "  TLS ($Role): connecting to ${HostName}:$Port"
    $tcp = [System.Net.Sockets.TcpClient]::new()
    $ssl = $null
    try {
        # TCP
        try {
            $connect = $tcp.ConnectAsync($HostName, $Port)
            if (-not $connect.Wait($TimeoutMs)) { throw "timed out after $([int]($TimeoutMs / 1000)) s" }
        } catch {
            $info.FailedAt = 'connect'
            throw
        }
        $tcp.ReceiveTimeout = $TimeoutMs
        $tcp.SendTimeout    = $TimeoutMs

        # TLS
        $info.FailedAt = 'tls'
        $ssl = [System.Net.Security.SslStream]::new($tcp.GetStream(), $false, $callback)
        $ssl.AuthenticateAsClient($HostName)
        $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($ssl.RemoteCertificate)
        $info.FailedAt = $null

        $errs = [System.Net.Security.SslPolicyErrors]$state.Errors
        $info.Available     = $true
        $info.Subject       = $cert.Subject
        # Issuer as "CN (Organisation)", e.g. "YE2 (Let's Encrypt)": the CN alone is often cryptic
        $issuerCn  = $cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $true)
        $issuerOrg = if ($cert.Issuer -match '(?:^|,\s*)O=("[^"]+"|[^,]+)') { $Matches[1].Trim('"') } else { $null }
        $info.Issuer = if ($issuerOrg -and $issuerOrg -ne $issuerCn) { "$issuerCn ($issuerOrg)" } else { $issuerCn }
        $info.NotAfter      = $cert.NotAfter
        $info.DaysLeft      = [int][math]::Floor(($cert.NotAfter - (Get-Date)).TotalDays)
        $info.SanNames      = ($cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' } | ForEach-Object { $_.Format($false) })
        $info.PolicyErrors  = $errs.ToString()
        $info.ChainStatus   = ($state.Chain -join ', ')
        $info.Trusted       = -not $errs.HasFlag([System.Net.Security.SslPolicyErrors]::RemoteCertificateChainErrors)
        $info.HostnameMatch = -not $errs.HasFlag([System.Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch)
        Write-Step "  TLS ($Role): issuer $($info.Issuer), expires $($cert.NotAfter.ToString('yyyy-MM-dd')), validation: $($info.PolicyErrors)"
    }
    catch {
        $info.Error = Get-RootMessage $_.Exception
        Write-Step "  TLS ($Role): failed at $($info.FailedAt): $($info.Error)"
    }
    finally {
        if ($ssl) { $ssl.Dispose() }
        $tcp.Dispose()
    }
    [pscustomobject]$info
}

# What is wrong with this cert? Returns a list of { Severity, Message }; adds nothing by itself.
function Get-CertProblems {
    param($Cert)
    $problems = [System.Collections.Generic.List[object]]::new()
    $add = { param($s, $m, $t = $false) $problems.Add([pscustomobject]@{ Severity = $s; Message = $m; Transient = $t }) }

    if (-not $Cert.Available) {
        # Transient: a handshake can fail from a timeout or a dropped connection (temporary)
        # or a protocol problem (certain). Retrying both is cheap: a certain problem simply
        # fails again and is reported as "confirmed on retry".
        & $add CRITICAL "TLS handshake failed ($($Cert.Error))" $true
        return $problems
    }
    if ($Cert.DaysLeft -lt 0)                 { & $add CRITICAL "certificate expired on $($Cert.NotAfter.ToString('yyyy-MM-dd'))" }
    elseif ($Cert.DaysLeft -le $CertWarnDays) { & $add WARNING  "certificate expires in $($Cert.DaysLeft) days" }

    if (-not $Cert.HostnameMatch)             { & $add CRITICAL 'certificate does not match hostname' }

    # Expired certs also show NotTimeValid in the chain; don't report that twice as "untrusted"
    $other = @(($Cert.ChainStatus -split ',\s*') | Where-Object { $_ -and $_ -ne 'NotTimeValid' })
    if (-not $Cert.Trusted -and $other.Count -gt 0) {
        & $add CRITICAL "certificate not trusted ($($other -join ', '))"
    }
    return $problems
}

# ---------------------------------------------------------------------------
# Full download of the final page, for information only.
# The status rules use time to first byte; download time depends heavily on the
# network between the checker and the site, so it is reported but never alerts.
# Has its own 10 s limit and never throws: a slow download must not turn into a failure.
# ---------------------------------------------------------------------------
function Measure-Download {
    param($Result, $Response)
    $dl  = [System.Diagnostics.Stopwatch]::StartNew()
    $cts = [System.Threading.CancellationTokenSource]::new($TimeoutSec * 1000)
    try {
        $stream = $Response.Content.ReadAsStreamAsync($cts.Token).GetAwaiter().GetResult()
        $buffer = [byte[]]::new(81920)
        $bytes  = 0L
        while (($n = $stream.ReadAsync($buffer, 0, $buffer.Length, $cts.Token).GetAwaiter().GetResult()) -gt 0) {
            $bytes += $n
        }
        $Result.DownloadMs    = $dl.ElapsedMilliseconds
        $Result.DownloadBytes = $bytes
        Write-Step "  HTTP: downloaded $([math]::Round($bytes / 1KB)) KB in $($Result.DownloadMs) ms"
    }
    catch {
        $Result.DownloadNote = if ($cts.IsCancellationRequested) { "download not finished within $TimeoutSec s" }
                               else { "download failed ($(Get-RootMessage $_.Exception))" }
        Write-Step "  HTTP: $($Result.DownloadNote)"
    }
    finally {
        $cts.Dispose()
    }
}

# ---------------------------------------------------------------------------
# 4. HTTP: follow redirects ourselves, hop by hop, so we can
#    - time the WHOLE chain (decision: including redirects)
#
# Response time = time to first byte (until the response headers arrive), not the full download.
#    Measured on 29 Nov: GitHub's first byte was always under 1.2 s, but downloading its
#    537 KB homepage varied from 0.5 s to 10 s because of the network path. Timing the
#    download measured the monitoring host's connection and caused false alarms.
#    - see every host in the chain (their certs are checked too)
#    - detect loops and too many hops
#
# Uses .NET HttpClient directly instead of Invoke-WebRequest:
#    Invoke-WebRequest -MaximumRedirection 0 failed on redirects in testing
#    ("Operation is not valid due to the current state of the object").
#    HttpClient with AllowAutoRedirect = $false hands us each 3xx reliably, and it
#    returns 4xx/5xx as normal responses (no exceptions to catch).
#    Certificate validation is switched off here with .NET's built-in "accept any"
#    validator: the certificate verdict already comes from Get-CertInfo.
# ---------------------------------------------------------------------------
function Test-Http {
    param($Result, [uri]$StartUri)

    $handler = [System.Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $handler.ServerCertificateCustomValidationCallback = [System.Net.Http.HttpClientHandler]::DangerousAcceptAnyServerCertificateValidator
    $client = [System.Net.Http.HttpClient]::new($handler)
    $client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan   # we enforce our own budget below
    $null = $client.DefaultRequestHeaders.UserAgent.TryParseAdd('SiteHealthChecker/1.0 (PowerShell)')

    $current = $StartUri
    $seen    = [System.Collections.Generic.HashSet[string]]::new()
    $sw      = [System.Diagnostics.Stopwatch]::StartNew()
    $code    = $null

    try {
        while ($true) {
            if (-not $seen.Add($current.AbsoluteUri)) {
                Add-Finding $Result CRITICAL "Redirect loop (back to $($current.AbsoluteUri))"
                return
            }

            # The 10 s budget covers the whole chain, not each hop
            $leftMs = $TimeoutSec * 1000 - $sw.ElapsedMilliseconds
            if ($leftMs -le 0) { throw [System.TimeoutException]::new() }
            $cts = [System.Threading.CancellationTokenSource]::new([int]$leftMs)

            $resp = $null
            try {
                # ResponseHeadersRead = return as soon as the headers arrive (time to first byte)
                $resp = $client.GetAsync($current, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead, $cts.Token).GetAwaiter().GetResult()
                $ttfbMs   = $sw.ElapsedMilliseconds
                $code     = [int]$resp.StatusCode
                $location = $resp.Headers.Location
                $isRedirect = $code -ge 300 -and $code -lt 400 -and $location
                Write-Step "  HTTP: $($current.AbsoluteUri) -> $code (first byte at $ttfbMs ms)$(if ($isRedirect) { ", redirect to $location" })"

                # Final page only: also download the body, for information (does not affect the status)
                if (-not $isRedirect) { Measure-Download $Result $resp }
            }
            finally {
                if ($resp) { $resp.Dispose() }
                $cts.Dispose()
            }

            $Result.Hops.Add([pscustomobject]@{ Url = $current.AbsoluteUri; Status = $code; AtMs = $ttfbMs })
            if (-not $isRedirect) { break }

            $Result.Redirects++
            if ($Result.Redirects -gt $MaxRedirects) {
                Add-Finding $Result CRITICAL "More than $MaxRedirects redirects"
                return
            }
            # Location can be relative, e.g. "/en-us/"
            $current = if ($location.IsAbsoluteUri) { $location } else { [uri]::new($current, $location) }
        }
        $sw.Stop()

        $Result.HttpStatus = $code
        $Result.ResponseMs = $ttfbMs      # time to first byte of the final page, redirects included
        $Result.FinalUrl   = $current.AbsoluteUri

        if     ($code -ge 500) { Add-Finding $Result CRITICAL "HTTP $code (server error)" -Transient }
        elseif ($code -ge 400) { Add-Finding $Result WARNING  "HTTP $code (client error)" }
        elseif ($code -ge 300) { Add-Finding $Result WARNING  "HTTP $code redirect without a Location header" }

        if ($Result.ResponseMs -gt $SlowMs) {
            $via = if ($Result.Redirects) { " incl. $($Result.Redirects) redirect(s)" } else { '' }
            Add-Finding $Result WARNING "Slow response: first byte after $($Result.ResponseMs) ms$via (limit $SlowMs ms)" -Transient
        }
    }
    catch {
        $sw.Stop()
        $isTimeout = $false
        $e = $_.Exception
        # Our budget running out shows up as TimeoutException or OperationCanceledException
        # (PowerShell may wrap it, so look through the whole exception chain)
        while ($e) {
            if ($e -is [System.TimeoutException] -or $e -is [System.OperationCanceledException]) { $isTimeout = $true }
            $e = $e.InnerException
        }
        if ($isTimeout) {
            Add-Finding $Result CRITICAL "Timeout: no complete response within $TimeoutSec s" -Transient
        } else {
            Add-Finding $Result CRITICAL "No connection ($(Get-RootMessage $_.Exception))" -Transient
        }
    }
    finally {
        $client.Dispose()
        $handler.Dispose()
    }
}

# ---------------------------------------------------------------------------
# Certificates of every HTTPS host the redirect chain passed through
# (a browser stops at the first bad cert, so all of them matter)
# ---------------------------------------------------------------------------
function Test-RedirectCerts {
    param($Result)
    $checked = @($Result.Certs | ForEach-Object { $_.Host })
    $hosts = $Result.Hops | ForEach-Object { [uri]$_.Url } |
             Where-Object { $_.Scheme -eq 'https' -and $_.Host -notin $checked } |
             Select-Object -ExpandProperty Host -Unique
    foreach ($h in $hosts) {
        $c = Get-CertInfo -HostName $h -TimeoutMs ($TimeoutSec * 1000) -Role 'Redirect'
        $Result.Certs.Add($c)
        foreach ($p in (Get-CertProblems $c)) {
            Add-Finding $Result $p.Severity "Redirect target ${h}: $($p.Message)" -Transient:$p.Transient
        }
    }
}

# ---------------------------------------------------------------------------
# http:// URL that never reached HTTPS: does the host offer HTTPS at all?
# Decision: the main finding is always a WARNING ("No HTTPS" or "not enforced");
# a broken cert on port 443 is added as a separate side WARNING, so the main finding stays clear.
# ---------------------------------------------------------------------------
function Test-HttpsProbe {
    param($Result, [string]$HostName)
    $probe = Get-CertInfo -HostName $HostName -Port 443 -TimeoutMs ($ProbeTimeoutSec * 1000) -Role 'Probe'

    if ($probe.FailedAt -eq 'connect') {
        Add-Finding $Result WARNING 'No HTTPS (port 443 not reachable)'
        return    # nothing to report, cert columns stay N/A
    }
    if ($probe.FailedAt -eq 'tls') {
        # Port 443 answers (often a CDN) but no TLS handshake for this host = no working HTTPS
        Add-Finding $Result WARNING "No HTTPS (port 443 answers but TLS handshake failed: $($probe.Error))"
        return
    }
    # Handshake worked: HTTPS exists, the site just doesn't redirect to it
    $Result.Certs.Add($probe)
    Add-Finding $Result WARNING 'HTTPS available but not enforced (site served over http://)'
    foreach ($p in (Get-CertProblems $probe)) {
        Add-Finding $Result WARNING "Side finding, HTTPS on port 443: $($p.Message)"
    }
}

# ---------------------------------------------------------------------------
# One full check of one URL. Never throws.
# ---------------------------------------------------------------------------
function Invoke-UrlCheck {
    param($Entry)
    $r = New-Result -Url $Entry.Url -Note $Entry.Note
    Write-Step "Checking $($Entry.Url)"
    try {
        $uri = $null
        if (-not [uri]::TryCreate($Entry.Url, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -notin 'http','https') {
            Add-Finding $r CRITICAL 'Not a valid http(s) URL'
            return $r
        }
        $r.Host = $uri.Host

        # 1. DNS - failure ends the check for this URL
        if (-not (Test-Dns $r)) { return $r }

        # 2+3. Connection + certificate (HTTPS URLs)
        if ($uri.Scheme -eq 'https') {
            $cert = Get-CertInfo -HostName $uri.Host -Port $uri.Port -TimeoutMs ($TimeoutSec * 1000) -Role 'Url'
            if ($cert.FailedAt -eq 'connect') {
                Add-Finding $r CRITICAL "No connection to port $($uri.Port) ($($cert.Error))" -Transient
                return $r                          # connection failure ends the check
            }
            $r.Certs.Add($cert)
            foreach ($p in (Get-CertProblems $cert)) { Add-Finding $r $p.Severity ($p.Message.Substring(0,1).ToUpper() + $p.Message.Substring(1)) -Transient:$p.Transient }
            # a bad cert does NOT stop us: the HTTP check still runs
        }

        # 4. HTTP (follows redirects, times the whole chain)
        Test-Http $r $uri

        # Certs of other HTTPS hosts the redirects went through
        if ($r.Hops.Count -gt 1) { Test-RedirectCerts $r }

        # http:// that never ended on https:// -> probe for HTTPS
        $endedOnHttps = $r.FinalUrl -and ([uri]$r.FinalUrl).Scheme -eq 'https'
        if ($uri.Scheme -eq 'http' -and -not $endedOnHttps -and $r.HttpStatus) {
            Test-HttpsProbe $r $uri.Host
        }
    }
    catch {
        # Safety net for anything unexpected: record it and move on
        Add-Finding $r CRITICAL "Unexpected error: $(Get-RootMessage $_.Exception)"
    }
    Write-Step "  Findings: $(if ($r.Findings.Count) { ($r.Findings | ForEach-Object { "$($_.Severity) $($_.Message)" }) -join '; ' } else { 'none' })"
    return $r
}

# ---------------------------------------------------------------------------
# Main loop: one failing URL must never stop the script.
# Targeted retry: a URL whose problems include a temporary type (slow, timeout,
# no connection, 5xx) is checked again after a short wait, and the LAST attempt is
# reported. Certain problems (expired cert, 404, unknown DNS name) are not retried:
# they won't fix themselves in two seconds. This avoids false alarms from one unlucky
# request, which testing showed happen (GitHub: 2857 ms once, ~300 ms seconds later).
# ---------------------------------------------------------------------------
$entries = @(Read-UrlList -Path $InputFile)
Write-Step "Read $($entries.Count) URL(s) from $InputFile"
$results = foreach ($entry in $entries) {
    $r = Invoke-UrlCheck $entry
    $attempt = 1
    while ($attempt -le $Retries -and @($r.Findings | Where-Object Transient).Count -gt 0) {
        $firstProblems = ($r.Findings | Where-Object Transient | ForEach-Object { $_.Message }) -join '; '
        Write-Step "  Temporary-type problem ($firstProblems), retrying in $RetryDelaySec s"
        Start-Sleep -Seconds $RetryDelaySec
        $attempt++
        $r = Invoke-UrlCheck $entry
        $r.Attempts = $attempt
        $r.RetryNote = if (@($r.Findings | Where-Object Transient).Count -gt 0) { 'confirmed on retry' }
                       else { "retried: attempt $($attempt - 1) had $firstProblems" }
    }
    $r
}

# ---------------------------------------------------------------------------
# Final status per URL: the worst finding wins; Reason lists every finding.
# ---------------------------------------------------------------------------
$rank = @{ OK = 0; WARNING = 1; CRITICAL = 2 }
$checkedAt = Get-Date

foreach ($r in @($results)) {
    $r.Status = 'OK'
    foreach ($f in $r.Findings) {
        if ($rank[$f.Severity] -gt $rank[$r.Status]) { $r.Status = $f.Severity }
    }
}

# The certificate shown in the table: the URL's own cert, else the first one found (redirect target or probe)
function Get-MainCert {
    param($Result)
    $c = $Result.Certs | Where-Object Role -eq 'Url' | Select-Object -First 1
    if (-not $c) { $c = $Result.Certs | Where-Object Available | Select-Object -First 1 }
    $c
}

function Get-Reason {
    param($Result)
    if ($Result.Findings.Count -eq 0) { $reason = 'All checks passed' }
    else { $reason = ($Result.Findings | ForEach-Object { $_.Message }) -join '; ' }
    if ($Result.RetryNote) { $reason += " [$($Result.RetryNote)]" }
    if ($Result.Note)      { $reason += " [$($Result.Note)]" }
    $reason
}

# One flat row per URL: used for the console table and the CSV
$rows = foreach ($r in @($results)) {
    $c = Get-MainCert $r
    $hasCert = $c -and $c.Available
    [pscustomobject][ordered]@{
        CheckedAt     = $checkedAt.ToString('yyyy-MM-dd HH:mm:ss')
        Url           = $r.Url
        IP            = if ($r.IP) { $r.IP } else { 'N/A' }
        HttpStatus    = if ($r.HttpStatus) { $r.HttpStatus } else { 'N/A' }
        ResponseMs    = if ($null -ne $r.ResponseMs) { $r.ResponseMs } else { 'N/A' }   # time to first byte
        DownloadMs    = if ($null -ne $r.DownloadMs) { $r.DownloadMs } elseif ($r.DownloadNote) { $r.DownloadNote } else { 'N/A' }
        DownloadKB    = if ($null -ne $r.DownloadBytes) { [math]::Round($r.DownloadBytes / 1KB) } else { 'N/A' }
        Redirects     = $r.Redirects
        Attempts      = $r.Attempts
        FinalUrl      = if ($r.FinalUrl) { $r.FinalUrl } else { 'N/A' }
        CertExpiry    = if ($hasCert) { $c.NotAfter.ToString('yyyy-MM-dd') } else { 'N/A' }
        DaysLeft      = if ($hasCert) { $c.DaysLeft } else { 'N/A' }
        CertIssuer    = if ($hasCert) { $c.Issuer } else { 'N/A' }
        CertTrusted   = if ($hasCert) { $c.Trusted } else { 'N/A' }
        CertNameMatch = if ($hasCert) { $c.HostnameMatch } else { 'N/A' }
        Status        = $r.Status
        Reason        = Get-Reason $r
    }
}

# ---------------------------------------------------------------------------
# Console table
# ---------------------------------------------------------------------------
# In a terminal: colours, and the table fits the window.
# Output redirected (Docker/Kubernetes logs, a file): no window width is known, so PowerShell
# would assume ~80 characters and silently DROP columns (Status, Reason). Use a fixed wide
# width instead, and no colour codes, which would show up as junk in log files.
$toTerminal = -not [Console]::IsOutputRedirected
if ($toTerminal) {
    $colour = @{ OK = $PSStyle.Foreground.Green; WARNING = $PSStyle.Foreground.Yellow; CRITICAL = $PSStyle.Foreground.Red }
    $reset  = $PSStyle.Reset
} else {
    $colour = @{ OK = ''; WARNING = ''; CRITICAL = '' }
    $reset  = ''
}
$table = $rows |
    Select-Object Url, IP,
        @{ n = 'HTTP';  e = { $_.HttpStatus } },
        @{ n = 'TTFB ms';     e = { $_.ResponseMs } },
        @{ n = 'Download ms'; e = { if ($_.DownloadMs -is [string] -and $_.DownloadMs -ne 'N/A') { 'incomplete' } else { $_.DownloadMs } } },
        CertExpiry, DaysLeft,
        @{ n = 'Status'; e = { "$($colour[$_.Status])$($_.Status)$reset" } },
        Reason |
    Format-Table -AutoSize -Wrap

if ($toTerminal) {
    # Straight to the screen: keeps the colours (Out-String would strip them) and fits the window
    $table | Out-Host
} else {
    # Logs: one long line per row, every column kept
    $table | Out-String -Width 400 | Write-Host
}

# ---------------------------------------------------------------------------
# Files: CSV (flat, one row per URL) + JSON (full detail: all certs, redirect hops, findings)
# Timestamped, so each run keeps its own record.
# ---------------------------------------------------------------------------
$counts = [ordered]@{
    Total    = @($results).Count
    OK       = @($results | Where-Object Status -eq 'OK').Count
    WARNING  = @($results | Where-Object Status -eq 'WARNING').Count
    CRITICAL = @($results | Where-Object Status -eq 'CRITICAL').Count
}
$exitCode = if ($counts.CRITICAL) { 2 } elseif ($counts.WARNING) { 1 } else { 0 }

try {
    if (-not (Test-Path -LiteralPath $OutputDir)) { New-Item -ItemType Directory -Path $OutputDir | Out-Null }
    $stamp    = $checkedAt.ToString('yyyyMMdd-HHmmss')
    $csvPath  = Join-Path $OutputDir "results-$stamp.csv"
    $jsonPath = Join-Path $OutputDir "results-$stamp.json"

    $rows | Export-Csv -LiteralPath $csvPath -Encoding utf8

    [ordered]@{
        CheckedAt = $checkedAt.ToString('o')
        InputFile = (Resolve-Path -LiteralPath $InputFile).Path
        Summary   = $counts
        ExitCode  = $exitCode
        Results   = @($results | ForEach-Object {
            [ordered]@{
                Url        = $_.Url
                Note       = $_.Note
                Status     = $_.Status
                Reason     = Get-Reason $_
                Host       = $_.Host
                IPs        = @(if ($_.IP) { $_.IP -split ',\s*' })
                HttpStatus = $_.HttpStatus
                ResponseMs = $_.ResponseMs          # time to first byte, redirects included
                DownloadMs = $_.DownloadMs          # full body of the final page, information only
                DownloadBytes = $_.DownloadBytes
                DownloadNote  = $_.DownloadNote
                FinalUrl   = $_.FinalUrl
                Redirects  = $_.Redirects
                Attempts   = $_.Attempts
                Hops       = @($_.Hops)
                Certs      = @($_.Certs | ForEach-Object {
                    [ordered]@{
                        Role = $_.Role; Host = $_.Host; Available = $_.Available; Error = $_.Error
                        Subject = $_.Subject; Issuer = $_.Issuer
                        NotAfter = if ($_.NotAfter) { $_.NotAfter.ToString('o') } else { $null }
                        DaysLeft = $_.DaysLeft; SanNames = $_.SanNames
                        Trusted = $_.Trusted; HostnameMatch = $_.HostnameMatch
                        PolicyErrors = $_.PolicyErrors; ChainStatus = $_.ChainStatus
                    }
                })
                Findings   = @($_.Findings)
            }
        })
    } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $jsonPath -Encoding utf8

    Write-Host "Results saved: $csvPath"
    Write-Host "               $jsonPath"
}
catch {
    # Failing to write the files must not hide the check results or change the exit code
    Write-Host "WARNING: could not write output files to ${OutputDir}: $(Get-RootMessage $_.Exception)" -ForegroundColor Yellow
}

# ---------------------------------------------------------------------------
# Webhook: ONE message per run when at least one URL is CRITICAL.
#   - "text": a readable summary; Slack and many chat tools display this field directly
#   - the other fields: structured data, for tools that parse JSON
# A failed webhook only prints a warning: it never hides the results or changes the exit code.
# The URL itself is never printed, because it is a secret.
# ---------------------------------------------------------------------------
function Send-CriticalAlert {
    param([string]$Url, $Critical, $Counts)

    $lines = @($Critical | ForEach-Object { "- $($_.Url): $(Get-Reason $_)" })
    $payload = [ordered]@{
        text      = "CRITICAL: $($Counts.CRITICAL) of $($Counts.Total) site(s) failed the health check on $([Environment]::MachineName) at $($checkedAt.ToString('yyyy-MM-dd HH:mm')):`n" + ($lines -join "`n")
        source    = 'Check-Sites.ps1'
        machine   = [Environment]::MachineName
        checkedAt = $checkedAt.ToString('o')
        summary   = $Counts
        critical  = @($Critical | ForEach-Object {
            [ordered]@{ url = $_.Url; reason = (Get-Reason $_); httpStatus = $_.HttpStatus; attempts = $_.Attempts }
        })
    }

    try {
        Write-Step "Webhook: sending alert for $($Counts.CRITICAL) CRITICAL URL(s)"
        $null = Invoke-RestMethod -Uri $Url -Method Post -Body ($payload | ConvertTo-Json -Depth 5) `
                    -ContentType 'application/json; charset=utf-8' -TimeoutSec 10
        Write-Host "Webhook alert sent ($($Counts.CRITICAL) CRITICAL)."
    }
    catch {
        Write-Host "WARNING: webhook alert failed: $(Get-RootMessage $_.Exception)" -ForegroundColor Yellow
    }
}

if ($counts.CRITICAL -gt 0) {
    if ($WebhookUrl) {
        Send-CriticalAlert -Url $WebhookUrl -Critical @($results | Where-Object Status -eq 'CRITICAL') -Counts $counts
    } else {
        Write-Step 'Webhook: no URL configured (-WebhookUrl or WEBHOOK_URL), no alert sent'
    }
}

Write-Host ("{0} URL(s) checked: {1} OK, {2} WARNING, {3} CRITICAL. Exit code {4}." -f `
    $counts.Total, $counts.OK, $counts.WARNING, $counts.CRITICAL, $exitCode)

exit $exitCode
