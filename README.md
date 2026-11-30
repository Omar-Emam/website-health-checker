# Website Health & SSL Certificate Checker

A PowerShell script that checks a list of websites for DNS, connectivity, TLS certificate and HTTP problems. It prints a colour-coded table, saves the results as CSV and JSON, and returns an exit code that a scheduler or monitoring system can act on.

## Sample output

Final run against the test list from the brief, 30 Nov 2026 01:29 (exit code 2):

![Console output of Check-Sites.ps1](screenshots/console-output.png)

The same run as files: [CSV](output/sample-results.csv) · [JSON](output/sample-results.json)

## Requirements

- **PowerShell 7.2 or later** (Windows, Linux or macOS). It will not run in Windows PowerShell 5.1: it relies on modern .NET (PowerShell 7) and on `$PSStyle` for the coloured output, which arrived in 7.2. The script checks this itself (`#Requires -Version 7.2`).
  Install on Windows: `winget install --id Microsoft.PowerShell --source winget`, then open `pwsh`.
- Outbound internet access on ports 80 and 443, plus DNS.
- No modules, no external tools (no openssl, no curl), no cloud account.

## How to run

```powershell
# Windows only: files downloaded from the internet are blocked by the default execution policy.
# Unblock them once (or use: Get-ChildItem *.ps1 | Unblock-File)
Unblock-File .\Check-Sites.ps1

# Default: reads urls.txt next to the script, writes to .\output
.\Check-Sites.ps1

# Custom input and output
.\Check-Sites.ps1 -InputFile .\my-sites.txt -OutputDir C:\reports

# Exit code of the last run
$LASTEXITCODE

# Step-by-step progress with timestamps (DNS, TLS, each HTTP hop, retries), for troubleshooting
.\Check-Sites.ps1 -Verbose
```

### Parameters

| Parameter | Default | Meaning |
| --- | --- | --- |
| `-InputFile` | `urls.txt` next to the script | One URL per line |
| `-OutputDir` | `output` next to the script | Where the CSV and JSON are written |
| `-TimeoutSec` | 10 | Limit for DNS, connection, TLS, and the whole HTTP check including redirects |
| `-ProbeTimeoutSec` | 5 | Limit for the HTTPS probe on `http://` URLs |
| `-SlowMs` | 2000 | Time to first byte (including redirects) above this = WARNING |
| `-CertWarnDays` | 30 | This many days or fewer before expiry = WARNING |
| `-MaxRedirects` | 10 | More redirects than this = CRITICAL |
| `-Retries` | 1 | Re-check a URL this many times if it had a temporary-type problem (0 = no retry) |
| `-RetryDelaySec` | 2 | Wait before a re-check |
| `-WebhookUrl` | `$env:WEBHOOK_URL` | Where to send an alert when any URL is CRITICAL; empty = no alert (see [Webhook alerts](#webhook-alerts)) |

### Input file

- One URL per line. Blank lines and lines starting with `#` are ignored.
- A line without a scheme (e.g. `github.com`) is checked twice, as `https://github.com` and `http://github.com`, with a note in the Reason column.
- A line that is not a valid `http`/`https` URL is reported as CRITICAL "Not a valid http(s) URL" rather than skipped, so a typo cannot silently stop a site from being monitored.

## Output

**Console table:** Url, IP, HTTP status, time to first byte (ms), full download time (ms, information only; `incomplete` if the page did not finish downloading within 10 s), certificate expiry, days left, Status (green / yellow / red) and Reason. Certificate columns show `N/A` when there is no HTTPS (an empty cell would look like a broken check).

**Files** (timestamped, so every run keeps its own record):
- `results-<yyyyMMdd-HHmmss>.csv`: one flat row per URL, including issuer, trusted and hostname-match columns. `ResponseMs` is time to first byte; `DownloadMs` and `DownloadKB` describe the full download of the final page.
- `results-<yyyyMMdd-HHmmss>.json`: full detail: run summary, all IP addresses, every certificate seen (the URL's own, redirect targets, HTTPS probe), each redirect hop with its status and timing, and every finding.

If the files cannot be written, the script warns but still shows the table and returns the correct exit code.

**Exit codes:**

| Code | Meaning |
| --- | --- |
| 0 | All URLs OK |
| 1 | Worst result is WARNING |
| 2 | At least one CRITICAL |
| 3 | Input file missing or empty (the checker could not do its job) |

Code 3 is not in the brief. I added it, following the Nagios "UNKNOWN" convention, so that a scheduler can tell "the checker is broken" apart from "a site is broken".

## Webhook alerts

When at least one URL is CRITICAL, the checker sends **one** JSON message per run to a webhook (Slack, Teams, a monitoring tool, or [webhook.site](https://webhook.site) for testing).

```powershell
# Option 1: parameter
.\Check-Sites.ps1 -WebhookUrl "https://webhook.site/<your-id>"

# Option 2: environment variable (how Docker and Kubernetes pass it in)
$env:WEBHOOK_URL = "https://webhook.site/<your-id>"
.\Check-Sites.ps1
```

Payload (shortened):

```json
{
  "text": "CRITICAL: 5 of 10 site(s) failed the health check on OMAR-EMAM at 2026-11-30 02:21:\n- https://expired.badssl.com: Certificate expired on 2015-04-13 ...",
  "source": "Check-Sites.ps1",
  "machine": "OMAR-EMAM",
  "checkedAt": "2026-11-30T02:21:13+02:00",
  "summary": { "Total": 10, "OK": 2, "WARNING": 3, "CRITICAL": 5 },
  "critical": [ { "url": "https://expired.badssl.com", "reason": "...", "httpStatus": null, "attempts": 2 } ]
}
```

| Decision | Choice | Reason |
| --- | --- | --- |
| When | Only if a URL is CRITICAL, as the brief asks | WARNINGs are for the daily review, not for waking someone up |
| How many messages | **One per run**, listing every CRITICAL URL | Five CRITICALs as five messages is noise |
| Format | A readable `text` field plus structured fields | `text` is what Slack incoming webhooks display; the rest is for tools that parse JSON |
| Where the URL comes from | `-WebhookUrl`, defaulting to the `WEBHOOK_URL` environment variable; never in the code | A webhook URL is a secret: anyone who has it can post into the channel. It is also never printed, not even with `-Verbose` |
| If sending fails | Yellow warning; results, files and exit code unchanged; 10 s timeout | A broken alert channel must not hide the results or hang the run |

Tested on 30 Nov 2026: alerts arrived with both the parameter and the environment variable; a run with no CRITICAL sent nothing; an unreachable webhook (`https://webhook.invalid/...`) printed `WARNING: webhook alert failed: No such host is known.` and the exit code stayed 2.

![Alert received on webhook.site](screenshots/webhook.png)

## Running in Docker

The checker also runs as a Linux container. The image is plain Ubuntu 24.04 plus PowerShell, installed from Microsoft's package repository as documented in [Install PowerShell 7 on Ubuntu](https://learn.microsoft.com/powershell/scripting/install/install-ubuntu).

```powershell
docker build -t site-checker .

docker run --rm site-checker                                   # built-in urls.txt
docker run --rm -t site-checker                                # -t = terminal: colours, fits the window
docker run --rm site-checker -Verbose                          # arguments after the image name go to the script
docker run --rm -v "${PWD}/urls.txt:/app/urls.txt:ro" site-checker               # your own list, no rebuild
docker run --rm -v "${PWD}/output:/app/output" site-checker                      # keep the CSV/JSON on the host
docker run --rm -e WEBHOOK_URL="https://webhook.site/<your-id>" site-checker     # alert on CRITICAL
```

The container's exit code is the script's exit code (0 / 1 / 2 / 3), so a scheduler can act on it.

| Decision | Choice | Reason |
| --- | --- | --- |
| Base image | `ubuntu:24.04` + PowerShell from Microsoft's apt repository | Microsoft is deprecating its `mcr.microsoft.com/powershell` images (last published Feb 2025) and now points to the .NET SDK images, which it describes as for development and testing and which include the whole SDK. The slim image is a third of the size (table below) |
| Download the repository file | `ADD <url>` instead of installing `wget` | One package less in the image |
| Install and clean up in one `RUN` | `apt-get` … `&& rm -rf /var/lib/apt/lists/*` | Files deleted in a later layer would still be stored in the earlier one |
| Layer order | PowerShell installed **before** `COPY Check-Sites.ps1` | The script changes often; rebuilding after a script change reuses the cached PowerShell layers and takes seconds |
| User | Runs as the image's built-in non-root user `ubuntu` | Least privilege |
| Telemetry | `POWERSHELL_TELEMETRY_OPTOUT=1` | No usage data sent from an unattended container |
| Start command | `ENTRYPOINT ["pwsh", "-NoLogo", "-NoProfile", "-File", "/app/Check-Sites.ps1"]` | No banner in logs; no profile scripts (predictable and safe); arguments and exit code pass through |
| Configuration | URL list mounted with `-v`, webhook URL with `-e` | The image holds the program; lists and secrets come from outside, so changing them needs no rebuild and secrets never end up in the image |
| `.dockerignore` | Only the script and `urls.txt` go into the build context | Faster builds; no screenshots, outputs or `.git` in the image |
| Output in logs | Without a terminal, the table is formatted at a fixed width of 400 characters and without colour codes | Otherwise PowerShell assumes about 80 characters and silently drops columns (Status, Reason) |

Measured image sizes (30 Nov 2026):

| Image | Disk usage | Content (download) size |
| --- | --- | --- |
| `mcr.microsoft.com/dotnet/sdk:10.0` | 1.3 GB | 357 MB |
| `mcr.microsoft.com/powershell:lts-ubuntu-22.04` (deprecated) | 467 MB | 128 MB |
| **`site-checker`** | **443 MB** | **126 MB** |

![docker images](screenshots/docker-images.png)

Observed in the container: the same checks give Linux wording for the same problems, e.g. "Name or service not known" instead of Windows' "No such host is known" for `nonexistent.invalid`, which on Linux was answered immediately instead of timing out. The checker reacts to the type of failure, not to the wording.

![Checker running in Docker](screenshots/docker-run.png)

## How it works

Each URL goes through four layers in order. A failure at a lower layer makes the higher ones impossible, so the check stops there. A bad certificate does not stop it: the server is still reachable, and knowing the HTTP status tells the engineer whether only the certificate is broken or the site too.

1. **DNS:** `[System.Net.Dns]::GetHostAddresses()` resolves the hostname. It is part of .NET, so it works on every OS (`Resolve-DnsName` is Windows-only). Failure: CRITICAL, check stops.
2. **TCP connection** to port 443 (HTTPS URLs). Failure or timeout: CRITICAL, check stops.
3. **TLS certificate:** `TcpClient` + `SslStream` perform the TLS handshake with a custom validation callback. The callback records any validation errors (expired, untrusted chain, hostname mismatch) and accepts the certificate anyway, so its details can still be read. `Invoke-WebRequest` cannot do this: it aborts on an invalid certificate and never exposes it. PowerShell has no built-in cmdlet that returns a remote server's certificate.
4. **HTTP:** .NET `HttpClient` with automatic redirects switched off, so redirects are followed one hop at a time. That allows timing the whole chain, checking the certificate of every host in it, and detecting loops. 4xx/5xx come back as normal responses. Response time is measured to the first byte (response headers) of the final page, including redirect hops; the final page is then downloaded and that time is recorded separately, for information. Certificate validation is off for this step because the verdict already comes from step 3.
   I first used `Invoke-WebRequest -MaximumRedirection 0 -SkipHttpErrorCheck`, but in testing it failed on every redirect ("Operation is not valid due to the current state of the object"), so redirect handling moved to `HttpClient`.

Every check adds **findings** (severity + message) to the URL's result. The final **status is the worst finding**, and **Reason lists all of them**, so one row can show, for example, "Certificate expires in 29 days; Certificate does not match hostname".

Each URL is wrapped in its own `try/catch`: one failing URL never stops the run.

## Status rules

| Status | When |
| --- | --- |
| CRITICAL | DNS does not resolve; no connection or timeout; HTTP 5xx; certificate expired, untrusted or not matching the hostname (on the URL or on any HTTPS host in its redirect chain); redirect loop or more than 10 redirects; invalid URL |
| WARNING | Certificate expires in 30 days or fewer; response time (time to first byte, including redirects) above 2 s; HTTP 4xx; no HTTPS; HTTPS available but not enforced |
| OK | None of the above |

## Design decisions and assumptions

The brief leaves some cases open. These are the choices I made:

| Case | Decision | Reason |
| --- | --- | --- |
| Redirect to another host | The certificate of **every** HTTPS host in the redirect chain is checked; any bad one is CRITICAL | A browser stops at the first invalid certificate, so a healthy final host does not help if an earlier one is broken |
| What "response time" measures | **Time to first byte**: from the first request until the final page's response headers arrive, **including all redirect hops**. The 10 s timeout covers the same span. The **full download** of the final page is also timed and shown (`DownloadMs`, `DownloadKB`) for information, but it never changes the status | Measured, not guessed (see below): GitHub always started answering within 1.2 s, but downloading its 537 KB homepage over my connection took 0.5 s to 10 s. Timing the download measured my network, not the site, and produced false WARNING and timeout results. Trade-off: a site that answers fast but sends a huge, slow page is not flagged |
| `http://` URL | If it redirects to HTTPS, the final result counts. If not, port 443 is probed (5 s): handshake fails or port closed = WARNING "No HTTPS"; handshake works = WARNING "HTTPS available but not enforced" | Separates "no HTTPS at all" from "HTTPS exists but is not used" |
| Probe finds HTTPS with a bad certificate | Main finding stays WARNING ("not enforced"); the certificate problem is added as a separate side WARNING | The monitored URL works over HTTP; the broken HTTPS is real but secondary |
| Expiry boundary | 30 days or fewer = WARNING (`-le 30`) | Matches "expires within 30 days" |
| Expired certificate | Reported as "expired" only, not also as "untrusted" (an expired cert also breaks the chain) | Avoids saying the same thing twice |
| Multiple IP addresses | All shown, IPv4 first, comma-separated | Load-balanced and CDN sites return several |
| Several problems on one URL | Worst status wins, all listed in Reason | The operator sees everything in one row |
| HTTP 3xx without a `Location` header | WARNING | A redirect with nowhere to go is a misconfiguration, but the server answered |
| Retries | A URL with a **temporary-type** problem (slow response, timeout, no connection, failed TLS handshake, HTTP 5xx) is checked once more after 2 s, and the last attempt is reported. Reason shows `[retried: attempt 1 had …]` if the retry was fine, or `[confirmed on retry]`. A DNS **timeout** is retried too (the DNS server may answer next time), but "No such host is known" is not. Certain problems (expired, untrusted or mismatched certificate, unknown DNS name, 4xx, invalid URL) are **not** retried | Testing showed single unlucky requests (GitHub: 2857 ms, then about 300 ms seconds later). One retry removes most false alarms without hiding real outages; retrying certain problems would only delay the report. Trade-off: each run takes a few seconds longer when sites are slow or failing |

## Results observed (29–30 Nov 2026)

Run from a home network in Egypt. Public test sites can change, so these are what I saw, not guarantees.

| URL | Result | Notes |
| --- | --- | --- |
| www.microsoft.com | OK | Answered without redirecting from this network; first byte 200 ms in the final run. With the earlier full-download timing it flipped between OK and WARNING in runs a few minutes apart (256 ms, then 2465 ms) |
| github.com | OK | |
| expired.badssl.com | CRITICAL | Certificate expired 2015-04-13, yet HTTP still returned 200: the site works, only the certificate is broken. In the final run its first byte was also slow (4684 ms, confirmed on retry); in another run the first connection attempt timed out and the retry succeeded |
| wrong.host.badssl.com | CRITICAL | Hostname mismatch, plus a real WARNING: badssl's own certificate expires 2026-12-28 (28 days at the final run) |
| self-signed.badssl.com | CRITICAL | UntrustedRoot |
| nonexistent.invalid | CRITICAL | `.invalid` is reserved and never resolves. On 29 Nov the resolver answered "No such host is known" immediately; on 30 Nov, on a different network, the DNS lookup timed out after 10 s on both attempts (timeouts are retried). Same status, different failure mode |
| httpbin.org/status/503 | CRITICAL | HTTP 503 |
| httpbin.org/status/404 | WARNING | HTTP 404 |
| httpbin.org/delay/5 | WARNING | About 5.6 s, under the 10 s timeout |
| httpforever.com | WARNING | Behind Cloudflare: port 443 answers but the TLS handshake fails for this hostname, so no working HTTPS |

Final run (30 Nov 01:29): 2 OK, 3 WARNING, 5 CRITICAL, exit code 2. status/503, delay/5, the slow expired.badssl.com and the DNS timeout were retried and confirmed; 404 and the certificate problems were reported without a retry. The small test pages download in 0–1 ms, so their `Download ms` is close to 0; GitHub's 525 KB homepage took about 500 ms.

## Testing

Tested on Windows with PowerShell 7, 29–30 Nov 2026.

| Exit code | Test | Result |
| --- | --- | --- |
| 0 | Input with only `https://github.com` | 0 |
| 1 | Input with only `https://httpbin.org/status/404` | 1 |
| 2 | The full test list | 2 |
| 3 | `-InputFile` pointing to a missing file | 3, with a clear message |

### Retry, seen with `-Verbose`

With a deliberately strict limit (`-SlowMs 150`), GitHub's first attempt was "slow" (163 ms), the checker waited 2 s and checked again (178 ms), and reported WARNING `[confirmed on retry]`. The verbose output shows each step with timestamps:

![Retry with -Verbose](screenshots/retry-verbose.png)

```powershell
.\Check-Sites.ps1 -InputFile .\retry-test.txt -SlowMs 150 -Verbose
```

### Edge-case tests

`edge-cases.txt` exercises the design decisions in one run (final run 30 Nov 2026 01:29: 4 OK, 1 WARNING, 2 CRITICAL, exit code 2):

![Edge-case run](screenshots/edge-cases.png)

| Input line | Result | Shows |
| --- | --- | --- |
| comment and blank line | no rows | Ignored as designed |
| `github.com` | two rows, `https://` and `http://`, both with the no-scheme note | No-scheme lines are checked both ways |
| (`http://github.com` row) | OK, 301 → 200, its certificate listed with role `Redirect` | http → https redirect followed; the HTTPS host's certificate checked |
| `https://www.github.com` | OK, 1 redirect, **two** certificates in the JSON: `Url` (www.github.com) and `Redirect` (github.com) | Every host in a redirect chain is checked |
| `https://httpbin.org/redirect/3` | OK, 3 redirects, each hop with its timing in the JSON | Hop-by-hop following, relative `Location` headers resolved |
| `https://httpbin.org/redirect/12` | CRITICAL "More than 10 redirects" | Redirect limit |
| `https://httpbin.org/redirect-to?url=https://expired.badssl.com/` | WARNING HTTP 403 | httpbin refuses redirects to outside sites, so this cannot test a bad certificate on a redirect target; reported as an honest 4xx |
| `ftp://example.com` | CRITICAL "Not a valid http(s) URL" | Invalid lines are reported, not skipped |

In the final run all three GitHub rows were fast (first byte 174–372 ms). In an earlier run on 29 Nov, `https://github.com` had a first byte after 2857 ms (WARNING) and its download did not finish within 10 s (`incomplete`), while `http://github.com` and `https://www.github.com`, checked seconds later, answered in 303 ms and 1530 ms (before the retry was added). Earlier runs, with full-download timing, showed the same pattern (6873 ms, and once a timeout). That led to the measurement below. Switching to time to first byte reduced false alarms but cannot remove them completely: GitHub's connection from this network is sometimes slow from the very first byte.

Full output: [edge-cases-results.json](output/edge-cases-results.json) · [edge-cases-results.csv](output/edge-cases-results.csv)

### Why response time is time to first byte

GitHub was slow or timed out in some runs but fine in others. To find out why, I timed 17 requests to `https://github.com` with `curl.exe` (built into Windows), with curl's own User-Agent and with the checker's User-Agent:

```powershell
curl.exe -o NUL -s -w "first byte %{time_starttransfer}s  total %{time_total}s\n" https://github.com
curl.exe -o NUL -s -A "SiteHealthChecker/1.0 (PowerShell)" -w "first byte %{time_starttransfer}s  total %{time_total}s\n" https://github.com
```

| | First byte | Full download (537 KB) |
| --- | --- | --- |
| Typical | about 0.2 s | about 0.55 s |
| Worst | 1.17 s | 10.03 s |
| Over the 2 s limit | 0 of 17 | 3 of 17 |

- Both User-Agents behaved the same, so GitHub does not treat the checker differently.
- The server always started answering quickly; the variation was in downloading the page over my network.

So the status rules use time to first byte: it reflects whether the server is responding, and it does not raise false alarms because of the monitoring host's bandwidth. The full download time is still measured and reported next to it, so a slow page is visible to whoever reads the results, without triggering an alert.

## Known limitations

- **Only the client-facing certificate is visible.** If a load balancer or CDN terminates TLS, a backend certificate can expire unseen; the site then returns 502/503 while the public certificate looks valid.
- **Results depend on where the checker runs:** CDN routing, local DNS cache and the `hosts` file (the resolver uses the operating system, like a browser), proxies and firewalls.
- **At most two samples per run.** One retry removes most false alarms, but a site whose connection is slow on both attempts is still reported. There is no history across runs, so "alert only after N bad runs in a row" is not possible yet.
- **Sequential checks.** URLs are checked one after another; a long list with many timeouts takes longer.
- **No HTTP authentication, custom headers or proxy settings.**
- **Docker image versions are not pinned.** `ubuntu:24.04` and the `powershell` package resolve to the newest versions at build time, so two builds can differ slightly, and a built image never updates itself. In production I would pin versions and rebuild regularly from a pipeline.
- **badssl.com was unreliable during testing**: its three test sites share one server, which repeatedly dropped connections ("unexpected EOF", connect timeouts) while other sites were fine, possibly rate limiting of repeated connections. The checker reported these as failed handshakes or no connection, and retried them.
- **Not checked:** certificate revocation (OCSP/CRL), TLS protocol versions or cipher strength, page content.

## Possible improvements

- Keep state between runs and alert only after several bad runs in a row.
- Check URLs in parallel (`ForEach-Object -Parallel`).
- Keep history and show trends, e.g. response time over time.
- Optional part of the brief: Kubernetes CronJob.

## Files

| File | Purpose |
| --- | --- |
| `Check-Sites.ps1` | The checker |
| `urls.txt` | Test URL list from the brief |
| `RUNBOOK.md` | What the on-call engineer does when a CRITICAL alert fires |
| `edge-cases.txt` | Input for the edge-case tests |
| `output/sample-results.csv`, `output/sample-results.json` | Files from the main run (sample output) |
| `output/edge-cases-results.csv`, `output/edge-cases-results.json` | Files from the edge-case run |
| `screenshots/console-output.png` | Console output of the main run |
| `screenshots/edge-cases.png` | Console output of the edge-case run |
| `screenshots/exit-codes.png` | The exit code tests (0, 1, 3) |
| `screenshots/retry-verbose.png` | A retry, shown step by step with `-Verbose` |
| `screenshots/webhook.png` | A CRITICAL alert received on webhook.site |
| `screenshots/docker-images.png` | Image sizes compared |
| `screenshots/docker-run.png` | The checker running in a container |
| `Dockerfile`, `.dockerignore` | Container image |
