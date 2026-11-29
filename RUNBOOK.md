# Runbook: Website checker reports CRITICAL

**Use when:** the site checker reports CRITICAL for a customer website.
**Goal:** confirm the problem, find the layer that failed, fix what is safe, escalate the rest, and leave a clear record.
**Contacts:** team names below are roles; map them to the current on-call rota.

## 1. Confirm (5 minutes)

A single result can be a blip. Do not act or escalate on one data point.

1. Re-run the check for that URL only:
   ```powershell
   "https://shop.example.com" | Set-Content .\one.txt
   .\Check-Sites.ps1 -InputFile .\one.txt
   ```
2. Open the URL in a browser, preferably in a private window.
3. Test from **another network** (e.g. phone on mobile data) to rule out a problem with the monitoring machine or your own network.
4. Check whether **other customers' sites** are also failing. If many fail at once, suspect the monitoring host, your network or a shared provider (CDN, cloud region), not the customer.

**Still failing after the re-run?** Continue. **Recovered?** Record it in the ticket as a transient failure and keep watching for 30 minutes.

## 2. Find which check failed

Read the **Reason** column, or `Findings` in the JSON file. Then work through the layers in order. A lower layer failing explains everything above it.

| Reason says | Layer | Confirm with |
| --- | --- | --- |
| DNS does not resolve | DNS | `nslookup <host>` and `nslookup <host> 8.8.8.8` (different results = local DNS/cache problem) |
| No connection / Timeout | Network | `Test-NetConnection <host> -Port 443` |
| Certificate expired / not trusted / does not match | TLS | Browser padlock, or `curl.exe -v https://<host>` |
| HTTP 5xx | Application or backend | `curl.exe -v https://<host>`: look at the `Server` header and the error page |
| Redirect target <host>: … | TLS on another host | Same certificate checks on the host named in the Reason |

**For 5xx, edge or backend?** A branded CDN error page (Cloudflare, Azure Front Door, "bad gateway") or headers like `CF-Ray` / `X-Azure-Ref` mean the CDN is working but cannot reach the customer's server. The application's own error page or `Server: IIS` / `nginx` means the request reached the server and the application failed. This decides who you escalate to.

## 3. What you can safely do yourself

- Re-run checks, gather evidence, take screenshots.
- Check the status pages of the CDN, hosting provider or cloud platform for an ongoing incident.
- Flush your own DNS cache (`ipconfig /flushdns`) and re-test.
- Follow any customer-specific restart procedure **only if** it is documented for this customer and you are authorised to use it.

**Do not:** change DNS records, renew, replace or install certificates, change load balancer or firewall settings, or restart production systems without a documented procedure. These are owner decisions and can make the outage worse.

## 4. Escalate

| Situation | Escalate to | When |
| --- | --- | --- |
| Site down (DNS, no connection, 5xx) confirmed from two networks | **Cloud Operations L2 on-call** | Immediately |
| Certificate expired, untrusted or mismatched | Whoever terminates TLS: **Platform & Network team** (our CDN / load balancer / hosting) or the **customer's IT contact** (customer-managed domain or certificate) | Immediately (visitors see a browser security error) |
| DNS does not resolve | **Customer's IT contact** if they own the domain, otherwise **Platform & Network team** | Immediately |
| Provider status page shows an incident | **Cloud Operations L2 on-call**, with the provider incident link | Immediately, to coordinate |
| No response from L2 within 15 minutes | **Duty Manager** | After 15 minutes |
| Many customers failing at once | **Cloud Operations L2 on-call** + **Duty Manager** (likely a major incident) | Immediately |

Team names are generic roles; map them to the real on-call rota. The customer's IT contact is in the customer record.

When you escalate, include: URL, Reason text, time first seen, what you checked in steps 1–2, and the results.

## 5. Tell the customer

Contact the customer only according to their agreement (SLA) and through the agreed channel. Keep it factual, never guess the cause.

> **Subject:** [Investigating] <site> unavailable since <HH:MM> (UTC+2)
>
> We detected that <site> <is not reachable / shows a certificate error to visitors> since <HH:MM>. We confirmed it from more than one location and our team is investigating. Next update by <HH:MM>.

Send updates at the promised time even if nothing has changed, and a final message when it is resolved.

## 6. Record in the ticket

- [ ] URL, customer, and the Status and Reason from the checker
- [ ] Time first detected, and time confirmed
- [ ] Commands run and their results (paste outputs, attach the JSON file)
- [ ] Actions taken, with times
- [ ] Who was escalated to, when, and their response
- [ ] Customer communications sent, with times
- [ ] Resolution time and cause, once known
- [ ] Follow-up if needed (e.g. "set up certificate auto-renewal")
