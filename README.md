# Invoke-EmailSecurityAssessment.ps1

One read-only PowerShell script that checks an organisation's email security from **outside** (public DNS and mail transport) and from **inside** (Microsoft 365 Exchange Online / Defender for Office 365) and maps the results to **NZISM v4.0 (December 2026) chapter 15.2 (Email Infrastructure)** MUST and SHOULD controls, plus the NZISM v4.0 chapter 17 cryptography controls for TLS versions and key sizes. You run one command and get one PDF.

Outputs, written to `-OutputDir`:

| File | Contents |
|---|---|
| `Email_Security_Assessment.pdf` | The full A4 report, rendered automatically |
| `Email_Security_Assessment.html` | The same report as HTML (also the source for the PDF) |
| `Email_Security_Findings.csv` | Every finding: ID, source, area, check, object, status, NZISM control, level, priority, evidence, remediation, fix |
| `Email_Security_Raw.json` | Raw DNS results per domain, tenant configuration (selected properties), NZISM matrix, roadmap, findings |

## Requirements

- Windows PowerShell 5.1, or PowerShell 7+ on Windows, Linux or macOS. Python is not needed.
- Outbound HTTPS to `cloudflare-dns.com` (with `dns.google` as the fallback). DNS is queried over HTTPS, so locked-down DNS does not matter.
- Optional: outbound TCP 25 for the live STARTTLS test. If port 25 is blocked, the result is recorded as INFO, not as a failure.
- Internal audit only: the `ExchangeOnlineManagement` module (`Install-Module ExchangeOnlineManagement -Scope CurrentUser`) and a read-only role. Least privilege is **Global Reader**, or **Security Reader** plus **View-Only Organization Management** / **View-Only Recipients**.
- PDF: Microsoft Edge (already on Windows 10/11), Google Chrome or Chromium, WeasyPrint, or wkhtmltopdf. The script finds the first one available.

## Quick start

```powershell
# Full assessment: sign in to Microsoft 365, find every accepted domain, scan them externally,
# audit the tenant, write one PDF
.Invoke-EmailSecurityAssessment.ps1

# Name the organisation and choose the domains yourself (still runs the internal audit)
.Invoke-EmailSecurityAssessment.ps1 -Domains example.govt.nz,example.nz -TenantLabel "Example Organisation"

# Tenant domains plus parked or website-only domains that are not in Microsoft 365
.Invoke-EmailSecurityAssessment.ps1 -AdditionalDomains parked-example.co.nz

# External checks only, no Microsoft 365 sign-in
.Invoke-EmailSecurityAssessment.ps1 -Domains example.govt.nz -ExternalOnly

# Linux or macOS, device-code sign-in, disconnect when finished
pwsh ./Invoke-EmailSecurityAssessment.ps1 -UseDeviceAuthentication -DisconnectOnExit
```

If the script is blocked on Windows, run `Unblock-File .\Invoke-EmailSecurityAssessment.ps1` or start PowerShell with `-ExecutionPolicy Bypass` for that session.

## Parameters

| Parameter | Purpose |
|---|---|
| `-Domains` | Domains to scan externally. If you leave it out, the tenant's accepted domains are used (onmicrosoft.com domains are skipped). |
| `-AdditionalDomains` | Extra domains to scan alongside the discovered or named ones. |
| `-TenantLabel` | Organisation name for the cover and page headers. Defaults to the tenant display name, then the default domain, then the first domain. |
| `-OutputDir` | Output folder. Default: `.\Email-Security-Assessment_<timestamp>`. |
| `-ExternalOnly` / `-InternalOnly` | Run only one side. |
| `-SkipStartTls` | Skip the TCP 25 STARTTLS probe. |
| `-SkipPdf` | Write HTML, CSV and JSON, but no PDF. |
| `-PdfRenderer` | `Auto` (default), `Edge`, `Chrome`, `WeasyPrint` or `Wkhtmltopdf`. |
| `-PdfTimeoutSec` | How long a headless browser gets before it is stopped and the next renderer is tried. Default 60. |
| `-UserPrincipalName`, `-UseDeviceAuthentication`, `-SkipConnect`, `-DisconnectOnExit` | Exchange Online connection options. `-SkipConnect` reuses a session you already opened. |
| `-IncludeMailboxProtocolScan` | Also check each mailbox for SMTP AUTH, POP, IMAP and ActiveSync overrides. |
| `-MailboxProtocolScanLimit` | Maximum mailboxes for that scan. Default 5000; 0 means no limit. |
| `-DkimSelectors` | Extra DKIM selectors to probe on top of the built-in list of about 45. |
| `-ReportDate` | Date printed on the report. |

If the internal sign-in fails (for example, the module is missing) and domains were given, the script continues with external checks only. The report says clearly that the internal audit did not run. With `-InternalOnly`, or with no domains, it stops with the error instead.

## What it checks

**External (pure PowerShell / .NET):**
- Registration: NXDOMAIN or undelegated domains are reported as not registered, with a note about defensive registration.
- NS, plus DNSSEC (DS, DNSKEY and the resolver's AD flag).
- MX, priorities, null MX (RFC 7505), and the mail provider (Microsoft 365, Google Workspace, Mimecast, Proofpoint, Barracuda and others).
- SPF:
  - multiple records, and malformed records (for example a domain name pasted in front of `v=spf1`)
  - a recursive RFC 7208 lookup count across include, redirect, a, mx, ptr and exists, against the limit of 10
  - the all-qualifier
  - broad shared-platform includes (amazonses.com, mailgun.org, sendgrid.net and similar), shared hosting IPs found by PTR lookup, and wide IP ranges
- DMARC: p, sp, pct, adkim, aspf, rua and ruf. Report addresses in another domain are checked for authorisation (RFC 7489 section 7.1). If the domain has no record, the organisational domain's record is used.
- DKIM:
  - probes the built-in selector list and follows CNAME chains
  - parses the DER public key to get the exact size: RSA 1024, 2048 and so on, or Ed25519
  - flags revoked keys, and CNAMEs whose target has no key
  - checks RSA key length against NZISM v4.0 17.2.12.C.06: below 2048 is a WARN; 2048 or more is a PASS, and the evidence notes that 3072 is recommended. Ed25519 keys are checked against 17.2.12.C.05
- MTA-STS: the TXT record, then the policy fetched with **redirects disabled**. A 301 or 302 is a FAIL, because RFC 8461 section 3.3 forbids following redirects. Mode, mx patterns (checked against the real MX hosts) and max_age are also checked.
- TLS-RPT, BIMI, CAA, and DANE/TLSA on the primary MX.
- Live SMTP STARTTLS on the primary MX: banner, EHLO, STARTTLS, then the TLS version, cipher, and the certificate (including its public key type and size). It times out after 4 seconds.
- NZISM v4.0 chapter 17 checks on the negotiated TLS: TLS 1.3 is preferred (17.4.12.C.03, SHOULD). TLS 1.2 is a WARN because it may be used only to the end of 2031 (17.4.12.C.05). TLS 1.0/1.1 (17.4.12.C.02) and SSL (17.4.12.C.01) are FAIL. For TLS 1.2, Perfect Forward Secrecy is checked from the cipher (17.4.12.C.04). The MX certificate key is checked against 17.2.12.C.06 (RSA 2048/3072/4096, 3072 recommended) or 17.2.12.C.04 (ECDSA).
- Non-sending domain lockdown: null MX, `v=spf1 -all` and DMARC `p=reject`.

**Internal (only `Get-*` cmdlets), 12 areas:**
- tenant and accepted domains
- DKIM signing
- outbound spam and automatic external forwarding
- inbound anti-spam and allow lists
- anti-phishing (DMARC handling, spoof and impersonation protection)
- anti-malware
- Defender for Office 365 (Safe Attachments, Safe Links, presets). Shown as NOT LICENSED when the feature isn't available.
- transport rules
- connectors and TLS
- authentication, legacy protocols, SMTP AUTH and Direct Send
- external sender tagging, Tenant Allow/Block List and quarantine
- audit logging

**Cross-correlation (when both sides run):**
- accepted domains that are missing SPF, DKIM or DMARC in public DNS
- DKIM key sizes that differ between `Get-DkimSigningConfig` and DNS
- DKIM signing turned on in the tenant without published selectors, and the reverse
- external DMARC enforcement undermined inside the tenant: `HonorDmarcPolicy` turned off, or the organisation's own domains (or other domains) in `AllowedSenderDomains`
- SPF that doesn't include Exchange Online
- a third-party MX without an inbound connector

## Report layout

1. Cover: organisation, date, external and internal scope, overall posture
2. Executive summary: scorecards with PASS/WARN/FAIL/INFO/NOT LICENSED counts, posture per domain, key findings
3. Scope and method
4. Domain comparison matrix, with all domains side by side
5. Part 1: external results for each domain (published records, SPF lookup tree, findings)
6. Part 2: internal results for all 12 areas, the cross-correlation findings and data collection status
7. Part 3: the NZISM v4.0 compliance matrix (chapter 15.2 and the verified chapter 17 controls) (External / Internal / Overall verdict for each control)
8. Part 4: the remediation roadmap. Quick wins / Critical, Short-term and Medium-term, with DNS records you can copy and PowerShell or portal guidance
9. Limits and sources

## PDF rendering

The script tries Microsoft Edge, then Chrome/Chromium (`--headless=new`, falling back to `--headless`, `--disable-gpu`, `--no-pdf-header-footer`, `--print-to-pdf`), then WeasyPrint, then wkhtmltopdf.

Each browser attempt uses its own temporary profile, so a browser that's already open doesn't get in the way. If an attempt runs past `-PdfTimeoutSec`, its process tree is stopped and the script moves on to the next renderer.

If none works, the HTML is still saved and the script tells you how to print it to PDF. WeasyPrint gives the best page headers and contents page numbers. Edge and Chrome 131+ also print the running headers and page numbers.

## Safety

- The script only reads. It uses no Set-, New-, Remove-, Enable-, Disable- or Rotate- cmdlets. Commands like `Rotate-DkimSigningConfig` appear only as advice text in the report.
- The JSON keeps selected configuration properties only. Mailbox addresses appear only if `-IncludeMailboxProtocolScan` is used.
- Network activity:
  - DNS-over-HTTPS queries
  - one HTTPS GET per domain for the MTA-STS policy
  - one SMTP session per receiving domain, which sends EHLO, STARTTLS and QUIT, and no mail

## Limits

- DKIM selectors with random names (for example Amazon SES Easy DKIM) can't be found by probing. Use DMARC reports to see every sender.
- Process controls can't be seen in configuration, such as who reviews DMARC and TLS reports, or whether there's a sender inventory. The report marks them as informational.
- NZISM numbering differs between versions. Check control numbers against nzism.gcsb.govt.nz before you quote them externally.

## NZISM v4.0 (December 2026) alignment

- All NZISM version references now say **NZISM v4.0 (December 2026)**.
- The chapter 17 controls below were read directly from the NZISM v4.0 text on nzism.gcsb.govt.nz:

| Control | Level | Requirement | Where it is used |
|---|---|---|---|
| 17.2.12.C.06 | SHOULD | RSA public key lengths of 2048, 3072 or 4096 bits; 3072 recommended | DKIM keys (external DNS and `Get-DkimSigningConfig`), MX TLS certificate |
| 17.2.12.C.05 | SHOULD | EdDSA curves Ed25519 or Ed448 | Ed25519 DKIM keys |
| 17.2.12.C.04 | SHOULD | ECDSA curves P-224 to P-521; P-384 recommended | ECDSA MX TLS certificate |
| 17.4.12.C.01 | MUST NOT | Do not use any version of SSL | STARTTLS probe |
| 17.4.12.C.02 | MUST NOT | Do not use TLS 1.0 or TLS 1.1 | STARTTLS probe |
| 17.4.12.C.03 | SHOULD | Use TLS 1.3 | STARTTLS probe |
| 17.4.12.C.04 | SHOULD | Use Perfect Forward Secrecy when possible | STARTTLS probe (TLS 1.2 cipher) |
| 17.4.12.C.05 | MAY | TLS 1.2 allowed only to the end of 2031 | STARTTLS probe |

- **Threshold change:** the minimum RSA size stays at 2048 bits, because v4.0 still lists 2048 as acceptable. What changed is that 3072 is now named as the recommended size. The "DKIM key length" best-practice label was replaced by 17.2.12.C.06.
- **Post-quantum:** v4.0 approves ML-KEM, ML-DSA, SLH-DSA, LMS and XMSS, and lists classical algorithms that are not quantum safe as disallowed after 2035. The report mentions this only as planning guidance, in the DKIM and certificate evidence and in "Limits of this assessment". No pass/fail result depends on it.
- **Chapter 15.2:** the chapter 15.2 control IDs are unchanged from the previous version of this tool. The v4.0 text of chapter 15.2 was not re-verified line by line, and the report says so in Part 3.
- Section 17.9 (Key Management) is about key management plans, cryptoperiods and audits of cryptographic material. None of its controls can be checked from DNS or Exchange Online configuration, so none are cited.
