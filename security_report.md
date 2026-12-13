# Security Assessment Report

- Target: http://localhost:3000
- Date: 2026-12-09
- Findings: 5 (1 high, 3 medium, 1 low)
- Method: automated scan; findings are not manually confirmed

## Fix these first

1. [high] Exposed path: /ftp
2. [medium] Missing header: Strict-Transport-Security
3. [medium] Missing header: Content-Security-Policy

## Findings

### [HIGH] Exposed path: /ftp

- Location: http://localhost:3000/ftp
- OWASP: A01:2021 Broken Access Control
- CWE: CWE-548
- Evidence: HTTP 200, starts with: "<!DOCTYPE html>\n<html>\n  <head>\n    <meta charset='utf-8'> \n"

**What it means:** A file directory is reachable without logging in and may expose backups or documents.

**Fix:**

```
Remove it from the public web root, or require authentication.
```

**Detection:** Sigma rule `rules/exposed_ftp.yml`

### [MEDIUM] Missing header: Strict-Transport-Security

- Location: http://localhost:3000
- OWASP: A05:2021 Security Misconfiguration
- CWE: CWE-319
- Evidence: Forces HTTPS; protects against downgrade attacks.

**What it means:** Browsers are not told to always use HTTPS, which allows downgrade attacks.

**Fix:**

```
Add the header (only after HTTPS works):
    Strict-Transport-Security: max-age=31536000; includeSubDomains
```

**Detection:** no log-based rule (configuration finding)

### [MEDIUM] Missing header: Content-Security-Policy

- Location: http://localhost:3000
- OWASP: A05:2021 Security Misconfiguration
- CWE: CWE-693
- Evidence: Mitigates XSS and data injection.

**What it means:** No browser-level limit on where scripts load from, so any XSS bug is more dangerous.

**Fix:**

```
Start with report-only mode, then enforce:
    Content-Security-Policy: default-src 'self'
```

**Detection:** no log-based rule (configuration finding)

### [MEDIUM] Site not served over HTTPS

- Location: http://localhost:3000
- OWASP: A02:2021 Cryptographic Failures
- CWE: CWE-319
- Evidence: Target uses plain HTTP

**What it means:** Traffic over plain HTTP can be read or changed on the network. Expected on localhost, serious on a public site.

**Fix:**

```
Serve over HTTPS and redirect HTTP. Nginx:
    server { listen 80; return 301 https://$host$request_uri; }
```

**Detection:** no log-based rule (configuration finding)

### [LOW] Missing header: Referrer-Policy

- Location: http://localhost:3000
- OWASP: A05:2021 Security Misconfiguration
- CWE: CWE-200
- Evidence: Limits referrer information leakage.

**What it means:** Full page URLs may leak to other sites when users click links.

**Fix:**

```
Add the header:
    Referrer-Policy: strict-origin-when-cross-origin
```

**Detection:** no log-based rule (configuration finding)

## Fix verification

Re-scan confirmed 3 of 5 findings fixed (60%).

**Fixed**
- [high] Exposed path: /ftp
- [medium] Missing header: Content-Security-Policy
- [low] Missing header: Referrer-Policy

**Still open**
- [medium] Missing header: Strict-Transport-Security
- [medium] Site not served over HTTPS

**New after fix**
- none

## Limits

- Automated checks only; a clean result does not mean the site is secure.
- Severity ratings are simple defaults, not full CVSS scores.
