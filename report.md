**Security Findings**
======================

The following sections outline the security findings from the scan, ordered by severity.

### High Severity

#### Exposed FTP Path
---------------------

*   **Severity:** High
*   **Title:** Exposed path: /ftp
*   **Evidence:** The path `/ftp` is exposed and starts with an HTML document, indicating that it may be a publicly accessible directory.
*   **Location:** `http://localhost:3000/ftp`
*   **Verified OWASP:** A01:2021 Broken Access Control
*   **Verified CWE:** CWE-548
*   **Verified Fix:** Remove it from the public web root, or require authentication.

### Medium Severity

#### Missing Strict Transport Security Header
-----------------------------------------

*   **Severity:** Medium
*   **Title:** Missing header: Strict-Transport-Security
*   **Evidence:** The site does not have a Strict Transport Security (STS) header, which can lead to downgrade attacks.
*   **Location:** `http://localhost:3000`
*   **Verified OWASP:** A05:2021 Security Misconfiguration
*   **Verified CWE:** CWE-319
*   **Verified Fix:** Add the header (only after HTTPS works): `Strict-Transport-Security: max-age=31536000; includeSubDomains`

#### Missing Content Security Policy Header
-----------------------------------------

*   **Severity:** Medium
*   **Title:** Missing header: Content-Security-Policy
*   **Evidence:** The site does not have a Content Security Policy (CSP) header, which can lead to XSS and data injection attacks.
*   **Location:** `http://localhost:3000`
*   **Verified OWASP:** A05:2021 Security Misconfiguration
*   **Verified CWE:** CWE-693
*   **Verified Fix:** Start with report-only mode, then enforce: `Content-Security-Policy: default-src 'self'`

#### Site not served over HTTPS
------------------------------

*   **Severity:** Medium
*   **Title:** Site not served over HTTPS
*   **Evidence:** The site is served over plain HTTP, which can lead to cryptographic failures.
*   **Location:** `http://localhost:3000`
*   **Verified OWASP:** A02:2021 Cryptographic Failures
*   **Verified CWE:** CWE-319
*   **Verified Fix:** Serve over HTTPS and redirect HTTP. Nginx: `server { listen 80; return 301 https://$host$request_uri; }`

### Low Severity

#### Missing Referrer Policy Header
----------------------------------

*   **Severity:** Low
*   **Title:** Missing header: Referrer-Policy
*   **Evidence:** The site does not have a Referrer Policy header, which can lead to referrer information leakage.
*   **Location:** `http://localhost:3000`
*   **Verified OWASP:** A05:2021 Security Misconfiguration
*   **Verified CWE:** CWE-200
*   **Verified Fix:** Add the header: `Referrer-Policy: strict-origin-when-cross-origin`

**Priority List**
================

1.  Exposed FTP Path (High)
2.  Missing Strict Transport Security Header (Medium)
3.  Missing Content Security Policy Header (Medium)
4.  Site not served over HTTPS (Medium)
5.  Missing Referrer Policy Header (Low)