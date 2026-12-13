**Security Findings**
=====================

The following sections cover each finding, ordered by severity, and explain what it means and why it matters.

### High Severity Findings

#### Exposed FTP Path
---------------------

*   **Severity:** High
*   **Evidence:** The path `/ftp` is exposed and starts with an HTML document, indicating a potential vulnerability.
*   **Location:** `http://localhost:3000/ftp`
*   **OWASP Category:** A01:2021 Broken Access Control
*   **CWE ID:** CWE-548
*   **Fix:** Remove the path from the public web root or require authentication to access it.

#### TLS None
----------------

*   **Severity:** Medium
*   **Evidence:** The target server is not served over HTTPS, indicating a potential vulnerability.
*   **Location:** `http://localhost:3000`
*   **OWASP Category:** A02:2021 Cryptographic Failures
*   **CWE ID:** CWE-319
*   **Fix:** Serve the site over HTTPS and redirect HTTP requests.

### Medium Severity Findings

#### Missing Strict Transport Security Header
-----------------------------------------

*   **Severity:** Medium
*   **Evidence:** The site does not have a Strict Transport Security (STS) header, which protects against downgrade attacks.
*   **Location:** `http://localhost:3000`
*   **OWASP Category:** A05:2021 Security Misconfiguration
*   **CWE ID:** CWE-319
*   **Fix:** Add the STS header to the server configuration.

#### Missing Content Security Policy Header
-----------------------------------------

*   **Severity:** Medium
*   **Evidence:** The site does not have a Content Security Policy (CSP) header, which mitigates XSS and data injection attacks.
*   **Location:** `http://localhost:3000`
*   **OWASP Category:** A05:2021 Security Misconfiguration
*   **CWE ID:** CWE-693
*   **Fix:** Add a CSP header to the server configuration.

#### Missing Referrer Policy Header
-----------------------------------

*   **Severity:** Low
*   **Evidence:** The site does not have a Referrer Policy header, which limits referrer information leakage.
*   **Location:** `http://localhost:3000`
*   **OWASP Category:** A05:2021 Security Misconfiguration
*   **CWE ID:** CWE-200
*   **Fix:** Add a Referrer Policy header to the server configuration.

### Low Severity Finding

#### Unknown Template Finding
-----------------------------

*   **Severity:** Low
*   **Evidence:** The finding matched a template, but no further information is available.
*   **Location:** `http://localhost:3000/x`
*   **OWASP Category:** Not mapped
*   **CWE ID:** Not mapped
*   **Fix:** Not applicable

### Priority List
-----------------

1.  **Exposed FTP Path** (High)
2.  **TLS None** (Medium)
3.  **Missing Strict Transport Security Header** (Medium)
4.  **Missing Content Security Policy Header** (Medium)
5.  **Missing Referrer Policy Header** (Low)
6.  **Unknown Template Finding** (Low)