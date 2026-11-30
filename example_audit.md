# HTTP Security Headers & TLS Audit

- **URL:** https://example.com/
- **HTTP status:** 200
- **Security posture score:** 25.0/100

> Score is normalized over applicable checks. HSTS and TLS are marked N/A for HTTP URLs.

| Control | Status | Score | Findings |
|---|---:|---:|---|
| Content-Security-Policy | MISSING | 0/25 | No CSP response header was found. |
| Strict-Transport-Security | MISSING | 0/20 | No HSTS header was found on the HTTPS response. |
| X-Frame-Options | MISSING | 0/15 | No X-Frame-Options header was found. |
| X-Content-Type-Options | MISSING | 0/15 | No X-Content-Type-Options header was found. |
| TLS certificate | VALID | 25/25 | Verified using TLSv1.3; issuer: countryName=US, organizationName=SSL Corporation, commonName=Cloudflare TLS Issuing ECC CA 3; expires: Feb 22 23:53:08 2027 GMT. |

## Remediation recommendations

- **Content-Security-Policy:** Define a restrictive CSP, starting with default-src 'self', then allow only required sources.
- **Strict-Transport-Security:** Configure Strict-Transport-Security with an appropriate max-age; consider includeSubDomains after validation.
- **X-Frame-Options:** Set X-Frame-Options to DENY or SAMEORIGIN, and consider CSP frame-ancestors.
- **X-Content-Type-Options:** Set X-Content-Type-Options: nosniff.

## Additional notes

- No additional notes.

## Scope and limitations

- This report checks response headers and TLS certificate validation only.
- It does not perform exploitation, injection probes, vulnerability scanning, or traffic flooding.
- A header being present does not prove that its full policy is correct for every application.
- Review the site's application requirements before applying remediation changes.
