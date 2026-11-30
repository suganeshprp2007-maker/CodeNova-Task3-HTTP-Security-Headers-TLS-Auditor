# CodeNova Cybersecurity Internship — Task 3
## HTTP Security Headers & TLS Auditor

A non-invasive Python CLI tool that inspects defensive HTTP response headers and validates TLS certificates for user-specified public websites. It produces a weighted security posture score and a Markdown remediation report.

## Scope and safety
- Only `http://` and `https://` URLs are accepted.
- DNS results are checked; private, loopback, link-local, and other non-public IP addresses are rejected.
- Redirects are **not followed**. The destination can be audited separately.
- Requests fetch response headers only (`stream=True`); response bodies are not downloaded.
- The tool does not perform exploitation, injection probes, vulnerability scanning, or traffic flooding.
- Audit only websites you own or are authorized to assess.

## Requirements
- Python 3.10 or newer
- `requests`

Install dependency:
```powershell
python -m pip install -r requirements.txt
```

## Project structure
```text
CodeNova_Task3_HTTP_Security_Headers_TLS_Auditor/
├── http_tls_auditor.py
├── README.md
├── .gitignore
└── tests/
    └── test_http_tls_auditor.py
```

## Run in VS Code / PowerShell
Show help:
```powershell
python http_tls_auditor.py --help
```

Audit a public sample domain and save the generated Markdown report:
```powershell
python http_tls_auditor.py https://example.com --output example_audit.md
```

Choose timeout and report path:
```powershell
python http_tls_auditor.py https://example.com --timeout 8 --output example_audit.md
```

The tool prints the report and saves it as Markdown. Use a site you own or are permitted to audit. Network access is required for a real audit.

## Run tests
```powershell
python -m unittest discover -s tests -v
```

The unit tests mock DNS lookups and test scoring/report logic; they do not send network traffic.

## Evaluated controls and scoring
The score is normalized over the controls applicable to the URL:

| Control | Maximum points | Basic evaluation |
|---|---:|---|
| Content-Security-Policy (CSP) | 25 | Present; checks for `default-src` and basic unsafe directives |
| Strict-Transport-Security (HSTS) | 20 | HTTPS only; checks for `max-age` |
| X-Frame-Options | 15 | `DENY` or `SAMEORIGIN` preferred |
| X-Content-Type-Options | 15 | `nosniff` required |
| TLS certificate | 25 | Certificate chain/hostname validation and negotiated TLS version |

For HTTP URLs, HSTS and TLS are marked N/A and excluded from the denominator. This score is an educational indicator, not a formal compliance rating. Header presence alone does not prove that a policy is suitable for a particular application.

## TLS details
The auditor uses Python's default certificate-verifying SSL context. When verification succeeds, it reports the negotiated TLS version, certificate issuer, and expiration date. If verification fails, it records the validation error and does not fetch HTTPS response headers.

## Remediation guidance
The generated report explains missing or weak controls and gives suggested defensive configuration actions. Review CSP sources, framing needs, and subdomain readiness before applying changes to a production website.

## Limitations
- This tool performs a basic header review, not a complete OWASP security assessment.
- CSP strength evaluation is heuristic and does not parse the full CSP grammar.
- Redirects are reported but not followed.
- A timeout or connection failure may prevent collection of headers or certificate metadata.

## Acceptance mapping
| CodeNova requirement | Implementation |
|---|---|
| Inspect CSP, HSTS, X-Frame-Options, X-Content-Type-Options | `evaluate_headers()` |
| Verify TLS validity, issuer, expiration | `inspect_tls()` |
| Calculate security posture score | Weighted applicable-control scoring |
| Generate remediation report | Markdown output via `render_markdown()` |
| Defensive-only operation | Public-IP check; no exploit probes/flooding |
| Test suite | `tests/test_http_tls_auditor.py` |

## License
For educational internship use. Add a license file only if publishing under a specific open-source license.
