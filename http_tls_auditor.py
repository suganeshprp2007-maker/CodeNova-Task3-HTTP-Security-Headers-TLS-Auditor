#!/usr/bin/env python3
"""CodeNova Task 3: HTTP Security Headers & TLS Auditor.

Performs non-invasive HTTP header inspection and TLS certificate validation
for a user-specified public HTTP(S) website. Redirects are not followed.
"""
from __future__ import annotations

import argparse
import ipaddress
import socket
import ssl
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping
from urllib.parse import urlsplit, urlunsplit

import requests

USER_AGENT = "CodeNova-Defensive-Header-Auditor/1.0"
MAX_TIMEOUT = 30.0


@dataclass
class TLSResult:
    checked: bool
    valid: bool = False
    version: str = "Unavailable"
    issuer: str = "Unavailable"
    expires_at: str = "Unavailable"
    days_remaining: int | None = None
    detail: str = "Not checked"


@dataclass
class CheckResult:
    name: str
    status: str
    points: float
    max_points: float
    details: str
    recommendation: str


@dataclass
class AuditReport:
    url: str
    status_code: int | None
    headers: dict[str, str]
    tls: TLSResult
    checks: list[CheckResult] = field(default_factory=list)
    score: float = 0.0
    score_possible: float = 0.0
    notes: list[str] = field(default_factory=list)


def safe_display_url(url: str) -> str:
    """Remove query strings and fragments so tokens are not written to reports."""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))


def validate_url(url: str) -> tuple[str, str, int]:
    """Validate an absolute HTTP(S) URL and return host, scheme, port."""
    try:
        parts = urlsplit(url.strip())
        scheme = parts.scheme.lower()
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"Invalid URL: {exc}") from exc

    if scheme not in ("http", "https"):
        raise ValueError("Only http:// and https:// URLs are supported.")
    if not host:
        raise ValueError("Enter a complete URL including a hostname.")
    if parts.username is not None or parts.password is not None:
        raise ValueError("URLs containing embedded usernames or passwords are not accepted.")
    port = port or (443 if scheme == "https" else 80)
    if not (1 <= port <= 65535):
        raise ValueError("Port must be between 1 and 65535.")
    return host, scheme, port


def resolve_public_host(host: str, port: int) -> list[str]:
    """Resolve host and reject private, loopback, link-local, or non-public addresses."""
    try:
        literal = ipaddress.ip_address(host)
        addresses = [literal]
    except ValueError:
        try:
            records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ValueError(f"DNS lookup failed for {host}: {exc}") from exc
        addresses = []
        for record in records:
            try:
                addresses.append(ipaddress.ip_address(record[4][0]))
            except ValueError:
                continue

    unique = list(dict.fromkeys(addresses))
    if not unique:
        raise ValueError("Hostname did not resolve to an IP address.")
    unsafe = [str(address) for address in unique if not address.is_global]
    if unsafe:
        raise ValueError(
            "Safety restriction: target must resolve only to public IP addresses; "
            f"non-public address(es) rejected: {', '.join(unsafe)}"
        )
    return [str(address) for address in unique]


def inspect_tls(host: str, port: int, timeout: float) -> TLSResult:
    """Validate peer certificate and collect its TLS version, issuer, and expiry."""
    context = ssl.create_default_context(
        cafile=requests.certs.where()
    )
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_socket:
            with context.wrap_socket(raw_socket, server_hostname=host) as tls_socket:
                certificate = tls_socket.getpeercert()
                issuer_parts = []
                for rdn in certificate.get("issuer", ()):
                    for key, value in rdn:
                        issuer_parts.append(f"{key}={value}")
                expiry_raw = certificate.get("notAfter", "")
                expiry_text = expiry_raw or "Unavailable"
                days_remaining = None
                if expiry_raw:
                    expiry_dt = datetime.strptime(
                        expiry_raw, "%b %d %H:%M:%S %Y %Z"
                    ).replace(tzinfo=timezone.utc)
                    days_remaining = (expiry_dt - datetime.now(timezone.utc)).days

                return TLSResult(
                    checked=True,
                    valid=True,
                    version=tls_socket.version() or "Unknown",
                    issuer=", ".join(issuer_parts) or "Unavailable",
                    expires_at=expiry_text,
                    days_remaining=days_remaining,
                    detail="Certificate chain and hostname validation succeeded.",
                )
    except ssl.SSLCertVerificationError as exc:
        return TLSResult(
            checked=True,
            valid=False,
            detail=f"Certificate verification failed: {exc.verify_message}",
        )
    except (OSError, ssl.SSLError, TimeoutError) as exc:
        return TLSResult(
            checked=True,
            valid=False,
            detail=f"TLS connection failed: {exc}",
        )


def fetch_headers(url: str, timeout: float) -> tuple[int, dict[str, str], str | None]:
    """Fetch only response headers; do not follow redirects or download the body."""
    response = requests.get(
        url,
        headers={"User-Agent": USER_AGENT},
        timeout=timeout,
        allow_redirects=False,
        stream=True,
        verify=True,
    )
    try:
        return response.status_code, dict(response.headers), response.headers.get("Location")
    finally:
        response.close()


def evaluate_headers(headers: Mapping[str, str], is_https: bool,
                     tls: TLSResult) -> tuple[list[CheckResult], float, float]:
    """Evaluate defensive headers and TLS using a transparent weighted score."""
    normalized = {key.lower(): value.strip() for key, value in headers.items()}
    checks: list[CheckResult] = []

    # Content-Security-Policy: 25 points.
    csp = normalized.get("content-security-policy")
    if not csp:
        checks.append(CheckResult(
            "Content-Security-Policy", "MISSING", 0, 25,
            "No CSP response header was found.",
            "Define a restrictive CSP, starting with default-src 'self', then allow only required sources.",
        ))
    else:
        csp_lower = csp.lower()
        weak_tokens = ("'unsafe-inline'", "'unsafe-eval'", "default-src *")
        weak = any(token in csp_lower for token in weak_tokens)
        has_default = "default-src" in csp_lower
        points = 12.5 if weak or not has_default else 25
        checks.append(CheckResult(
            "Content-Security-Policy", "WEAK" if points < 25 else "PRESENT",
            points, 25,
            "Header is present; broad/unsafe directives or missing default-src were detected."
            if points < 25 else "Header is present with a default-src directive and no basic weak-token match.",
            "Prefer a restrictive default-src policy; avoid unsafe-inline, unsafe-eval, and broad wildcards.",
        ))

    # HSTS: 20 points, applicable only to HTTPS.
    if is_https:
        hsts = normalized.get("strict-transport-security")
        if not hsts:
            checks.append(CheckResult(
                "Strict-Transport-Security", "MISSING", 0, 20,
                "No HSTS header was found on the HTTPS response.",
                "Configure Strict-Transport-Security with an appropriate max-age; consider includeSubDomains after validation.",
            ))
        else:
            hsts_lower = hsts.lower()
            has_max_age = "max-age=" in hsts_lower
            try:
                max_age = int(hsts_lower.split("max-age=", 1)[1].split(";", 1)[0].strip())
            except (ValueError, IndexError):
                max_age = 0
            strong = has_max_age and max_age >= 15_552_000
            points = 20 if strong else 10
            detail = f"Header present with max-age={max_age}."
            if "includesubdomains" in hsts_lower:
                detail += " includeSubDomains is set."
            checks.append(CheckResult(
                "Strict-Transport-Security", "PRESENT" if strong else "WEAK",
                points, 20, detail,
                "Use a meaningful max-age (for example, at least 180 days); add includeSubDomains only when all subdomains support HTTPS.",
            ))
    else:
        checks.append(CheckResult(
            "Strict-Transport-Security", "N/A", 0, 0,
            "HSTS is evaluated only on HTTPS responses.",
            "Serve the site over HTTPS before relying on HSTS.",
        ))

    # X-Frame-Options: 15 points.
    xfo = normalized.get("x-frame-options", "").upper()
    if xfo in ("DENY", "SAMEORIGIN"):
        checks.append(CheckResult(
            "X-Frame-Options", "PRESENT", 15, 15,
            f"Header is set to {xfo}.",
            "Keep this framing policy aligned with any intentional embedding requirements.",
        ))
    elif xfo:
        checks.append(CheckResult(
            "X-Frame-Options", "WEAK", 7.5, 15,
            f"Header value is '{xfo}', which is not DENY or SAMEORIGIN.",
            "Use DENY or SAMEORIGIN; a frame-ancestors directive in CSP is the modern complementary control.",
        ))
    else:
        checks.append(CheckResult(
            "X-Frame-Options", "MISSING", 0, 15,
            "No X-Frame-Options header was found.",
            "Set X-Frame-Options to DENY or SAMEORIGIN, and consider CSP frame-ancestors.",
        ))

    # X-Content-Type-Options: 15 points.
    xcto = normalized.get("x-content-type-options", "").lower()
    if xcto == "nosniff":
        checks.append(CheckResult(
            "X-Content-Type-Options", "PRESENT", 15, 15,
            "Header is set to nosniff.",
            "Keep nosniff enabled and serve accurate Content-Type values.",
        ))
    elif xcto:
        checks.append(CheckResult(
            "X-Content-Type-Options", "WEAK", 0, 15,
            f"Unexpected value: '{xcto}'.",
            "Set X-Content-Type-Options: nosniff.",
        ))
    else:
        checks.append(CheckResult(
            "X-Content-Type-Options", "MISSING", 0, 15,
            "No X-Content-Type-Options header was found.",
            "Set X-Content-Type-Options: nosniff.",
        ))

    # TLS: 25 points, applicable only to HTTPS.
    if is_https:
        if tls.valid:
            checks.append(CheckResult(
                "TLS certificate", "VALID", 25, 25,
                f"Verified using {tls.version}; issuer: {tls.issuer}; expires: {tls.expires_at}.",
                "Maintain certificate renewal and modern TLS configuration.",
            ))
        else:
            checks.append(CheckResult(
                "TLS certificate", "INVALID", 0, 25,
                tls.detail,
                "Install a trusted, hostname-matching, unexpired certificate and enable TLS 1.2 or newer.",
            ))
    else:
        checks.append(CheckResult(
            "TLS certificate", "N/A", 0, 0,
            "The supplied URL uses HTTP, so no TLS certificate was checked.",
            "Use HTTPS with a trusted certificate.",
        ))

    score_possible = sum(check.max_points for check in checks)
    score = (
        100.0 * sum(check.points for check in checks) / score_possible
        if score_possible else 0.0
    )
    return checks, round(score, 1), score_possible


def audit_url(url: str, timeout: float = 5.0) -> AuditReport:
    """Run a non-invasive audit against one public HTTP(S) URL."""
    if timeout <= 0 or timeout > MAX_TIMEOUT:
        raise ValueError(f"Timeout must be greater than 0 and at most {MAX_TIMEOUT} seconds.")
    host, scheme, port = validate_url(url)
    resolve_public_host(host, port)

    tls = TLSResult(checked=False, detail="Not applicable to HTTP.")
    notes: list[str] = []
    if scheme == "https":
        tls = inspect_tls(host, port, timeout)
        if not tls.valid:
            notes.append("HTTP response headers were not fetched because TLS verification failed.")

    status_code = None
    headers: dict[str, str] = {}
    if scheme == "http" or tls.valid:
        try:
            status_code, headers, location = fetch_headers(url, timeout)
            if 300 <= status_code < 400 and location:
                notes.append(
                    "The server returned a redirect. It was not followed; audit the destination separately."
                )
        except requests.exceptions.SSLError as exc:
            notes.append(f"HTTPS request certificate validation failed: {exc}")
            tls.valid = False
            tls.detail = f"HTTPS request certificate validation failed: {exc}"
        except requests.exceptions.RequestException as exc:
            notes.append(f"HTTP request failed: {exc}")

    checks, score, possible = evaluate_headers(headers, scheme == "https", tls)
    return AuditReport(
        url=safe_display_url(url),
        status_code=status_code,
        headers=headers,
        tls=tls,
        checks=checks,
        score=score,
        score_possible=possible,
        notes=notes,
    )


def render_markdown(report: AuditReport) -> str:
    """Render a readable Markdown report."""
    status = str(report.status_code) if report.status_code is not None else "Unavailable"
    lines = [
        "# HTTP Security Headers & TLS Audit",
        "",
        f"- **URL:** {report.url}",
        f"- **HTTP status:** {status}",
        f"- **Security posture score:** {report.score}/100",
        "",
        "> Score is normalized over applicable checks. HSTS and TLS are marked N/A for HTTP URLs.",
        "",
        "| Control | Status | Score | Findings |",
        "|---|---:|---:|---|",
    ]
    for check in report.checks:
        detail = check.details.replace("|", "\\|")
        lines.append(
            f"| {check.name} | {check.status} | {check.points:g}/{check.max_points:g} | {detail} |"
        )
    lines.extend(["", "## Remediation recommendations", ""])
    for check in report.checks:
        if check.status in ("MISSING", "WEAK", "INVALID"):
            lines.append(f"- **{check.name}:** {check.recommendation}")
    if not any(c.status in ("MISSING", "WEAK", "INVALID") for c in report.checks):
        lines.append("- No missing or weak controls were flagged by these basic checks.")
    lines.extend(["", "## Additional notes", ""])
    if report.notes:
        lines.extend(f"- {note}" for note in report.notes)
    else:
        lines.append("- No additional notes.")
    lines.extend([
        "",
        "## Scope and limitations",
        "",
        "- This report checks response headers and TLS certificate validation only.",
        "- It does not perform exploitation, injection probes, vulnerability scanning, or traffic flooding.",
        "- A header being present does not prove that its full policy is correct for every application.",
        "- Review the site's application requirements before applying remediation changes.",
        "",
    ])
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Non-invasive HTTP security header and TLS auditor for public websites."
    )
    parser.add_argument("url", help="Complete public website URL, e.g. https://example.com")
    parser.add_argument("--timeout", type=float, default=5.0,
                        help="Connection/request timeout in seconds (max 30; default 5).")
    parser.add_argument("--output", default="audit_report.md",
                        help="Markdown report path (default: audit_report.md).")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        report = audit_url(args.url, args.timeout)
        markdown = render_markdown(report)
        print(markdown)
        Path(args.output).write_text(markdown, encoding="utf-8")
        print(f"\nReport saved to: {args.output}")
        return 0 if report.status_code is not None or report.tls.checked else 1
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
