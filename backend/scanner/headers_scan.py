from typing import List, Dict
from . import Finding, Severity


def check_headers(headers: Dict[str, str], url: str) -> List[Finding]:
    findings = []
    h = {k.lower(): v for k, v in headers.items()}

    # HSTS
    hsts = h.get("strict-transport-security")
    if not hsts:
        findings.append(Finding(
            id="header_no_hsts",
            category="HTTP Headers",
            severity=Severity.HIGH,
            title="Missing Strict-Transport-Security (HSTS)",
            description="HSTS forces browsers to only use HTTPS, preventing protocol downgrade attacks and cookie hijacking.",
            evidence="Header not present",
            remediation='Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
        ))
    else:
        issues = []
        if "max-age" not in hsts.lower():
            issues.append("missing max-age")
        else:
            try:
                max_age = int(hsts.lower().split("max-age=")[1].split(";")[0].strip())
                if max_age < 15768000:
                    issues.append(f"max-age too low ({max_age}s, recommend ≥15768000)")
            except Exception:
                pass
        if "includesubdomains" not in hsts.lower():
            issues.append("missing includeSubDomains")
        if issues:
            findings.append(Finding(
                id="header_weak_hsts",
                category="HTTP Headers",
                severity=Severity.MEDIUM,
                title="Weak HSTS Configuration",
                description="HSTS header is present but misconfigured.",
                evidence=f"Strict-Transport-Security: {hsts}",
                remediation=f'Issues: {", ".join(issues)}. Recommend: max-age=31536000; includeSubDomains; preload',
            ))
        else:
            findings.append(Finding(
                id="header_hsts_ok",
                category="HTTP Headers",
                severity=Severity.INFO,
                title="HSTS Properly Configured",
                evidence=f"Strict-Transport-Security: {hsts}",
                description="HSTS header is present with strong configuration.",
            ))

    # Content-Security-Policy
    csp = h.get("content-security-policy")
    if not csp:
        findings.append(Finding(
            id="header_no_csp",
            category="HTTP Headers",
            severity=Severity.HIGH,
            title="Missing Content-Security-Policy (CSP)",
            description="Without CSP, the site is vulnerable to XSS and data injection attacks.",
            evidence="Header not present",
            remediation="Implement a Content-Security-Policy header. Start with: default-src 'self'",
        ))
    else:
        issues = []
        if "'unsafe-inline'" in csp:
            issues.append("'unsafe-inline' allows inline scripts/styles (XSS risk)")
        if "'unsafe-eval'" in csp:
            issues.append("'unsafe-eval' allows eval() (XSS risk)")
        if "default-src *" in csp or "script-src *" in csp:
            issues.append("wildcard source allows loading from anywhere")
        if issues:
            findings.append(Finding(
                id="header_weak_csp",
                category="HTTP Headers",
                severity=Severity.MEDIUM,
                title="Weak Content-Security-Policy",
                description="CSP is present but contains unsafe directives.",
                evidence=f"Content-Security-Policy: {csp[:200]}",
                remediation=f'Issues: {"; ".join(issues)}. Remove unsafe directives and use nonces or hashes instead.',
            ))
        else:
            findings.append(Finding(
                id="header_csp_ok",
                category="HTTP Headers",
                severity=Severity.INFO,
                title="Content-Security-Policy Present",
                description="CSP header is configured.",
                evidence=f"CSP: {csp[:120]}...",
            ))

    # X-Frame-Options
    xfo = h.get("x-frame-options")
    csp_has_fo = csp and "frame-ancestors" in csp.lower()
    if not xfo and not csp_has_fo:
        findings.append(Finding(
            id="header_no_xfo",
            category="HTTP Headers",
            severity=Severity.MEDIUM,
            title="Missing X-Frame-Options (Clickjacking)",
            description="Without this header, the site may be embeddable in iframes, enabling clickjacking attacks.",
            evidence="Header not present",
            remediation="Add: X-Frame-Options: DENY (or SAMEORIGIN). Or use CSP frame-ancestors directive.",
        ))
    elif xfo and xfo.upper() not in ("DENY", "SAMEORIGIN"):
        findings.append(Finding(
            id="header_weak_xfo",
            category="HTTP Headers",
            severity=Severity.MEDIUM,
            title="Permissive X-Frame-Options",
            description="The X-Frame-Options value allows framing from other origins.",
            evidence=f"X-Frame-Options: {xfo}",
            remediation="Set to DENY or SAMEORIGIN.",
        ))
    else:
        findings.append(Finding(
            id="header_xfo_ok",
            category="HTTP Headers",
            severity=Severity.INFO,
            title="Clickjacking Protection Present",
            evidence=f"X-Frame-Options: {xfo or 'via CSP frame-ancestors'}",
            description="Framing protection is configured.",
        ))

    # X-Content-Type-Options
    xcto = h.get("x-content-type-options", "")
    if xcto.lower() != "nosniff":
        findings.append(Finding(
            id="header_no_xcto",
            category="HTTP Headers",
            severity=Severity.LOW,
            title="Missing X-Content-Type-Options: nosniff",
            description="Without this header, browsers may MIME-sniff responses, leading to XSS in some scenarios.",
            evidence=f"Header value: '{xcto}'" if xcto else "Header not present",
            remediation="Add: X-Content-Type-Options: nosniff",
        ))

    # Referrer-Policy
    rp = h.get("referrer-policy", "")
    weak_rp = {"", "unsafe-url", "no-referrer-when-downgrade"}
    if not rp or rp.lower() in weak_rp:
        findings.append(Finding(
            id="header_weak_referrer",
            category="HTTP Headers",
            severity=Severity.LOW,
            title="Missing or Weak Referrer-Policy",
            description="Sensitive URL parameters may be leaked to third parties via the Referer header.",
            evidence=f"Referrer-Policy: '{rp}'" if rp else "Header not present",
            remediation="Add: Referrer-Policy: strict-origin-when-cross-origin",
        ))

    # Permissions-Policy
    if not h.get("permissions-policy"):
        findings.append(Finding(
            id="header_no_permissions_policy",
            category="HTTP Headers",
            severity=Severity.LOW,
            title="Missing Permissions-Policy",
            description="No restrictions on browser features (camera, microphone, geolocation, etc.).",
            evidence="Header not present",
            remediation="Add: Permissions-Policy: geolocation=(), microphone=(), camera=()",
        ))

    # Server header information disclosure
    server = h.get("server", "")
    if server and any(c.isdigit() for c in server):
        findings.append(Finding(
            id="header_server_disclosure",
            category="HTTP Headers",
            severity=Severity.LOW,
            title="Server Version Disclosure",
            description="The Server header reveals software version information that aids attackers in targeting known CVEs.",
            evidence=f"Server: {server}",
            remediation="Configure your server to suppress or genericize the Server header.",
        ))

    # X-Powered-By
    xpb = h.get("x-powered-by", "")
    if xpb:
        findings.append(Finding(
            id="header_xpoweredby_disclosure",
            category="HTTP Headers",
            severity=Severity.LOW,
            title="Technology Disclosure via X-Powered-By",
            description="X-Powered-By reveals the backend technology stack, helping attackers identify vulnerabilities.",
            evidence=f"X-Powered-By: {xpb}",
            remediation="Remove the X-Powered-By header from your server configuration.",
        ))

    return findings


def check_cookies(cookies) -> List[Finding]:
    findings = []
    for cookie in cookies:
        name = cookie.key
        issues = []
        if not cookie.get("httponly", False) and not getattr(cookie, "httponly", False):
            issues.append("missing HttpOnly flag")
        if not cookie.get("secure", False) and not getattr(cookie, "secure", False):
            issues.append("missing Secure flag")
        samesite = (cookie.get("samesite") or getattr(cookie, "samesite", None) or "").lower()
        if samesite not in ("strict", "lax"):
            issues.append(f"SameSite={samesite or 'not set'} (should be Strict or Lax)")

        if issues:
            findings.append(Finding(
                id=f"cookie_insecure_{name}",
                category="Cookies",
                severity=Severity.MEDIUM,
                title=f"Insecure Cookie: {name}",
                description=f"The cookie '{name}' is missing security attributes.",
                evidence=f"Cookie name: {name}, Issues: {', '.join(issues)}",
                remediation=f"Set {', '.join(issues).replace('missing ', '')} on the {name} cookie.",
            ))

    return findings
