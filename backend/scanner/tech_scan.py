import re
from typing import List, Dict, Optional
from . import Finding, Severity


TECH_SIGNATURES: Dict[str, Dict] = {
    "WordPress": {
        "headers": [],
        "html": [r"/wp-content/", r"/wp-includes/", r'content="WordPress'],
        "cookies": ["wordpress_", "wp-settings"],
    },
    "Drupal": {
        "headers": ["X-Generator: Drupal"],
        "html": [r"/sites/default/files/", r'Drupal\.settings'],
        "cookies": ["SESS"],
    },
    "Joomla": {
        "headers": [],
        "html": [r"/media/jui/", r'Joomla!'],
        "cookies": [],
    },
    "Laravel": {
        "headers": [],
        "html": [],
        "cookies": ["laravel_session", "XSRF-TOKEN"],
    },
    "Django": {
        "headers": [],
        "html": [r'csrfmiddlewaretoken'],
        "cookies": ["csrftoken", "sessionid"],
    },
    "Ruby on Rails": {
        "headers": ["X-Runtime"],
        "html": [r'authenticity_token'],
        "cookies": ["_session_id"],
    },
    "ASP.NET": {
        "headers": ["X-AspNet-Version", "X-Powered-By: ASP.NET"],
        "html": [r'__VIEWSTATE', r'__EVENTVALIDATION'],
        "cookies": ["ASP.NET_SessionId", ".ASPXAUTH"],
    },
    "Express.js": {
        "headers": ["X-Powered-By: Express"],
        "html": [],
        "cookies": [],
    },
    "Next.js": {
        "headers": ["X-Powered-By: Next.js"],
        "html": [r'__NEXT_DATA__', r'/_next/static/'],
        "cookies": [],
    },
    "Nginx": {
        "headers": ["Server: nginx"],
        "html": [],
        "cookies": [],
    },
    "Apache": {
        "headers": ["Server: Apache"],
        "html": [],
        "cookies": [],
    },
    "IIS": {
        "headers": ["Server: Microsoft-IIS", "X-Powered-By: ASP.NET"],
        "html": [],
        "cookies": [],
    },
    "Cloudflare": {
        "headers": ["CF-Ray", "Server: cloudflare"],
        "html": [],
        "cookies": ["__cflb", "__cfuid", "cf_clearance"],
    },
    "Vercel": {
        "headers": ["X-Vercel-Id", "Server: Vercel"],
        "html": [],
        "cookies": [],
    },
}


def detect_technologies(
    headers: Dict[str, str],
    html: str,
    cookies: list,
) -> List[Finding]:
    findings = []
    detected = []

    headers_lower = {k.lower(): v for k, v in headers.items()}
    cookie_names = [c.key.lower() if hasattr(c, "key") else str(c).lower() for c in cookies]

    for tech, sigs in TECH_SIGNATURES.items():
        matched = False

        for hdr_sig in sigs["headers"]:
            key, _, val = hdr_sig.partition(": ")
            if val:
                if headers_lower.get(key.lower(), "").startswith(val):
                    matched = True
                    break
            else:
                if key.lower() in headers_lower:
                    matched = True
                    break

        if not matched:
            for pattern in sigs["html"]:
                if re.search(pattern, html, re.IGNORECASE):
                    matched = True
                    break

        if not matched:
            for ck in sigs["cookies"]:
                if any(ck.lower() in cn for cn in cookie_names):
                    matched = True
                    break

        if matched:
            detected.append(tech)

    if detected:
        findings.append(Finding(
            id="tech_detected",
            category="Technology",
            severity=Severity.INFO,
            title=f"Technologies Detected: {', '.join(detected)}",
            description="Identified technologies from headers, HTML patterns, and cookies.",
            evidence=f"Technologies: {', '.join(detected)}",
        ))

    # Version disclosure checks
    server = headers.get("Server", "") or headers.get("server", "")
    if server:
        version_pattern = re.search(r'[\d]+\.[\d]+', server)
        if version_pattern:
            findings.append(Finding(
                id="tech_server_version",
                category="Technology",
                severity=Severity.LOW,
                title="Server Version Disclosed in Header",
                description="The exact server version is exposed, helping attackers identify unpatched CVEs.",
                evidence=f"Server: {server}",
                remediation="Configure server to send a generic Server header or suppress it entirely.",
            ))

    xpb = headers.get("X-Powered-By", "") or headers.get("x-powered-by", "")
    if xpb:
        findings.append(Finding(
            id="tech_xpoweredby",
            category="Technology",
            severity=Severity.LOW,
            title=f"Backend Technology Exposed: {xpb}",
            description="X-Powered-By reveals the backend stack version.",
            evidence=f"X-Powered-By: {xpb}",
            remediation="Remove or suppress the X-Powered-By header.",
        ))

    # Generator meta tag
    gen_match = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', html, re.IGNORECASE)
    if gen_match:
        generator = gen_match.group(1)
        findings.append(Finding(
            id="tech_meta_generator",
            category="Technology",
            severity=Severity.LOW,
            title=f"Generator Meta Tag Exposed: {generator}",
            description="The generator meta tag discloses CMS/platform and version.",
            evidence=f'<meta name="generator" content="{generator}">',
            remediation="Remove the generator meta tag from your HTML.",
        ))

    return findings
