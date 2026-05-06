import asyncio
import aiohttp
from typing import List, Tuple
from . import Finding, Severity


SENSITIVE_PATHS = [
    ("/.env", "critical", "Environment File", "Contains API keys, DB credentials, and secrets."),
    ("/.env.local", "critical", "Environment File (.env.local)", "May contain local environment secrets."),
    ("/.env.production", "critical", "Production Environment File", "Contains production secrets."),
    ("/.git/HEAD", "high", "Git Repository Exposed", "Entire source code history may be downloadable."),
    ("/.git/config", "high", "Git Config Exposed", "Reveals repository URL and configuration."),
    ("/phpinfo.php", "high", "PHP Info Page Exposed", "Reveals PHP configuration, server paths, and environment."),
    ("/wp-config.php", "critical", "WordPress Config Exposed", "Contains database credentials and secret keys."),
    ("/config.php", "high", "Config File Exposed", "May contain database credentials or application secrets."),
    ("/web.config", "medium", "Web.config Exposed", "IIS configuration file may reveal sensitive settings."),
    ("/.htaccess", "low", "Apache .htaccess Accessible", "May reveal rewrite rules or access restrictions."),
    ("/.DS_Store", "low", ".DS_Store File Exposed", "Reveals directory structure on macOS servers."),
    ("/backup.zip", "critical", "Backup Archive Exposed", "Contains full site backup including credentials."),
    ("/backup.sql", "critical", "SQL Backup Exposed", "Contains full database dump."),
    ("/db.sql", "critical", "SQL Dump Exposed", "Contains database dump."),
    ("/dump.sql", "critical", "SQL Dump Exposed", "Contains database dump."),
    ("/admin", "info", "Admin Panel Path Accessible", "Admin interface is publicly reachable."),
    ("/administrator", "info", "Administrator Panel", "Joomla/other admin panel accessible."),
    ("/wp-admin/", "info", "WordPress Admin Panel", "WordPress admin login is publicly accessible."),
    ("/phpmyadmin/", "high", "phpMyAdmin Exposed", "Database management interface is publicly accessible."),
    ("/adminer.php", "high", "Adminer Database Tool Exposed", "Database management tool accessible publicly."),
    ("/swagger", "medium", "Swagger UI Exposed", "API documentation exposes all endpoints and parameters."),
    ("/api-docs", "medium", "API Docs Exposed", "API documentation may expose internal endpoints."),
    ("/api/swagger.json", "medium", "Swagger JSON Exposed", "Complete API schema exposed."),
    ("/openapi.json", "medium", "OpenAPI Spec Exposed", "Full API specification exposed."),
    ("/.well-known/security.txt", "info", "security.txt Check", "RFC 9116 security contact file."),
    ("/robots.txt", "info", "robots.txt Present", "May reveal sensitive paths disallowed from crawlers."),
    ("/sitemap.xml", "info", "sitemap.xml Present", "Reveals site structure."),
    ("/crossdomain.xml", "medium", "crossdomain.xml Present", "Flash cross-domain policy — may be overly permissive."),
    ("/clientaccesspolicy.xml", "medium", "clientaccesspolicy.xml", "Silverlight cross-domain policy."),
    ("/server-status", "high", "Apache Server Status Exposed", "Reveals live request information and IP addresses."),
    ("/server-info", "high", "Apache Server Info Exposed", "Reveals server configuration details."),
    ("/.svn/entries", "high", "SVN Repository Exposed", "Subversion source control data accessible."),
]

# Paths that are noteworthy only if accessible (not just existing)
SECURITY_TXT_PATH = "/.well-known/security.txt"


async def check_files(base_url: str, session: aiohttp.ClientSession) -> List[Finding]:
    findings = []
    semaphore = asyncio.Semaphore(10)

    async def probe(path: str, sev: str, title: str, desc: str) -> Tuple[str, int, str]:
        async with semaphore:
            url = base_url.rstrip("/") + path
            try:
                async with session.get(url, allow_redirects=False, timeout=aiohttp.ClientTimeout(total=8)) as r:
                    status = r.status
                    if status == 200:
                        content_type = r.headers.get("Content-Type", "")
                        # Read a small sample to verify content is actually the sensitive file
                        body_sample = await r.content.read(512)
                        body_text = body_sample.decode("utf-8", errors="replace")

                        # If the response is HTML it's almost certainly a catch-all page, not the real file
                        if "text/html" in content_type or body_text.lstrip().startswith(("<", "<!doctype", "<!DOCTYPE")):
                            return path, 0, title, desc, sev

                        # For .env files specifically, require key=value pattern
                        if path.startswith("/.env") or path.endswith(".env"):
                            import re
                            if not re.search(r'^[A-Z_][A-Z0-9_]*\s*=', body_text, re.MULTILINE | re.IGNORECASE):
                                return path, 0, title, desc, sev

                    return path, status, title, desc, sev
            except Exception:
                return path, 0, title, desc, sev

    tasks = [probe(p, sev, title, desc) for p, sev, title, desc in SENSITIVE_PATHS]
    results = await asyncio.gather(*tasks)

    for path, status, title, desc, sev in results:
        url = base_url.rstrip("/") + path

        if path == SECURITY_TXT_PATH:
            if status == 200:
                findings.append(Finding(
                    id="file_security_txt",
                    category="Exposed Files",
                    severity=Severity.INFO,
                    title="security.txt Found (Good Practice)",
                    description="Security contact file is present per RFC 9116.",
                    evidence=f"GET {url} → {status}",
                ))
            else:
                findings.append(Finding(
                    id="file_no_security_txt",
                    category="Exposed Files",
                    severity=Severity.INFO,
                    title="security.txt Not Found",
                    description="Consider adding a security.txt with your security contact information.",
                    evidence=f"GET {url} → {status}",
                    remediation="Create /.well-known/security.txt per RFC 9116 with contact and policy URLs.",
                ))
            continue

        if status in (200, 401, 403):
            severity_map = {
                "critical": Severity.CRITICAL,
                "high": Severity.HIGH,
                "medium": Severity.MEDIUM,
                "low": Severity.LOW,
                "info": Severity.INFO,
            }
            sev_enum = severity_map.get(sev, Severity.MEDIUM)

            # Auth-protected is lower severity
            if status in (401, 403) and sev_enum in (Severity.CRITICAL, Severity.HIGH):
                sev_enum = Severity.MEDIUM

            note = " (Access restricted — authentication required)" if status in (401, 403) else ""
            findings.append(Finding(
                id=f"file_{path.strip('/').replace('/', '_').replace('.', '_')}",
                category="Exposed Files",
                severity=sev_enum,
                title=title + note,
                description=desc,
                evidence=f"GET {url} → HTTP {status}",
                remediation=f"Restrict access to {path} or remove it from the web root entirely.",
            ))

    return findings
