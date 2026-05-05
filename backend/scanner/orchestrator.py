import asyncio
import aiohttp
from urllib.parse import urlparse
from typing import List, Dict, Any, Callable, Awaitable
from . import Finding, Severity
from .ssl_scan import check_ssl
from .headers_scan import check_headers, check_cookies
from .dns_scan import check_dns
from .files_scan import check_files
from .cors_scan import check_cors
from .tech_scan import detect_technologies
from .port_scan import scan_ports


SEVERITY_WEIGHTS = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 12,
    Severity.MEDIUM: 6,
    Severity.LOW: 2,
    Severity.INFO: 0,
}


def calculate_score(findings: List[Finding]) -> int:
    score = 100
    for f in findings:
        score -= SEVERITY_WEIGHTS.get(f.severity, 0)
    return max(0, score)


def score_grade(score: int) -> str:
    if score >= 90: return "A"
    if score >= 75: return "B"
    if score >= 60: return "C"
    if score >= 45: return "D"
    return "F"


async def run_scan(
    url: str,
    progress_cb: Callable[[str, int], Awaitable[None]],
) -> Dict[str, Any]:
    parsed = urlparse(url if "://" in url else f"https://{url}")
    hostname = parsed.hostname or parsed.path
    scheme = parsed.scheme or "https"
    base_url = f"{scheme}://{hostname}"
    if parsed.port:
        base_url += f":{parsed.port}"

    all_findings: List[Finding] = []

    ssl_connector = aiohttp.TCPConnector(ssl=False)
    session_headers = {
        "User-Agent": "Mozilla/5.0 (compatible; SecurityScanner/1.0; +https://secscanner.dev)",
    }

    async with aiohttp.ClientSession(
        connector=ssl_connector,
        headers=session_headers,
        timeout=aiohttp.ClientTimeout(total=30),
    ) as session:

        # Step 1: Fetch main page
        await progress_cb("Fetching target page...", 5)
        page_headers = {}
        page_html = ""
        page_cookies = []
        final_url = base_url
        redirect_chain = []

        try:
            # Follow redirects manually to capture chain
            async with session.get(base_url, allow_redirects=True, max_redirects=10) as resp:
                page_headers = dict(resp.headers)
                page_html = await resp.text(errors="replace")
                page_cookies = list(resp.cookies.values())
                final_url = str(resp.url)

                # Check HTTP→HTTPS redirect
                if scheme == "http" or base_url.startswith("http://"):
                    if str(resp.url).startswith("https://"):
                        all_findings.append(Finding(
                            id="redirect_http_to_https",
                            category="HTTP Headers",
                            severity=Severity.INFO,
                            title="HTTP Redirects to HTTPS",
                            description="Site correctly redirects HTTP traffic to HTTPS.",
                            evidence=f"http:// → {resp.url}",
                        ))
                    else:
                        all_findings.append(Finding(
                            id="no_https_redirect",
                            category="HTTP Headers",
                            severity=Severity.HIGH,
                            title="No HTTP to HTTPS Redirect",
                            description="The site does not redirect HTTP traffic to HTTPS, allowing unencrypted connections.",
                            evidence=f"http://{hostname} → {resp.url}",
                            remediation="Configure your server to permanently redirect (301) all HTTP traffic to HTTPS.",
                        ))
        except Exception as e:
            all_findings.append(Finding(
                id="fetch_error",
                category="Connectivity",
                severity=Severity.CRITICAL,
                title="Could Not Reach Target",
                description=f"Failed to connect to {base_url}",
                evidence=str(e),
                remediation="Ensure the site is online and the URL is correct.",
            ))

        # Step 2: SSL/TLS
        await progress_cb("Analyzing SSL/TLS certificate...", 15)
        try:
            ssl_findings = await asyncio.get_event_loop().run_in_executor(
                None, check_ssl, hostname
            )
            all_findings.extend(ssl_findings)
        except Exception as e:
            pass

        # Step 3: HTTP Headers
        await progress_cb("Auditing HTTP security headers...", 28)
        if page_headers:
            all_findings.extend(check_headers(page_headers, final_url))
            all_findings.extend(check_cookies(page_cookies))

        # Step 4: DNS Security
        await progress_cb("Checking DNS security records (SPF, DMARC, CAA)...", 40)
        dns_findings = await check_dns(hostname)
        all_findings.extend(dns_findings)

        # Step 5: Technology Detection
        await progress_cb("Fingerprinting technologies...", 50)
        if page_html or page_headers:
            tech_findings = detect_technologies(page_headers, page_html, page_cookies)
            all_findings.extend(tech_findings)

        # Step 6: Sensitive Files
        await progress_cb("Probing for sensitive files and endpoints...", 60)
        files_findings = await check_files(base_url, session)
        all_findings.extend(files_findings)

        # Step 7: CORS
        await progress_cb("Testing CORS configuration...", 73)
        cors_findings = await check_cors(final_url, session)
        all_findings.extend(cors_findings)

        # Step 8: Port Scan
        await progress_cb("Scanning common ports...", 83)
        port_findings = await scan_ports(hostname)
        all_findings.extend(port_findings)

    await progress_cb("Generating security report...", 95)

    # Filter out duplicate IDs (keep highest severity)
    seen: Dict[str, Finding] = {}
    severity_order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
    for f in all_findings:
        if f.id not in seen or severity_order.index(f.severity) < severity_order.index(seen[f.id].severity):
            seen[f.id] = f

    findings = list(seen.values())
    score = calculate_score(findings)

    counts = {s.value: 0 for s in Severity}
    for f in findings:
        counts[f.severity.value] += 1

    await progress_cb("Scan complete.", 100)

    return {
        "url": url,
        "base_url": base_url,
        "score": score,
        "grade": score_grade(score),
        "summary": counts,
        "findings": [f.to_dict() for f in findings],
        "total": len(findings),
    }
