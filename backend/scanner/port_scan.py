import asyncio
from typing import List
from . import Finding, Severity


# (port, service, severity_if_open, note)
PORTS_TO_SCAN = [
    (21,    "FTP",        "high",   "FTP transmits credentials in plaintext."),
    (22,    "SSH",        "info",   "SSH port is open."),
    (23,    "Telnet",     "critical","Telnet sends all data including passwords in plaintext."),
    (25,    "SMTP",       "medium", "SMTP open relay may allow spam."),
    (80,    "HTTP",       "info",   "Standard HTTP port."),
    (443,   "HTTPS",      "info",   "Standard HTTPS port."),
    (445,   "SMB",        "critical","SMB exposed to internet is extremely dangerous (EternalBlue)."),
    (1433,  "MSSQL",      "critical","Microsoft SQL Server directly exposed to internet."),
    (3000,  "Dev Server", "medium", "Development server port is publicly accessible."),
    (3306,  "MySQL",      "critical","MySQL database directly exposed to internet."),
    (4444,  "Metasploit", "critical","Common backdoor/Metasploit port."),
    (5000,  "Dev Server", "medium", "Development/Flask server port publicly accessible."),
    (5432,  "PostgreSQL", "critical","PostgreSQL database directly exposed to internet."),
    (6379,  "Redis",      "critical","Redis exposed to internet — no auth by default, full data access."),
    (8080,  "HTTP Alt",   "low",    "Alternative HTTP port is open."),
    (8443,  "HTTPS Alt",  "info",   "Alternative HTTPS port is open."),
    (8888,  "Jupyter",    "high",   "Jupyter Notebook port — may allow arbitrary code execution."),
    (9200,  "Elasticsearch","critical","Elasticsearch exposed — unauthenticated by default."),
    (9090,  "Cockpit/Other","medium","Management interface port open."),
    (27017, "MongoDB",    "critical","MongoDB directly exposed — no auth by default."),
]


async def check_port(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def scan_ports(host: str) -> List[Finding]:
    findings = []
    semaphore = asyncio.Semaphore(20)

    async def probe(port, service, sev, note):
        async with semaphore:
            open_ = await check_port(host, port)
            return port, service, sev, note, open_

    tasks = [probe(p, s, sv, n) for p, s, sv, n in PORTS_TO_SCAN]
    results = await asyncio.gather(*tasks)

    open_ports = [(p, s, sv, n) for p, s, sv, n, o in results if o]

    severity_map = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "low": Severity.LOW,
        "info": Severity.INFO,
    }

    for port, service, sev, note in open_ports:
        sev_enum = severity_map.get(sev, Severity.INFO)
        is_standard = port in (80, 443, 22)

        if sev_enum in (Severity.INFO,) and not is_standard:
            sev_enum = Severity.INFO

        remediation = ""
        if sev_enum in (Severity.CRITICAL, Severity.HIGH):
            remediation = f"Block port {port} at the firewall level unless it must be publicly accessible. Use VPN or SSH tunneling for administrative access."
        elif sev_enum == Severity.MEDIUM:
            remediation = f"Restrict access to port {port} using firewall rules if not intended for public access."

        findings.append(Finding(
            id=f"port_{port}_open",
            category="Open Ports",
            severity=sev_enum,
            title=f"Port {port}/{service} Open",
            description=note,
            evidence=f"{host}:{port} is reachable",
            remediation=remediation,
        ))

    scanned_count = len(PORTS_TO_SCAN)
    open_count = len(open_ports)
    findings.append(Finding(
        id="port_scan_summary",
        category="Open Ports",
        severity=Severity.INFO,
        title=f"Port Scan Complete: {open_count}/{scanned_count} ports open",
        description=f"Scanned {scanned_count} common ports.",
        evidence=f"Open: {', '.join(str(p) for p, *_ in open_ports) or 'none detected'}",
    ))

    return findings
