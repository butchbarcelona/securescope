import asyncio
from typing import List
from . import Finding, Severity

try:
    import dns.resolver
    import dns.dnssec
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False


async def check_dns(domain: str) -> List[Finding]:
    if not DNS_AVAILABLE:
        return [Finding(
            id="dns_unavailable",
            category="DNS Security",
            severity=Severity.INFO,
            title="DNS Checks Skipped",
            description="dnspython not installed.",
        )]

    findings = []
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 10

    # SPF Record
    try:
        txt_records = resolver.resolve(domain, "TXT")
        spf_records = [str(r) for r in txt_records if "v=spf1" in str(r).lower()]
        if not spf_records:
            findings.append(Finding(
                id="dns_no_spf",
                category="DNS Security",
                severity=Severity.MEDIUM,
                title="No SPF Record Found",
                description="Without SPF, attackers can spoof emails from your domain.",
                evidence=f"No TXT record with v=spf1 found for {domain}",
                remediation='Add a TXT record: v=spf1 include:your-mail-provider.com ~all',
            ))
        else:
            spf = spf_records[0]
            if "+all" in spf:
                findings.append(Finding(
                    id="dns_spf_permissive",
                    category="DNS Security",
                    severity=Severity.HIGH,
                    title="SPF Record Uses +all (Permits All Senders)",
                    description="+all means ANY server can send mail on your behalf — effectively no protection.",
                    evidence=f"SPF: {spf}",
                    remediation="Replace +all with ~all (softfail) or -all (hardfail).",
                ))
            else:
                qualifier = "~all" if "~all" in spf else "-all" if "-all" in spf else "?"
                severity = Severity.LOW if qualifier == "~all" else Severity.INFO
                findings.append(Finding(
                    id="dns_spf_ok",
                    category="DNS Security",
                    severity=severity,
                    title=f"SPF Record Found ({qualifier})",
                    description="SPF record is configured." + (" Consider upgrading ~all to -all for stricter enforcement." if qualifier == "~all" else ""),
                    evidence=f"SPF: {spf}",
                    remediation="Change ~all to -all for hard fail enforcement." if qualifier == "~all" else "",
                ))
    except dns.resolver.NXDOMAIN:
        pass
    except Exception:
        pass

    # DMARC Record
    try:
        dmarc_domain = f"_dmarc.{domain}"
        dmarc_records = resolver.resolve(dmarc_domain, "TXT")
        dmarc_vals = [str(r) for r in dmarc_records if "v=dmarc1" in str(r).lower()]
        if not dmarc_vals:
            findings.append(Finding(
                id="dns_no_dmarc",
                category="DNS Security",
                severity=Severity.MEDIUM,
                title="No DMARC Record Found",
                description="DMARC protects against email spoofing and phishing by defining how receivers handle messages that fail SPF/DKIM.",
                evidence=f"No TXT record at _dmarc.{domain}",
                remediation='Add TXT record at _dmarc.yourdomain.com: v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com',
            ))
        else:
            dmarc = dmarc_vals[0]
            if "p=none" in dmarc.lower():
                findings.append(Finding(
                    id="dns_dmarc_none_policy",
                    category="DNS Security",
                    severity=Severity.LOW,
                    title="DMARC Policy is 'none' (Monitor Only)",
                    description="DMARC is present but set to 'none', meaning no action is taken on failing emails.",
                    evidence=f"DMARC: {dmarc}",
                    remediation="Upgrade to p=quarantine or p=reject after reviewing DMARC reports.",
                ))
            else:
                findings.append(Finding(
                    id="dns_dmarc_ok",
                    category="DNS Security",
                    severity=Severity.INFO,
                    title="DMARC Record Configured",
                    description="DMARC policy is active.",
                    evidence=f"DMARC: {dmarc}",
                ))
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        findings.append(Finding(
            id="dns_no_dmarc",
            category="DNS Security",
            severity=Severity.MEDIUM,
            title="No DMARC Record Found",
            description="DMARC protects against email spoofing and phishing.",
            evidence=f"No record at _dmarc.{domain}",
            remediation='Add TXT record at _dmarc.yourdomain.com: v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com',
        ))
    except Exception:
        pass

    # CAA Records
    try:
        caa_records = resolver.resolve(domain, "CAA")
        caa_list = [str(r) for r in caa_records]
        findings.append(Finding(
            id="dns_caa_ok",
            category="DNS Security",
            severity=Severity.INFO,
            title="CAA Records Found",
            description="CAA records restrict which CAs can issue SSL certificates for this domain.",
            evidence=f"CAA: {', '.join(caa_list[:3])}",
        ))
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        findings.append(Finding(
            id="dns_no_caa",
            category="DNS Security",
            severity=Severity.LOW,
            title="No CAA Records Found",
            description="Without CAA records, any Certificate Authority can issue SSL certificates for your domain.",
            evidence=f"No CAA records for {domain}",
            remediation='Add CAA record: 0 issue "letsencrypt.org" (or your CA)',
        ))
    except Exception:
        pass

    # MX Records (check for dangling / missing)
    try:
        mx_records = resolver.resolve(domain, "MX")
        findings.append(Finding(
            id="dns_mx_found",
            category="DNS Security",
            severity=Severity.INFO,
            title=f"MX Records Found ({len(list(mx_records))} records)",
            description="Domain has mail exchange records.",
            evidence=", ".join(str(r.exchange) for r in mx_records),
        ))
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        pass
    except Exception:
        pass

    return findings
