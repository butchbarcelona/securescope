import ssl
import socket
from datetime import datetime, timezone
from typing import List
from . import Finding, Severity


def check_ssl(hostname: str, port: int = 443) -> List[Finding]:
    findings = []

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_OPTIONAL

    try:
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                protocol = ssock.version()

                # Protocol version
                if protocol in ("TLSv1", "TLSv1.1"):
                    findings.append(Finding(
                        id="ssl_weak_protocol",
                        category="SSL/TLS",
                        severity=Severity.HIGH,
                        title=f"Deprecated TLS Protocol: {protocol}",
                        description="The server supports an outdated TLS version that has known vulnerabilities.",
                        evidence=f"Negotiated protocol: {protocol}",
                        remediation="Disable TLS 1.0 and 1.1. Only allow TLS 1.2 and TLS 1.3.",
                    ))
                else:
                    findings.append(Finding(
                        id="ssl_protocol_ok",
                        category="SSL/TLS",
                        severity=Severity.INFO,
                        title=f"TLS Protocol: {protocol}",
                        description="Server is using a modern TLS protocol version.",
                        evidence=f"Protocol: {protocol}",
                    ))

                # Certificate expiry
                if cert:
                    not_after = cert.get("notAfter")
                    if not_after:
                        expire_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        now = datetime.now(timezone.utc)
                        days_left = (expire_dt - now).days

                        if days_left < 0:
                            findings.append(Finding(
                                id="ssl_cert_expired",
                                category="SSL/TLS",
                                severity=Severity.CRITICAL,
                                title="SSL Certificate Expired",
                                description="The SSL certificate has expired. Browsers will show security warnings.",
                                evidence=f"Expired: {not_after}",
                                remediation="Renew the SSL certificate immediately.",
                            ))
                        elif days_left < 14:
                            findings.append(Finding(
                                id="ssl_cert_expiring_soon",
                                category="SSL/TLS",
                                severity=Severity.HIGH,
                                title=f"SSL Certificate Expires in {days_left} Days",
                                description="The certificate is about to expire.",
                                evidence=f"Expires: {not_after}",
                                remediation="Renew the SSL certificate before it expires.",
                            ))
                        elif days_left < 30:
                            findings.append(Finding(
                                id="ssl_cert_expiring_soon",
                                category="SSL/TLS",
                                severity=Severity.MEDIUM,
                                title=f"SSL Certificate Expires in {days_left} Days",
                                description="The certificate will expire within 30 days.",
                                evidence=f"Expires: {not_after}",
                                remediation="Plan certificate renewal.",
                            ))
                        else:
                            findings.append(Finding(
                                id="ssl_cert_valid",
                                category="SSL/TLS",
                                severity=Severity.INFO,
                                title=f"SSL Certificate Valid ({days_left} days remaining)",
                                description="Certificate is valid and not expiring soon.",
                                evidence=f"Expires: {not_after}",
                            ))

                    # Hostname verification
                    subject = dict(x[0] for x in cert.get("subject", []))
                    san = [v for t, v in cert.get("subjectAltName", []) if t == "DNS"]
                    cn = subject.get("commonName", "")
                    matched = any(
                        _hostname_matches(hostname, name) for name in (san if san else [cn])
                    )
                    if not matched:
                        findings.append(Finding(
                            id="ssl_hostname_mismatch",
                            category="SSL/TLS",
                            severity=Severity.HIGH,
                            title="SSL Certificate Hostname Mismatch",
                            description="The certificate CN/SAN does not match the requested hostname.",
                            evidence=f"CN: {cn}, SANs: {san}, Requested: {hostname}",
                            remediation="Obtain a certificate that covers this hostname.",
                        ))

                # Weak cipher suites
                if cipher:
                    cipher_name = cipher[0]
                    weak_keywords = ["RC4", "DES", "3DES", "NULL", "EXPORT", "anon", "MD5"]
                    if any(k in cipher_name.upper() for k in [w.upper() for w in weak_keywords]):
                        findings.append(Finding(
                            id="ssl_weak_cipher",
                            category="SSL/TLS",
                            severity=Severity.HIGH,
                            title=f"Weak Cipher Suite in Use: {cipher_name}",
                            description="The negotiated cipher suite is considered cryptographically weak.",
                            evidence=f"Cipher: {cipher_name}",
                            remediation="Configure your server to only allow strong cipher suites (AES-GCM, ChaCha20-Poly1305).",
                        ))

    except ssl.SSLCertVerificationError as e:
        findings.append(Finding(
            id="ssl_cert_invalid",
            category="SSL/TLS",
            severity=Severity.CRITICAL,
            title="SSL Certificate Verification Failed",
            description="The SSL certificate is invalid, self-signed, or from an untrusted CA.",
            evidence=str(e),
            remediation="Obtain a certificate from a trusted Certificate Authority (e.g., Let's Encrypt).",
        ))
    except (ConnectionRefusedError, socket.timeout, OSError):
        findings.append(Finding(
            id="ssl_no_https",
            category="SSL/TLS",
            severity=Severity.CRITICAL,
            title="HTTPS Not Available",
            description="Could not establish an SSL/TLS connection on port 443.",
            evidence=f"Connection to {hostname}:443 failed",
            remediation="Enable HTTPS by installing an SSL certificate and configuring your server.",
        ))
    except Exception as e:
        findings.append(Finding(
            id="ssl_error",
            category="SSL/TLS",
            severity=Severity.INFO,
            title="SSL Check Error",
            description=f"Could not complete SSL scan: {type(e).__name__}",
            evidence=str(e),
        ))

    return findings


def _hostname_matches(hostname: str, pattern: str) -> bool:
    if pattern.startswith("*."):
        suffix = pattern[2:]
        parts = hostname.split(".", 1)
        return len(parts) == 2 and parts[1] == suffix
    return hostname == pattern
