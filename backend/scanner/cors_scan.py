import aiohttp
from typing import List
from . import Finding, Severity


async def check_cors(url: str, session: aiohttp.ClientSession) -> List[Finding]:
    findings = []

    test_cases = [
        ("https://evil.attacker.com", "arbitrary origin"),
        ("null", "null origin"),
        (f"{url.rstrip('/')}.evil.com", "similar-domain origin"),
    ]

    for origin, label in test_cases:
        try:
            headers = {"Origin": origin}
            async with session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=8)) as resp:
                acao = resp.headers.get("Access-Control-Allow-Origin", "")
                acac = resp.headers.get("Access-Control-Allow-Credentials", "").lower()

                if acao == "*":
                    if acac == "true":
                        findings.append(Finding(
                            id="cors_wildcard_with_credentials",
                            category="CORS",
                            severity=Severity.CRITICAL,
                            title="CORS Wildcard with Credentials",
                            description="Access-Control-Allow-Origin: * combined with Allow-Credentials: true allows any site to make credentialed requests. This is a critical misconfiguration.",
                            evidence=f"Origin: {origin} → ACAO: {acao}, ACAC: {acac}",
                            remediation="Never combine wildcard ACAO with credentials. Explicitly whitelist trusted origins.",
                        ))
                    else:
                        findings.append(Finding(
                            id="cors_wildcard",
                            category="CORS",
                            severity=Severity.MEDIUM,
                            title="CORS Wildcard (Access-Control-Allow-Origin: *)",
                            description="Any website can make cross-origin requests to this endpoint. May be intentional for public APIs but review carefully.",
                            evidence=f"Origin: {origin} → ACAO: *",
                            remediation="If not a public API, restrict CORS to known trusted origins.",
                        ))
                    break

                elif acao == origin:
                    if origin == "null":
                        findings.append(Finding(
                            id="cors_null_origin",
                            category="CORS",
                            severity=Severity.HIGH,
                            title="CORS Allows Null Origin",
                            description="Reflecting the 'null' origin allows sandboxed iframes and local files to make cross-origin requests.",
                            evidence=f"Origin: null → ACAO: null",
                            remediation="Remove 'null' from allowed CORS origins.",
                        ))
                    elif label == "arbitrary origin":
                        sev = Severity.CRITICAL if acac == "true" else Severity.HIGH
                        findings.append(Finding(
                            id="cors_arbitrary_origin_reflected",
                            category="CORS",
                            severity=sev,
                            title="CORS Reflects Arbitrary Origin" + (" with Credentials" if acac == "true" else ""),
                            description="The server reflects any Origin header back, allowing cross-origin attacks." + (" With credentials enabled, this allows session theft." if acac == "true" else ""),
                            evidence=f"Origin: {origin} → ACAO: {acao}, ACAC: {acac}",
                            remediation="Maintain an explicit whitelist of trusted origins. Never reflect arbitrary Origin headers.",
                        ))

        except Exception:
            pass

    # Check preflight OPTIONS
    try:
        async with session.options(
            url,
            headers={"Origin": "https://evil.attacker.com", "Access-Control-Request-Method": "POST"},
            timeout=aiohttp.ClientTimeout(total=8),
        ) as resp:
            acam = resp.headers.get("Access-Control-Allow-Methods", "")
            acah = resp.headers.get("Access-Control-Allow-Headers", "")
            if "DELETE" in acam or "PUT" in acam:
                findings.append(Finding(
                    id="cors_permissive_methods",
                    category="CORS",
                    severity=Severity.LOW,
                    title="CORS Allows Sensitive HTTP Methods",
                    description="Preflight allows DELETE/PUT from cross-origin requests.",
                    evidence=f"Access-Control-Allow-Methods: {acam}",
                    remediation="Restrict allowed methods to those actually needed by your application.",
                ))
    except Exception:
        pass

    if not findings:
        findings.append(Finding(
            id="cors_ok",
            category="CORS",
            severity=Severity.INFO,
            title="CORS Configuration Appears Restrictive",
            description="No CORS misconfigurations detected in tested scenarios.",
            evidence="Tested: arbitrary origin, null origin, similar-domain origin",
        ))

    return findings
