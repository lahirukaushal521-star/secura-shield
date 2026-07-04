import dns.resolver

def check_dmarc(domain: str):
    findings = []
    risk = 0
    try:
        spf_records = dns.resolver.resolve(domain, 'TXT')
        spf_found = any('v=spf1' in str(r) for r in spf_records)
        if spf_found:
            findings.append({"check": "SPF Record", "status": "PRESENT", "severity": "OK"})
        else:
            findings.append({"check": "SPF Record", "status": "MISSING", "severity": "High", "recommendation": "Add SPF TXT record"})
            risk += 15
    except:
        findings.append({"check": "SPF Record", "status": "MISSING", "severity": "High"})
        risk += 15
    try:
        dmarc_records = dns.resolver.resolve(f'_dmarc.{domain}', 'TXT')
        dmarc_found = any('v=DMARC1' in str(r) for r in dmarc_records)
        if dmarc_found:
            findings.append({"check": "DMARC Record", "status": "PRESENT", "severity": "OK"})
        else:
            findings.append({"check": "DMARC Record", "status": "MISSING", "severity": "High", "recommendation": "Add DMARC policy"})
            risk += 15
    except:
        findings.append({"check": "DMARC Record", "status": "MISSING", "severity": "High", "recommendation": "Add DMARC policy"})
        risk += 15
    return {"findings": findings, "risk": min(risk, 20)}
