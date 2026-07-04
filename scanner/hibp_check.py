import requests

def check_hibp(domain: str):
    findings = []
    risk = 0
    try:
        url = "https://haveibeenpwned.com/api/v3/breaches"
        headers = {"User-Agent": "SecuraShield-HNDIT-Project"}
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 200:
            breaches = response.json()
            domain_breaches = [b for b in breaches if domain.lower() in b.get('Domain','').lower()]
            if domain_breaches:
                for breach in domain_breaches[:3]:
                    findings.append({"breach": breach['Name'], "date": breach['BreachDate'], "severity": "Critical"})
                risk = 25
            else:
                findings.append({"check": "Data Breach", "status": "CLEAN", "severity": "OK"})
        else:
            findings.append({"check": "Data Breach", "status": "UNCHECKED"})
    except Exception as e:
        findings.append({"check": "Data Breach", "status": "ERROR", "error": str(e)})
    return {"findings": findings, "risk": risk}
