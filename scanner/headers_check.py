import requests
import urllib3
urllib3.disable_warnings()

REQUIRED_HEADERS = {
    "Content-Security-Policy": ("High", 20),
    "X-Frame-Options": ("Medium", 10),
    "X-Content-Type-Options": ("Medium", 10),
    "Strict-Transport-Security": ("High", 15),
    "Referrer-Policy": ("Low", 5),
}

def check_headers(url: str):
    try:
        if not url.startswith("http"):
            url = "http://" + url
        response = requests.get(url, timeout=10, verify=False)
        headers = response.headers
        findings = []
        risk = 0
        for header, (severity, points) in REQUIRED_HEADERS.items():
            if header not in headers:
                findings.append({"header": header, "status": "MISSING", "severity": severity, "recommendation": f"Add {header} header"})
                risk += points
            else:
                findings.append({"header": header, "status": "PRESENT", "severity": "OK", "value": headers[header]})
        return {"findings": findings, "risk": min(risk, 30)}
    except Exception as e:
        return {"findings": [], "risk": 0, "error": str(e)}
