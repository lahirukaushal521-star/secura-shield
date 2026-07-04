import requests
import urllib.parse
from bs4 import BeautifulSoup
import time
import urllib3
urllib3.disable_warnings()

TIMEOUT = 10
HEADERS = {"User-Agent": "SecuraShield-WebScanner/1.0"}


def check_broken_links(url: str):
    results = []
    risk = 0
    try:
        resp = requests.get(url, headers=HEADERS, timeout=TIMEOUT, verify=False)
        soup = BeautifulSoup(resp.text, 'html.parser')
        links = set()

        for tag in soup.find_all(['a', 'link', 'script', 'img']):
            href = tag.get('href') or tag.get('src') or ''
            if href and not href.startswith(('#', 'mailto:', 'tel:', 'javascript:')):
                full_url = urllib.parse.urljoin(url, href)
                if urllib.parse.urlparse(full_url).netloc == urllib.parse.urlparse(url).netloc:
                    links.add(full_url)

        checked = 0
        for link in list(links)[:20]:
            try:
                r = requests.head(link, headers=HEADERS, timeout=5, verify=False, allow_redirects=True)
                status = r.status_code
                if status == 404:
                    results.append({"url": link, "status": status, "issue": "BROKEN", "severity": "Medium"})
                    risk += 5
                elif status >= 500:
                    results.append({"url": link, "status": status, "issue": "SERVER_ERROR", "severity": "High"})
                    risk += 10
                elif status in [301, 302]:
                    results.append({"url": link, "status": status, "issue": "REDIRECT", "severity": "Low"})
                else:
                    results.append({"url": link, "status": status, "issue": "OK", "severity": "OK"})
                checked += 1
            except Exception:
                results.append({"url": link, "status": 0, "issue": "UNREACHABLE", "severity": "Medium"})
                risk += 5

        return {
            "total_links": len(links),
            "checked": checked,
            "findings": results,
            "risk": min(risk, 20)
        }
    except Exception as e:
        return {"total_links": 0, "checked": 0, "findings": [], "risk": 0, "error": str(e)}


def check_sql_injection(url: str):
    findings = []
    risk = 0

    SQLi_PAYLOADS = ["'", "''", "1' OR '1'='1", "1; DROP TABLE users--", "' OR 1=1--", "1 AND 1=1"]
    ERROR_SIGNATURES = [
        "sql syntax", "mysql_fetch", "ora-", "postgresql", "sqlite",
        "syntax error", "unclosed quotation", "odbc", "jdbc", "warning: mysql"
    ]

    parsed = urllib.parse.urlparse(url)
    params = urllib.parse.parse_qs(parsed.query)

    if not params:
        # Try common parameter names
        test_urls = [
            url + ("&" if "?" in url else "?") + f"id={p}"
            for p in ["'", "1'", "1 OR 1=1"]
        ]
        params_to_test = {"url_tests": test_urls}
    else:
        params_to_test = params

    for param_name, values in params_to_test.items():
        for payload in SQLi_PAYLOADS[:3]:
            try:
                if "url_tests" in params_to_test:
                    test_url = payload
                else:
                    new_params = dict(params)
                    new_params[param_name] = [payload]
                    test_url = urllib.parse.urlunparse(
                        parsed._replace(query=urllib.parse.urlencode(new_params, doseq=True))
                    )

                r = requests.get(test_url if "url_tests" not in params_to_test else url + f"?id={payload}",
                                headers=HEADERS, timeout=TIMEOUT, verify=False)
                body_lower = r.text.lower()

                for sig in ERROR_SIGNATURES:
                    if sig in body_lower:
                        findings.append({
                            "parameter": param_name,
                            "payload": payload,
                            "signature": sig,
                            "severity": "Critical",
                            "issue": "SQL_INJECTION_POSSIBLE"
                        })
                        risk += 30
                        break
            except Exception:
                pass

    if not findings:
        findings.append({"check": "SQL Injection", "status": "SAFE", "severity": "OK"})

    return {"findings": findings, "risk": min(risk, 30)}


def check_xss(url: str):
    findings = []
    risk = 0

    XSS_PAYLOADS = [
        "<script>alert('XSS')</script>",
        "<img src=x onerror=alert('XSS')>",
        "javascript:alert('XSS')",
        "<svg onload=alert('XSS')>",
    ]

    parsed = urllib.parse.urlparse(url)
    params = urllib.parse.parse_qs(parsed.query)

    test_params = params if params else {"q": ["test"], "search": ["test"], "id": ["1"]}

    for param_name in list(test_params.keys())[:3]:
        for payload in XSS_PAYLOADS[:2]:
            try:
                new_params = dict(test_params)
                new_params[param_name] = [payload]
                test_url = urllib.parse.urlunparse(
                    parsed._replace(query=urllib.parse.urlencode(new_params, doseq=True))
                )
                r = requests.get(test_url, headers=HEADERS, timeout=TIMEOUT, verify=False)
                if payload in r.text:
                    findings.append({
                        "parameter": param_name,
                        "payload": payload[:50],
                        "issue": "XSS_REFLECTED",
                        "severity": "High"
                    })
                    risk += 25
            except Exception:
                pass

    if not findings:
        findings.append({"check": "XSS", "status": "SAFE", "severity": "OK"})

    return {"findings": findings, "risk": min(risk, 25)}


def check_sensitive_files(url: str):
    findings = []
    risk = 0

    base_url = url.rstrip('/')
    SENSITIVE_PATHS = [
        ("/.env", "Environment variables file - credentials exposed!", "Critical"),
        ("/.git/HEAD", "Git repository exposed!", "Critical"),
        ("/admin", "Admin panel accessible", "High"),
        ("/admin/login", "Admin login page exposed", "High"),
        ("/wp-admin", "WordPress admin accessible", "High"),
        ("/phpmyadmin", "phpMyAdmin accessible", "Critical"),
        ("/config.php", "Config file accessible", "Critical"),
        ("/backup.sql", "Database backup accessible", "Critical"),
        ("/robots.txt", "Robots.txt (may reveal hidden paths)", "Low"),
        ("/sitemap.xml", "Sitemap available (info disclosure)", "Low"),
        ("/.htaccess", "Apache config exposed", "High"),
        ("/server-status", "Apache server status exposed", "Medium"),
        ("/api/v1/users", "User API endpoint accessible", "High"),
        ("/swagger-ui.html", "Swagger API docs exposed", "Medium"),
        ("/actuator", "Spring Boot actuator exposed", "High"),
        ("/.DS_Store", "Mac .DS_Store file exposed", "Low"),
        ("/package.json", "Package.json exposed (tech stack)", "Low"),
        ("/web.config", "Web config exposed", "High"),
    ]

    for path, description, severity in SENSITIVE_PATHS:
        try:
            r = requests.get(base_url + path, headers=HEADERS,
                           timeout=5, verify=False, allow_redirects=False)
            
            # False positive reduction:
            # Only flag if response has actual content suggesting the tool exists
            if r.status_code == 200:
                content_lower = r.text.lower()
                content_length = len(r.content)
                
                # Skip if it's a generic "not found" page disguised as 200
                false_positive_indicators = [
                    'page not found', '404', 'not found',
                    'does not exist', 'no such file',
                    'error 404', 'couldn\'t find'
                ]
                is_false_positive = any(ind in content_lower for ind in false_positive_indicators)
                
                # For admin tools, check if actual tool signatures exist
                tool_signatures = {
                    '/phpmyadmin': ['phpmyadmin', 'pma_', 'mysql', 'phpMyAdmin'],
                    '/wp-admin': ['wordpress', 'wp-login', 'wp-admin'],
                    '/phpmyadmin/': ['phpmyadmin', 'pma_', 'mysql'],
                    '/.env': ['db_password', 'api_key', 'secret', 'database_url'],
                    '/.git/HEAD': ['ref: refs/', 'sha1'],
                    '/swagger-ui.html': ['swagger', 'openapi'],
                    '/actuator': ['_links', 'health', 'env'],
                }
                
                if path in tool_signatures:
                    signatures = tool_signatures[path]
                    has_signature = any(sig.lower() in content_lower for sig in signatures)
                    if not has_signature or is_false_positive:
                        continue  # Skip false positive
                elif is_false_positive:
                    continue
                    
            elif r.status_code in [301, 302]:
                pass  # Redirect - still worth noting
            else:
                continue  # Not found


def check_performance(url: str):
    try:
        start = time.time()
        r = requests.get(url, headers=HEADERS, timeout=30, verify=False)
        load_time = round(time.time() - start, 2)
        page_size_kb = round(len(r.content) / 1024, 1)
        status_code = r.status_code

        issues = []
        risk = 0

        if load_time > 5:
            issues.append({"issue": "Very slow response", "value": f"{load_time}s", "severity": "High"})
            risk += 15
        elif load_time > 3:
            issues.append({"issue": "Slow response time", "value": f"{load_time}s", "severity": "Medium"})
            risk += 8

        if page_size_kb > 5000:
            issues.append({"issue": "Very large page size", "value": f"{page_size_kb}KB", "severity": "High"})
            risk += 10
        elif page_size_kb > 2000:
            issues.append({"issue": "Large page size", "value": f"{page_size_kb}KB", "severity": "Medium"})
            risk += 5

        if not issues:
            issues.append({"issue": "Performance OK", "value": f"{load_time}s / {page_size_kb}KB", "severity": "OK"})

        return {
            "load_time_seconds": load_time,
            "page_size_kb": page_size_kb,
            "status_code": status_code,
            "findings": issues,
            "risk": min(risk, 15)
        }
    except Exception as e:
        return {"load_time_seconds": 0, "page_size_kb": 0, "findings": [], "risk": 0, "error": str(e)}


def check_csrf(url: str):
    findings = []
    risk = 0

    try:
        r = requests.get(url, headers=HEADERS, timeout=TIMEOUT, verify=False)
        soup = BeautifulSoup(r.text, 'html.parser')
        forms = soup.find_all('form')

        if not forms:
            findings.append({"check": "CSRF", "status": "NO_FORMS", "severity": "OK"})
            return {"findings": findings, "risk": 0}

        for i, form in enumerate(forms[:5]):
            method = form.get('method', 'GET').upper()
            action = form.get('action', url)
            inputs = form.find_all('input')
            input_names = [inp.get('name', '').lower() for inp in inputs]

            csrf_tokens = [n for n in input_names if any(
                kw in n for kw in ['csrf', 'token', '_token', 'nonce', 'verify']
            )]

            if method == 'POST' and not csrf_tokens:
                findings.append({
                    "form": f"Form #{i+1} (action: {action})",
                    "method": method,
                    "issue": "MISSING_CSRF_TOKEN",
                    "severity": "High",
                    "description": "POST form without CSRF protection"
                })
                risk += 20
            elif csrf_tokens:
                findings.append({
                    "form": f"Form #{i+1}",
                    "status": "PROTECTED",
                    "token_field": csrf_tokens[0],
                    "severity": "OK"
                })

        if not findings:
            findings.append({"check": "CSRF", "status": "SAFE", "severity": "OK"})

    except Exception as e:
        findings.append({"check": "CSRF", "status": "ERROR", "error": str(e), "severity": "Unknown"})

    return {"findings": findings, "risk": min(risk, 20)}



def run_webapp_scan(url: str):
    results = {}
    total_risk = 0

    results["broken_links"] = check_broken_links(url)
    total_risk += results["broken_links"].get("risk", 0)

    results["sql_injection"] = check_sql_injection(url)
    total_risk += results["sql_injection"].get("risk", 0)

    results["xss"] = check_xss(url)
    total_risk += results["xss"].get("risk", 0)

    results["sensitive_files"] = check_sensitive_files(url)
    total_risk += results["sensitive_files"].get("risk", 0)

    results["performance"] = check_performance(url)
    total_risk += results["performance"].get("risk", 0)

    results["csrf"] = check_csrf(url)
    total_risk += results["csrf"].get("risk", 0)

    results["webapp_risk"] = min(total_risk, 40)
    return results
