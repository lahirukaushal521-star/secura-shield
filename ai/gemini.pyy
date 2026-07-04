import google.generativeai as genai

GEMINI_API_KEY = "API_KEY = "PASTE_YOUR_KEY_HERE"

def get_remediation(scan_results: dict):
    try:
        genai.configure(api_key=GEMINI_API_KEY)
        model = genai.GenerativeModel('gemini-2.0-flash')
        prompt = f"""
You are a cybersecurity expert. Analyze these scan results and provide clear,
step-by-step remediation advice for each issue found. Keep it simple enough
for non-technical business owners to understand.

Scan Results: {scan_results}

Format:
1. Issue: [name]
   Risk Level: [High/Medium/Low]
   Fix: [steps]
"""
        response = model.generate_content(prompt)
        return response.text
    except Exception as e:
        return _rule_based_remediation(scan_results)


def _rule_based_remediation(scan_results: dict) -> str:
    advice = []
    counter = 1

    for header in scan_results.get('headers', []):
        if header.get('status') == 'MISSING':
            advice.append(
                f"{counter}. Issue: Missing {header['header']} Header\n"
                f"   Risk Level: {header.get('severity', 'Medium')}\n"
                f"   Fix: Add the '{header['header']}' header to your web server "
                f"(Nginx/Apache config or app middleware) to protect against attacks "
                f"like clickjacking and XSS.\n"
            )
            counter += 1

    for email in scan_results.get('email_security', []):
        if email.get('status') == 'MISSING':
            advice.append(
                f"{counter}. Issue: Missing {email['check']}\n"
                f"   Risk Level: High\n"
                f"   Fix: Add a {email['check']} TXT record to your domain's DNS "
                f"settings to prevent email spoofing and phishing attacks.\n"
            )
            counter += 1

    for port in scan_results.get('ports', []):
        if port.get('severity') == 'High':
            advice.append(
                f"{counter}. Issue: High-Risk Open Port {port['port']} ({port['service']})\n"
                f"   Risk Level: High\n"
                f"   Fix: Close this port if not required, or restrict access using "
                f"a firewall to trusted IPs only.\n"
            )
            counter += 1

    for leak in scan_results.get('data_leaks', []):
        if leak.get('severity') == 'Critical':
            advice.append(
                f"{counter}. Issue: Data Breach Found ({leak.get('breach', 'Unknown')})\n"
                f"   Risk Level: Critical\n"
                f"   Fix: Force a password reset for affected accounts and enable "
                f"multi-factor authentication immediately.\n"
            )
            counter += 1

    if not advice:
        return "No major issues found. Your domain follows good security practices."

    return "\n".join(advice)


def get_code_fix(issue: str, code_snippet: str, file_path: str) -> str:
    try:
        genai.configure(api_key=GEMINI_API_KEY)
        model = genai.GenerativeModel('gemini-2.0-flash')
        prompt = (
            "You are a secure code expert. A security issue was found in this code:\n\n"
            f"File: {file_path}\n"
            f"Issue: {issue}\n"
            f"Code Snippet:\n"
            f"{code_snippet}\n\n"
            "Please provide:\n"
            "1. Simple explanation of the security risk (1-2 sentences)\n"
            "2. The corrected, secure version of the code\n"
            "3. One-line tip to prevent this in future\n\n"
            "Keep it concise and practical."
        )
        response = model.generate_content(prompt)
        return response.text
    except Exception as e:
        return _rule_based_code_fix(issue, code_snippet)


def _rule_based_code_fix(issue: str, code_snippet: str) -> str:
    issue_lower = issue.lower()

    if 'password' in issue_lower or 'passwd' in issue_lower:
        return (
            "1. Risk: Hardcoded passwords can be exposed if source code is leaked or committed to a public repository.\n"
            "2. Fix: Move the password to an environment variable:\n"
            "   import os\n"
            "   password = os.environ.get('DB_PASSWORD')\n"
            "   Or use a .env file with python-dotenv library.\n"
            "3. Tip: Never commit credentials to Git. Add .env to .gitignore."
        )

    if 'api key' in issue_lower or 'apikey' in issue_lower:
        return (
            "1. Risk: Exposed API keys can be used by attackers to access paid services or sensitive data at your expense.\n"
            "2. Fix: Store the API key in an environment variable:\n"
            "   import os\n"
            "   api_key = os.environ.get('API_KEY')\n"
            "   Load it using python-dotenv or system environment variables.\n"
            "3. Tip: Rotate the exposed key immediately and revoke the old one."
        )

    if 'sql injection' in issue_lower or 'sql' in issue_lower:
        return (
            "1. Risk: SQL Injection allows attackers to manipulate your database queries, potentially stealing or deleting all data.\n"
            "2. Fix: Use parameterized queries instead of string concatenation:\n"
            "   # Bad:\n"
            "   query = 'SELECT * FROM users WHERE id = ' + user_id\n"
            "   # Good:\n"
            "   cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))\n"
            "3. Tip: Always use ORM libraries (SQLAlchemy, Django ORM) which handle parameterization automatically."
        )

    if 'eval' in issue_lower or 'exec' in issue_lower:
        return (
            "1. Risk: eval() and exec() execute arbitrary code, which attackers can exploit to run malicious commands.\n"
            "2. Fix: Replace eval/exec with safer alternatives:\n"
            "   # Instead of eval() for math: use ast.literal_eval()\n"
            "   import ast\n"
            "   result = ast.literal_eval(user_input)\n"
            "3. Tip: If you must evaluate expressions, use a sandboxed library like 'simpleeval'."
        )

    if 'ssl' in issue_lower or 'verify' in issue_lower:
        return (
            "1. Risk: Disabling SSL verification exposes your app to man-in-the-middle attacks where attackers can intercept traffic.\n"
            "2. Fix: Always enable SSL verification:\n"
            "   # Bad:\n"
            "   requests.get(url, verify=False)\n"
            "   # Good:\n"
            "   requests.get(url, verify=True)\n"
            "3. Tip: If using self-signed certificates, provide the certificate path: verify='/path/to/cert.pem'"
        )

    if 'debug' in issue_lower:
        return (
            "1. Risk: Debug mode enabled in production exposes detailed error messages and can enable remote code execution.\n"
            "2. Fix: Disable debug mode in production:\n"
            "   import os\n"
            "   DEBUG = os.environ.get('DEBUG', 'False') == 'True'\n"
            "3. Tip: Use separate config files for development and production environments."
        )

    if 'md5' in issue_lower or 'sha1' in issue_lower:
        return (
            "1. Risk: MD5 and SHA1 are cryptographically broken and can be cracked quickly with modern hardware.\n"
            "2. Fix: Use strong hashing algorithms:\n"
            "   import bcrypt\n"
            "   hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())\n"
            "   # For data integrity: use SHA-256\n"
            "   import hashlib\n"
            "   hash = hashlib.sha256(data).hexdigest()\n"
            "3. Tip: For password storage, always use bcrypt, argon2, or scrypt."
        )

    if 'cors' in issue_lower:
        return (
            "1. Risk: Wildcard CORS (*) allows any website to make requests to your API, enabling CSRF and data theft.\n"
            "2. Fix: Restrict CORS to specific trusted origins:\n"
            "   app.add_middleware(CORSMiddleware,\n"
            "       allow_origins=['https://yourdomain.com'],\n"
            "       allow_methods=['GET', 'POST'],\n"
            "       allow_headers=['*'])\n"
            "3. Tip: Never use '*' in production - list only exact trusted domains."
        )

    if 'shell' in issue_lower or 'os.system' in issue_lower or 'subprocess' in issue_lower:
        return (
            "1. Risk: Shell injection allows attackers to execute arbitrary system commands on your server.\n"
            "2. Fix: Use subprocess with a list of arguments instead of shell=True:\n"
            "   # Bad:\n"
            "   subprocess.call('ls ' + user_input, shell=True)\n"
            "   # Good:\n"
            "   subprocess.call(['ls', user_input], shell=False)\n"
            "3. Tip: Validate and sanitize all user input before using it in system commands."
        )

    if 'http' in issue_lower and 'https' not in issue_lower:
        return (
            "1. Risk: Using HTTP instead of HTTPS exposes data in transit to interception and modification.\n"
            "2. Fix: Always use HTTPS URLs:\n"
            "   # Bad: url = 'http://api.example.com'\n"
            "   # Good: url = 'https://api.example.com'\n"
            "3. Tip: Configure your server to redirect all HTTP traffic to HTTPS automatically."
        )

    if 'mongodb' in issue_lower or 'jdbc' in issue_lower or 'connection string' in issue_lower:
        return (
            "1. Risk: Exposed database connection strings give attackers full access to your database.\n"
            "2. Fix: Store connection strings in environment variables:\n"
            "   import os\n"
            "   MONGODB_URI = os.environ.get('MONGODB_URI')\n"
            "   client = MongoClient(MONGODB_URI)\n"
            "3. Tip: Use a secrets manager (AWS Secrets Manager, HashiCorp Vault) for production deployments."
        )

    return (
        f"1. Risk: '{issue}' was detected in your code which may pose a security risk.\n"
        "2. Fix: Review the flagged code and:\n"
        "   - Move sensitive values to environment variables\n"
        "   - Use secure coding patterns recommended for your language\n"
        "   - Consult OWASP guidelines for your specific vulnerability type\n"
        "3. Tip: Run regular security scans and code reviews to catch issues early.\n"
        "   OWASP Reference: https://owasp.org/www-project-top-ten/"
    )
