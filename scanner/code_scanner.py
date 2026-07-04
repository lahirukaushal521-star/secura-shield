import os
import re
import subprocess
import zipfile
import tempfile
import shutil
import requests
from pathlib import Path


SECRET_PATTERNS = [
    (r'(?i)(password|passwd|pwd)\s*=\s*["\'][^"\']{4,}["\']', 'Hardcoded Password', 'Critical'),
    (r'(?i)(api_key|apikey|api_secret)\s*=\s*["\'][^"\']{8,}["\']', 'Hardcoded API Key', 'Critical'),
    (r'(?i)(secret|token|auth_token)\s*=\s*["\'][^"\']{8,}["\']', 'Hardcoded Secret/Token', 'Critical'),
    (r'AIza[0-9A-Za-z\-_]{35}', 'Google API Key Exposed', 'Critical'),
    (r'(?i)(db_password|database_password|mysql_password)\s*=\s*["\'][^"\']{4,}["\']', 'Hardcoded DB Password', 'Critical'),
    (r'(?i)(private_key|rsa_key)\s*=\s*["\'][^"\']{10,}["\']', 'Hardcoded Private Key', 'Critical'),
    (r'(?i)(aws_access_key|aws_secret)\s*=\s*["\'][^"\']{8,}["\']', 'AWS Credentials Exposed', 'Critical'),
    (r'mongodb(\+srv)?://[^\s"\']+:[^\s"\']+@', 'MongoDB Connection String with Credentials', 'Critical'),
    (r'(?i)jdbc:[a-z]+://[^\s"\']*password=[^\s"\'&]+', 'JDBC Connection String with Password', 'Critical'),
    (r'(?i)(debug\s*=\s*True)', 'Debug Mode Enabled', 'High'),
    (r'(?i)(allow_all_origins\s*=\s*True|CORS.*\*)', 'CORS Wildcard Detected', 'Medium'),
    (r'(?i)(verify\s*=\s*False|ssl_verify\s*=\s*False)', 'SSL Verification Disabled', 'High'),
    (r'eval\s*\(', 'Dangerous eval() Usage', 'High'),
    (r'exec\s*\(', 'Dangerous exec() Usage', 'High'),
    (r'(?i)os\.system\s*\(', 'OS Command Injection Risk', 'High'),
    (r'subprocess\.call\s*\(.*shell\s*=\s*True', 'Shell Injection Risk', 'High'),
    (r'(?i)md5\s*\(', 'Weak MD5 Hash Usage', 'Medium'),
    (r'(?i)(sha1|sha_1)\s*\(', 'Weak SHA1 Hash Usage', 'Medium'),
    (r'http://(?!localhost|127\.0\.0\.1)', 'HTTP (Non-HTTPS) URL', 'Low'),
]

def scan_for_secrets(file_path: str, content: str):
    findings = []
    lines = content.split('\n')
    for pattern, name, severity in SECRET_PATTERNS:
        for i, line in enumerate(lines, 1):
            if re.search(pattern, line):
                findings.append({
                    'type': 'Secret/Vulnerability',
                    'issue': name,
                    'severity': severity,
                    'file': file_path,
                    'line': i,
                    'code_snippet': line.strip()[:100],
                })
    return findings


def run_bandit(directory: str):
    findings = []
    try:
        result = subprocess.run(
            ['bandit', '-r', directory, '-f', 'txt', '-q'],
            capture_output=True, text=True, timeout=60
        )
        output = result.stdout + result.stderr
        current = {}
        for line in output.split('\n'):
            if '>> Issue:' in line:
                current['issue'] = line.replace('>> Issue:', '').strip()
            elif 'Severity:' in line and 'Confidence:' in line:
                parts = line.split('Confidence:')
                current['severity'] = parts[0].replace('Severity:', '').strip()
                current['confidence'] = parts[1].strip() if len(parts) > 1 else ''
            elif line.strip().startswith('Location:'):
                current['location'] = line.replace('Location:', '').strip()
                if 'issue' in current:
                    findings.append({
                        'type': 'Python Security',
                        'issue': current.get('issue', ''),
                        'severity': current.get('severity', 'Unknown'),
                        'confidence': current.get('confidence', ''),
                        'location': current.get('location', ''),
                    })
                current = {}
    except Exception as e:
        findings.append({'type': 'Error', 'issue': f'Bandit error: {str(e)}', 'severity': 'Unknown'})
    return findings


def run_dart_analyze(directory: str):
    findings = []
    try:
        result = subprocess.run(
            ['dart', 'analyze', directory, '--format=machine'],
            capture_output=True, text=True, timeout=60
        )
        output = result.stdout + result.stderr
        for line in output.split('\n'):
            if '|' in line:
                parts = line.split('|')
                if len(parts) >= 5:
                    findings.append({
                        'type': 'Dart/Flutter',
                        'severity': parts[0].strip(),
                        'issue': parts[1].strip(),
                        'file': parts[2].strip(),
                        'line': parts[3].strip(),
                        'message': parts[4].strip() if len(parts) > 4 else '',
                    })
    except FileNotFoundError:
        findings.append({
            'type': 'Info',
            'issue': 'Dart SDK not found on server - skipping Dart analysis',
            'severity': 'Info'
        })
    except Exception as e:
        findings.append({'type': 'Error', 'issue': f'Dart analyze error: {str(e)}', 'severity': 'Unknown'})
    return findings


def download_github_repo(github_url: str, temp_dir: str):
    try:
        # Convert github.com URL to raw zip download
        url = github_url.rstrip('/')
        if 'github.com' in url:
            parts = url.replace('https://github.com/', '').split('/')
            if len(parts) >= 2:
                owner, repo = parts[0], parts[1].replace('.git', '')
                zip_url = f"https://github.com/{owner}/{repo}/archive/refs/heads/main.zip"
                response = requests.get(zip_url, timeout=30, stream=True)
                if response.status_code == 404:
                    zip_url = f"https://github.com/{owner}/{repo}/archive/refs/heads/master.zip"
                    response = requests.get(zip_url, timeout=30, stream=True)
                if response.status_code == 200:
                    zip_path = os.path.join(temp_dir, 'repo.zip')
                    with open(zip_path, 'wb') as f:
                        for chunk in response.iter_content(8192):
                            f.write(chunk)
                    with zipfile.ZipFile(zip_path, 'r') as z:
                        z.extractall(temp_dir)
                    os.remove(zip_path)
                    return True, "Repository downloaded successfully"
                return False, f"Could not download repo (status {response.status_code}). Check if repo is public."
    except Exception as e:
        return False, str(e)
    return False, "Invalid GitHub URL"


def run_code_scan(directory: str, source: str = "upload"):
    results = {
        'source': source,
        'secrets': [],
        'python_issues': [],
        'dart_issues': [],
        'file_stats': {},
        'risk_score': 0,
    }

    
    py_files = list(Path(directory).rglob('*.py'))
    dart_files = list(Path(directory).rglob('*.dart'))
    js_files = list(Path(directory).rglob('*.js'))
    all_code_files = py_files + dart_files + js_files + \
        list(Path(directory).rglob('*.ts')) + \
        list(Path(directory).rglob('*.php')) + \
        list(Path(directory).rglob('*.java'))

    results['file_stats'] = {
        'total_files': len(all_code_files),
        'python_files': len(py_files),
        'dart_files': len(dart_files),
        'js_files': len(js_files),
    }

   
    for file_path in all_code_files[:50]:  # Limit to 50 files
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            rel_path = str(file_path).replace(directory, '').lstrip('/')
            secrets = scan_for_secrets(rel_path, content)
            results['secrets'].extend(secrets)
        except Exception:
            pass

    
    if py_files:
        results['python_issues'] = run_bandit(directory)

    
    if dart_files:
        results['dart_issues'] = run_dart_analyze(directory)

    
    critical = sum(1 for s in results['secrets'] if s.get('severity') == 'Critical')
    high = sum(1 for s in results['secrets'] if s.get('severity') == 'High')
    medium = sum(1 for s in results['secrets'] if s.get('severity') == 'Medium')
    py_critical = sum(1 for p in results['python_issues'] if 'HIGH' in str(p.get('severity','')).upper())

    risk = (critical * 25) + (high * 15) + (medium * 8) + (py_critical * 10)
    results['risk_score'] = min(risk, 100)

    return results
