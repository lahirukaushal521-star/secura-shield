from fastapi import FastAPI, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
import os, tempfile, shutil, zipfile
from scanner.nmap_scan import run_nmap
from scanner.headers_check import check_headers
from scanner.dmarc_check import check_dmarc
from scanner.hibp_check import check_hibp
from scanner.ip_lookup import get_ip_info
from scanner.whois_lookup import get_whois_info
from scanner.ssl_check import check_ssl
from scanner.otp_manager import generate_otp, verify_otp
from scanner.db_manager import init_db, save_scan, get_scan_history, get_scan_by_id, get_domain_risk_trend, delete_scan_by_id, init_code_scan_db, save_code_scan, get_code_scan_history, get_code_scan_by_id, delete_code_scan
from scanner.webapp_scan import run_webapp_scan
from scanner.code_scanner import run_code_scan, download_github_repo
from ai.gemini import get_remediation, get_code_fix
from reports.pdf_generator import generate_pdf, generate_sast_pdf
from models.schemas import ScanRequest, OTPRequest, OTPVerify, CodeScanRequest
import uvicorn

app = FastAPI(title="Secura Shield API", version="5.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

init_db()
init_code_scan_db()

@app.get("/")
def root():
    return {"message": "Secura Shield API Running!", "status": "online"}

@app.post("/auth/request-otp")
async def request_otp(request: OTPRequest):
    otp = generate_otp(request.email)
    return {"message": "OTP sent successfully", "email": request.email}

@app.post("/auth/verify-otp")
async def verify_otp_endpoint(request: OTPVerify):
    is_valid = verify_otp(request.email, request.otp)
    if is_valid:
        return {"success": True, "message": "Login successful"}
    return {"success": False, "message": "Invalid or expired OTP"}

@app.post("/scan")
async def full_scan(request: ScanRequest):
    url = request.url
    domain = url.replace("https://","").replace("http://","").split("/")[0]
    results = {}
    risk_score = 0
    results["protocol"] = "HTTPS" if url.startswith("https://") else "HTTP"
    ip_info = get_ip_info(domain)
    results["ip_info"] = ip_info
    whois_info = get_whois_info(domain)
    results["whois_info"] = whois_info
    ssl_info = check_ssl(domain)
    results["ssl_info"] = ssl_info
    if ssl_info.get("status") == "EXPIRED":
        risk_score += 20
    elif ssl_info.get("status") == "EXPIRING_SOON":
        risk_score += 10
    elif not ssl_info.get("has_ssl"):
        risk_score += 15
    nmap_results = run_nmap(domain)
    results["ports"] = nmap_results["ports"]
    risk_score += nmap_results["risk"]
    header_results = check_headers(url)
    results["headers"] = header_results["findings"]
    risk_score += header_results["risk"]
    dmarc_results = check_dmarc(domain)
    results["email_security"] = dmarc_results["findings"]
    risk_score += dmarc_results["risk"]
    hibp_results = check_hibp(domain)
    results["data_leaks"] = hibp_results["findings"]
    risk_score += hibp_results["risk"]
    webapp_results = run_webapp_scan(url)
    results["webapp_scan"] = webapp_results
    risk_score += webapp_results.get("webapp_risk", 0)
    ai_fixes = get_remediation(results)
    results["ai_remediation"] = ai_fixes
    results["risk_score"] = min(risk_score, 100)
    pdf_path = generate_pdf(domain, results)
    results["pdf_report"] = pdf_path
    save_scan(domain, results["risk_score"], results, request.email)
    return results

@app.post("/scan/webapp")
async def webapp_only_scan(request: ScanRequest):
    return run_webapp_scan(request.url)

@app.post("/scan/code/github")
async def scan_github_code(request: CodeScanRequest):
    temp_dir = tempfile.mkdtemp()
    try:
        success, message = download_github_repo(request.github_url, temp_dir)
        if not success:
            return {"error": message}
        results = run_code_scan(temp_dir, source=request.github_url)
        ai_fixes = []
        for issue in results["secrets"][:3]:
            if issue.get("severity") in ["Critical", "High"]:
                fix = get_code_fix(
                    issue.get("issue", ""),
                    issue.get("code_snippet", ""),
                    issue.get("file", "")
                )
                ai_fixes.append({
                    "issue": issue.get("issue"),
                    "file": issue.get("file"),
                    "line": issue.get("line"),
                    "ai_fix": fix
                })
        results["ai_fixes"] = ai_fixes
        pdf_path = generate_sast_pdf(request.github_url, results)
        results['pdf_report'] = pdf_path
        save_code_scan(request.github_url, results.get('risk_score', 0), results, pdf_report=pdf_path)
        return results
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)

@app.post("/scan/code/upload")
async def scan_code_file(file: UploadFile = File(...)):
    temp_dir = tempfile.mkdtemp()
    try:
        content = await file.read()
        zip_path = os.path.join(temp_dir, "upload.zip")
        with open(zip_path, "wb") as f:
            f.write(content) 
        try:
            with zipfile.ZipFile(zip_path, "r") as z:
                z.extractall(temp_dir)
            os.remove(zip_path)
        except zipfile.BadZipFile:
            return {"error": "Invalid ZIP file"}
        results = run_code_scan(temp_dir, source="zip_upload")
        ai_fixes = []
        for issue in results["secrets"][:3]:
            if issue.get("severity") in ["Critical", "High"]:
                fix = get_code_fix(
                    issue.get("issue", ""),
                    issue.get("code_snippet", ""),
                    issue.get("file", "")
                )
                ai_fixes.append({
                    "issue": issue.get("issue"),
                    "file": issue.get("file"),
                    "line": issue.get("line"),
                    "ai_fix": fix
                })
        results["ai_fixes"] = ai_fixes
        pdf_path = generate_sast_pdf("zip_upload", results)
        results['pdf_report'] = pdf_path
        save_code_scan("zip_upload", results.get('risk_score', 0), results, pdf_report=pdf_path)
        return results
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)

@app.post("/scan/headers")
async def scan_headers(request: ScanRequest):
    return check_headers(request.url)

@app.post("/scan/dmarc")
async def scan_dmarc(request: ScanRequest):
    domain = request.url.replace("https://","").replace("http://","").split("/")[0]
    return check_dmarc(domain)

@app.get("/history")
async def scan_history(limit: int = 20, email: str = None):
    return get_scan_history(limit, email)

@app.get("/history/{scan_id}")
async def scan_detail(scan_id: int):
    data = get_scan_by_id(scan_id)
    if data:
        return data
    return {"error": "Scan not found"}

@app.delete("/history/{scan_id}")
async def delete_scan(scan_id: int):
    success = delete_scan_by_id(scan_id)
    if success:
        return {"success": True, "message": "Scan deleted"}
    return {"success": False, "message": "Scan not found"}

@app.get("/trend/{domain}")
async def risk_trend(domain: str):
    return get_domain_risk_trend(domain)

@app.get("/code-history")
async def code_scan_history(limit: int = 20):
    return get_code_scan_history(limit)

@app.get("/code-history/{scan_id}")
async def code_scan_detail(scan_id: int):
    data = get_code_scan_by_id(scan_id)
    if data:
        return data
    return {"error": "Scan not found"}

@app.delete("/code-history/{scan_id}")
async def delete_code_scan_endpoint(scan_id: int):
    success = delete_code_scan(scan_id)
    if success:
        return {"success": True}
    return {"success": False}

@app.get("/download/{filename}")
async def download_pdf(filename: str):
    file_path = os.path.join("reports", "output", filename)
    if os.path.exists(file_path):
        return FileResponse(file_path, media_type="application/pdf", filename=filename)
    return {"error": "File not found"}

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
