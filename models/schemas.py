from pydantic import BaseModel

class ScanRequest(BaseModel):
    url: str
    email: str = None

class OTPRequest(BaseModel):
    email: str

class OTPVerify(BaseModel):
    email: str
    otp: str

class CodeScanRequest(BaseModel):
    github_url: str = None
    scan_type: str = "auto"
