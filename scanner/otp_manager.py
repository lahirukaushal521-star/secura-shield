import random
import time

# In-memory OTP storage: {email: (otp, expiry_timestamp)}
otp_store = {}

def generate_otp(email: str) -> str:
    otp = str(random.randint(100000, 999999))
    expiry = time.time() + 300  # 5 minutes
    otp_store[email] = (otp, expiry)

    # Console output - demo purpose (replace with real email service later)
    print("=" * 50)
    print(f"OTP for {email}: {otp}")
    print("Valid for 5 minutes")
    print("=" * 50)

    return otp

def verify_otp(email: str, otp: str) -> bool:
    if email not in otp_store:
        return False

    stored_otp, expiry = otp_store[email]

    if time.time() > expiry:
        del otp_store[email]
        return False

    if stored_otp == otp:
        del otp_store[email]
        return True

    return False
