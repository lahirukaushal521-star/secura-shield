import ssl
import socket
from datetime import datetime

def check_ssl(domain: str):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()

                issuer = dict(x[0] for x in cert.get('issuer', []))
                subject = dict(x[0] for x in cert.get('subject', []))

                not_before = cert.get('notBefore', '')
                not_after = cert.get('notAfter', '')

                expiry_date = "Unknown"
                days_remaining = None
                status = "Unknown"

                if not_after:
                    expiry_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    expiry_date = expiry_dt.strftime("%Y-%m-%d")
                    days_remaining = (expiry_dt - datetime.now()).days

                    if days_remaining < 0:
                        status = "EXPIRED"
                    elif days_remaining < 30:
                        status = "EXPIRING_SOON"
                    else:
                        status = "VALID"

                issued_date = "Unknown"
                if not_before:
                    issued_dt = datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z")
                    issued_date = issued_dt.strftime("%Y-%m-%d")

                return {
                    "has_ssl": True,
                    "issuer": issuer.get('organizationName', issuer.get('commonName', 'Unknown')),
                    "subject": subject.get('commonName', domain),
                    "issued_date": issued_date,
                    "expiry_date": expiry_date,
                    "days_remaining": days_remaining,
                    "status": status,
                    "protocol_version": ssock.version()
                }
    except ssl.SSLError as e:
        return {"has_ssl": False, "status": "SSL_ERROR", "error": str(e)}
    except socket.timeout:
        return {"has_ssl": False, "status": "TIMEOUT", "error": "Connection timed out"}
    except Exception as e:
        return {"has_ssl": False, "status": "ERROR", "error": str(e)}
