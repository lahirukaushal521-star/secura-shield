import requests
from datetime import datetime

def get_whois_info(domain: str):
    try:
        response = requests.get(f"https://rdap.org/domain/{domain}", timeout=15)

        if response.status_code != 200:
            return _empty_result("Domain registration data not available (status " + str(response.status_code) + ")")

        data = response.json()

        registrar = "Unknown"
        for entity in data.get("entities", []):
            if "registrar" in entity.get("roles", []):
                vcard = entity.get("vcardArray", [])
                if len(vcard) > 1:
                    for field in vcard[1]:
                        if field[0] == "fn":
                            registrar = field[3]
                            break

        creation_date = "Unknown"
        expiry_date = "Unknown"
        for event in data.get("events", []):
            action = event.get("eventAction", "")
            event_date = event.get("eventDate", "")
            if action == "registration":
                creation_date = event_date[:10] if event_date else "Unknown"
            elif action == "expiration":
                expiry_date = event_date[:10] if event_date else "Unknown"

        name_servers = [ns.get("ldhName", "") for ns in data.get("nameservers", [])]
        status = data.get("status", [])

        age_warning = None
        if creation_date != "Unknown":
            try:
                created = datetime.strptime(creation_date, "%Y-%m-%d")
                age_days = (datetime.now() - created).days
                if age_days < 90:
                    age_warning = "Domain is very new (" + str(age_days) + " days old) - common in phishing scams"
            except Exception:
                pass

        return {
            "registrar": registrar,
            "creation_date": creation_date,
            "expiry_date": expiry_date,
            "name_servers": name_servers,
            "status": status,
            "age_warning": age_warning
        }
    except Exception as e:
        return _empty_result(str(e))


def _empty_result(error_msg):
    return {
        "registrar": "Unknown",
        "creation_date": "Unknown",
        "expiry_date": "Unknown",
        "name_servers": [],
        "status": "Unknown",
        "error": error_msg
    }
