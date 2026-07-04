import requests
import socket

def get_ip_info(domain: str):
    try:
        ip = socket.gethostbyname(domain)

        response = requests.get(
            f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,hosting,query",
            timeout=10
        )

        if response.status_code == 200:
            data = response.json()
            if data.get('status') == 'success':
                return {
                    "ip": ip,
                    "country": data.get('country', 'Unknown'),
                    "country_code": data.get('countryCode', ''),
                    "region": data.get('regionName', 'Unknown'),
                    "city": data.get('city', 'Unknown'),
                    "zip": data.get('zip', ''),
                    "latitude": data.get('lat', 0),
                    "longitude": data.get('lon', 0),
                    "timezone": data.get('timezone', ''),
                    "isp": data.get('isp', 'Unknown'),
                    "org": data.get('org', 'Unknown'),
                    "as": data.get('as', 'Unknown'),
                    "is_hosting": data.get('hosting', False),
                    "risk_note": "Hosted on cloud/datacenter" if data.get('hosting') else "Regular ISP"
                }

        return {"ip": ip, "error": "Geolocation failed"}
    except Exception as e:
        return {"ip": "unknown", "error": str(e)}
