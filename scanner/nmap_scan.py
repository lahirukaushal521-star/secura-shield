import nmap


SCAN_PORTS = "7,20,21,22,23,25,53,69,79,80,81,88,109,110,111,113,119,135,137,138,139,143,161,179,194,389,427,443,444,445,465,500,512,513,514,515,521,540,548,554,587,591,623,631,636,646,873,902,989,990,993,995,1080,1099,1194,1433,1434,1521,1723,1900,2049,2082,2083,2086,2087,2095,2096,2181,2375,2376,2483,2484,3000,3001,3128,3268,3306,3389,3690,4000,4040,4369,4444,4500,4567,5000,5001,5060,5222,5432,5601,5672,5900,5901,5984,5985,5986,6000,6379,6443,6660,6667,7000,7001,7077,7199,7474,7777,8000,8008,8009,8080,8081,8082,8086,8087,8088,8089,8090,8091,8095,8161,8200,8222,8243,8333,8443,8500,8530,8531,8545,8765,8800,8834,8880,8888,8983,9000,9001,9042,9090,9092,9100,9160,9200,9300,9418,9999,10000,11211,15672,16379,17000,18080,20000,25565,27017,27018,28015,28017,32400,50000,54321"

def run_nmap(target: str):
    try:
        nm = nmap.PortScanner()
        nm.scan(target, SCAN_PORTS, '-T4 -Pn --host-timeout 90s --open')

        ports = []
        risk = 0

        HIGH_RISK_PORTS = {21: "FTP", 23: "Telnet", 25: "SMTP", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 2375: "Docker", 27017: "MongoDB", 6660: "IRC", 6667: "IRC", 5900: "VNC", 5901: "VNC"}
        MEDIUM_RISK_PORTS = {22: "SSH", 80: "HTTP", 443: "HTTPS", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt", 8888: "HTTP-Alt", 3000: "Node.js", 5000: "Flask", 8000: "FastAPI"}

        for host in nm.all_hosts():
            for proto in nm[host].all_protocols():
                for port in nm[host][proto].keys():
                    state = nm[host][proto][port]['state']
                    if state == 'open':
                        service = nm[host][proto][port].get('name', 'unknown')
                        version = nm[host][proto][port].get('version', '')
                        product = nm[host][proto][port].get('product', '')

                        if port in HIGH_RISK_PORTS:
                            severity = "High"
                            risk += 25
                        elif port in MEDIUM_RISK_PORTS:
                            severity = "Medium"
                            risk += 8
                        else:
                            severity = "Low"
                            risk += 5

                        ports.append({
                            "port": port,
                            "service": service,
                            "product": (product + " " + version).strip(),
                            "state": state,
                            "severity": severity,
                            "description": _get_port_description(port)
                        })

        severity_order = {"High": 0, "Medium": 1, "Low": 2}
        ports.sort(key=lambda x: severity_order.get(x['severity'], 3))

        return {"ports": ports, "risk": min(risk, 40)}
    except Exception as e:
        return {"ports": [], "risk": 0, "error": str(e)}

def _get_port_description(port):
    descriptions = {
        21: "FTP - File transfer, often unencrypted",
        22: "SSH - Secure remote access",
        23: "Telnet - Unencrypted remote access (Critical!)",
        25: "SMTP - Email sending",
        80: "HTTP - Unencrypted web traffic",
        443: "HTTPS - Encrypted web traffic",
        1433: "MSSQL - Database exposed!",
        3306: "MySQL - Database exposed!",
        3389: "RDP - Remote Desktop exposed! Common ransomware target",
        5432: "PostgreSQL - Database exposed!",
        5900: "VNC - Remote desktop access",
        5901: "VNC - Remote desktop access",
        6379: "Redis - Cache/DB exposed!",
        8080: "HTTP Proxy - Alternative web port",
        8443: "HTTPS Alternative port",
        8000: "Development server port",
        9200: "Elasticsearch - Often exposed without auth",
        11211: "Memcached - Often exposed, DDoS amplification risk",
        27017: "MongoDB - Database exposed!",
        2375: "Docker API - Critical exposure if unauthenticated!",
    }
    return descriptions.get(port, "Port " + str(port) + " - Unknown service")
