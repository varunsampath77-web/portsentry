import socket

def scan_target(target_ip):
    # Common ports to scan
    ports = {
        21: "FTP (File Transfer)",
        22: "SSH (Secure Shell)",
        80: "HTTP (Web Server)",
        443: "HTTPS (Secure Web)",
        8080: "HTTP-Proxy"
    }
    
    scan_results = []
    
    for port, service in ports.items():
        # Set up a quick socket connection check
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.0) # 1 second timeout per port
        
        result = s.connect_ex((target_ip, port))
        
        if result == 0:
            # Port is open. Assign simple rules for vulnerabilities.
            vulnerability = "None detected. Keep updated."
            severity = "Low"
            
            if port == 21:
                vulnerability = "FTP sends data in clear text. Risk of interception."
                severity = "High"
            elif port == 80:
                vulnerability = "Unencrypted web traffic. Consider upgrading to HTTPS."
                severity = "Medium"
            elif port == 8080:
                vulnerability = "Proxy port open. Ensure access control is enforced."
                severity = "Medium"
                
            scan_results.append({
                "port": port,
                "service": service,
                "status": "Open",
                "vulnerability": vulnerability,
                "severity": severity
            })
        s.close()
        
    return scan_results