import mysql.connector
from scapy.all import sniff, IP, TCP, ICMP
import datetime

# 1. Connect to our MariaDB Database
def log_alert(source_ip, alert_type, description):
    try:
        conn = mysql.connector.connect(
            host="localhost",
            user="ids_user",
            password="CHANGE_ME",
            database="ids_system"
        )
        cursor = conn.cursor()
        
        # SQL query to insert threat logs
        query = """
        INSERT INTO alerts (timestamp, source_ip, threat_type, description)
        VALUES (%s, %s, %s, %s)
        """
        data = (datetime.datetime.now(), source_ip, alert_type, description)
        
        cursor.execute(query, data)
        conn.commit()
        print(f"[!] ALERT LOGGED TO DATABASE: {alert_type} from {source_ip}")
        
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"[-] Database logging failed: {e}")

# 2. Define our packet analyzing logic (Heuristics)
def analyze_packet(packet):
    # Check if the packet has an IP layer
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        
        # --- DETECT ICMP (Ping Sweep / Recon) ---
        if packet.haslayer(ICMP):
            # Type 8 is an Echo Request (Ping)
            if packet[ICMP].type == 8:
                log_alert(src_ip, "ICMP Ping Detected", "Host discovery reconnaissance attempt identified.")

        # --- DETECT SUSPICIOUS TCP TRAFFIC (Potential Port Scan) ---
        elif packet.haslayer(TCP):
            flags = packet[TCP].flags
            dst_port = packet[TCP].dport
            
            # Detect XMAS Scan (Fin, Psh, and Urg flags set altogether)
            if flags == 0x29: 
                log_alert(src_ip, "XMAS Port Scan", f"Targeting port {dst_port} with anomalous flag structures.")
            
            # Detect SYN Scan (Basic stealth scan checking for open ports)
            elif flags == "S" and dst_port in [21, 22, 23, 80, 443, 3306]:
                log_alert(src_ip, "SYN Port Probe", f"Probing critical system service port: {dst_port}")

print("[*] NIDS Engine Active. Sniffing live network packets for threats...")
# 3. Start sniffing (runs infinitely, filtering only for IP traffic)
sniff(iface="lo", filter="ip", prn=analyze_packet, store=0)
