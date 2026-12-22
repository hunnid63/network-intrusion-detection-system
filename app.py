import threading
from flask import Flask, render_template, request, redirect, url_for, session, jsonify
import mysql.connector
from scapy.all import sniff, IP, TCP

app = Flask(__name__)
app.secret_key = 'CHANGE_ME'

def get_db_connection():
    return mysql.connector.connect(
        host="localhost",
        user="root",        
        password="",        
        database="ids_system"
    )

def packet_callback(packet):
    if packet.haslayer(IP) and packet.haslayer(TCP):
        ip_layer = packet[IP]
        tcp_layer = packet[TCP]
        flags = str(tcp_layer.flags)
        threat_detected = False
        threat_type = "Normal Traffic"
        payload_desc = f"Probing critical system service port: {tcp_layer.dport}"
        
        if flags == "S":
            threat_detected = True
            threat_type = "SYN Port Probe"
        elif flags == "" or flags == "0":
            threat_detected = True
            threat_type = "Null Scan Flag Anomaly"
            payload_desc = "Anomalous packet dropped with zero control flags active matching evasion tactics."
        elif "F" in flags and "P" in flags and "U" in flags:
            threat_detected = True
            threat_type = "Active Xmas Attack Vector"
            payload_desc = "Invalid header flag combination (FIN/PSH/URG) used to fingerprint operating system."
            
        if threat_detected:
            try:
                conn = get_db_connection()
                cursor = conn.cursor()
                # STRICTLY matches your exact database columns visible on your screen
                query = """INSERT INTO alerts (source_ip, threat_type, description)
                           VALUES (%s, %s, %s)"""
                cursor.execute(query, (ip_layer.src, threat_type, payload_desc))
                conn.commit()
                cursor.close()
                conn.close()
            except Exception:
                pass

def start_sniffer():
    print("[*] Initializing Asynchronous Sniffer Loop via Scapy Socket Binding...")
    sniff(iface="lo", prn=packet_callback, store=0)

@app.route('/', methods=['GET', 'POST'])
@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        try:
            conn = get_db_connection()
            cursor = conn.cursor(dictionary=True)
            cursor.execute("SELECT * FROM users WHERE username = %s AND password = %s", (username, password))
            user = cursor.fetchone()
            cursor.close()
            conn.close()
            
            if user:
                session['logged_in'] = True
                session['username'] = user['username']
                return redirect(url_for('dashboard'))
            else:
                error = "Access Denied: Invalid Credentials!"
        except Exception as e:
            error = f"Database Link Error: {e}"
            
    return render_template('login.html', error=error)

@app.route('/dashboard')
def dashboard():
    if not session.get('logged_in'):
        return redirect(url_for('login'))
    return render_template('dashboard.html')

@app.route('/api/alerts', methods=['GET'])
def get_alerts_api():
    if not session.get('logged_in'):
        return jsonify({"error": "Unauthorized Access"}), 401
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        # Selects only your real columns, aliasing them so dashboard.html reads them perfectly
        cursor.execute("""
            SELECT 
                id, 
                timestamp, 
                source_ip, 
                threat_type, 
                severity AS severity_score, 
                description AS payload_summary 
            FROM alerts 
            ORDER BY id DESC 
            LIMIT 10
        """)
        alerts = cursor.fetchall()
        cursor.close()
        conn.close()
        return jsonify(alerts)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

if __name__ == "__main__":
    sniffer_thread = threading.Thread(target=start_sniffer, daemon=True)
    sniffer_thread.start()
    
    print("[*] Launching Flask Server on http://127.0.0.1:5000")
    app.run(host='0.0.0.0', port=5000, debug=False)
