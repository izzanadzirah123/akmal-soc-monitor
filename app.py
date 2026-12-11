from flask import Flask, render_template, jsonify, request, session
from werkzeug.security import generate_password_hash, check_password_hash
import subprocess
import socket
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import platform
import os
import json
import threading

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "akmal-soc-fixed-secret-key-2026")
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_HTTPONLY"] = True

DEVICES_FILE = 'devices.json'
LOG_FILE = 'downtime_logs.json'
AUDIT_FILE = 'audit_logs.json'

ADMIN_USERNAME = "admin"
ADMIN_PASSWORD_HASH = generate_password_hash(
    os.environ.get("AKMAL_ADMIN_PASS", "JKDM2025@sns")
)

RISKY_PORTS = {
    21: {"service": "FTP", "level": "HIGH RISK", "reason": "Unencrypted file transfer"},
    23: {"service": "Telnet", "level": "HIGH RISK", "reason": "Unencrypted remote CLI"},
    80: {"service": "HTTP", "level": "MEDIUM", "reason": "Unencrypted web interface"},
    443: {"service": "HTTPS", "level": "INFO", "reason": "Encrypted web/management port"},
    22: {"service": "SSH", "level": "INFO", "reason": "Encrypted remote administration"}
}

last_status = {}
log_lock = threading.Lock()
audit_lock = threading.Lock()

DEFAULT_DEVICES = [
    {"unit": "Bilik Server (Firewall)", "floor": "UG", "ip": "10.65.72.3", "gateway": "10.65.72.1", "uplink": "TenGig1/0/1", "ports": ["Gi0/1 ➔ ISP Core Trunk", "Gi0/2 ➔ Core Distribution Switch"]},
    {"unit": "Bilik Server", "floor": "UG", "ip": "10.22.9.2", "gateway": "10.65.72.1", "uplink": "Gi0/1", "ports": ["Fa0/1 ➔ Rack Server 01", "Fa0/2 ➔ Storage NAS"]},
    {"unit": "Makmal Komputer 2", "floor": "G", "ip": "10.22.9.3", "gateway": "10.65.72.1", "uplink": "Gi0/2", "ports": ["Fa0/1 - Fa0/24 ➔ Lab 2 PC Workstations"]},
    {"unit": "Makmal Komputer 2", "floor": "G", "ip": "10.22.9.4", "gateway": "10.65.72.1", "uplink": "Gi0/3", "ports": ["Fa0/25 - Fa0/40 ➔ Lab 2 PC Workstations", "Fa0/48 ➔ Lecturer PC"]},
    {"unit": "Makmal Komputer 1", "floor": "G", "ip": "10.22.9.5", "gateway": "10.65.72.1", "uplink": "Gi0/4", "ports": ["Fa0/1 - Fa0/24 ➔ Lab 1 PC Workstations"]},
    {"unit": "Makmal Komputer 1", "floor": "G", "ip": "10.22.9.6", "gateway": "10.65.72.1", "uplink": "Gi0/5", "ports": ["Fa0/25 - Fa0/40 ➔ Lab 1 PC Workstations", "Fa0/47 ➔ Network Printer"]},
    {"unit": "Unit Kewangan", "floor": "G", "ip": "10.22.9.7", "gateway": "10.65.72.1", "uplink": "Gi0/6", "ports": ["Fa0/1 - Fa0/12 ➔ Finance Staff PCs", "Fa0/15 ➔ Shared LaserJet Printer"]},
    {"unit": "Unit Kewangan", "floor": "G", "ip": "10.22.9.8", "gateway": "10.65.72.1", "uplink": "Gi0/7", "ports": ["Fa0/1 - Fa0/8 ➔ Audit Workstations", "Fa0/10 ➔ IP Phone"]},
    {"unit": "Unit Pentadbiran", "floor": "1", "ip": "10.22.9.9", "gateway": "10.65.72.1", "uplink": "Gi1/0/1", "ports": ["Fa0/1 - Fa0/16 ➔ Admin Staff PCs", "Fa0/20 ➔ Ricoh Multifunction Printer"]},
    {"unit": "Unit Pentadbiran", "floor": "1", "ip": "10.22.9.10", "gateway": "10.65.72.1", "uplink": "Gi1/0/2", "ports": ["Fa0/1 - Fa0/10 ➔ HR Workstations", "Fa0/12 ➔ Access Point (AP-F1)"]},
    {"unit": "Pejabat Pengarah", "floor": "1", "ip": "10.22.9.11", "gateway": "10.65.72.1", "uplink": "Gi1/0/3", "ports": ["Fa0/1 ➔ Director Workstation", "Fa0/2 ➔ PA Workstation", "Fa0/3 ➔ VIP Meeting AP"]},
    {"unit": "Jabatan Pengajian Asas Perkastaman (JPAP)", "floor": "2", "ip": "10.22.9.12", "gateway": "10.65.72.1", "uplink": "Gi2/0/1", "ports": ["Fa0/1 - Fa0/14 ➔ Lecturer Workstations", "Fa0/18 ➔ Department Printer"]},
    {"unit": "Jabatan Pengajian Asas Perkastaman (JPAP)", "floor": "2", "ip": "10.22.9.13", "gateway": "10.65.72.1", "uplink": "Gi2/0/2", "ports": ["Fa0/1 - Fa0/12 ➔ Training Room Nodes"]},
    {"unit": "Jabatan Pengurusan Pematuhan", "floor": "2", "ip": "10.22.9.14", "gateway": "10.65.72.1", "uplink": "Gi2/0/3", "ports": ["Fa0/1 - Fa0/15 ➔ Compliance Staff PCs", "Fa0/24 ➔ Wireless AP"]},
    {"unit": "Jabatan Pengurusan Pematuhan", "floor": "2", "ip": "10.22.9.15", "gateway": "10.65.72.1", "uplink": "Gi2/0/4", "ports": ["Fa0/1 - Fa0/10 ➔ Meeting Room Ports"]},
    {"unit": "Jabatan Pengajian Luar", "floor": "3", "ip": "10.22.9.16", "gateway": "10.65.72.1", "uplink": "Gi3/0/1", "ports": ["Fa0/1 - Fa0/12 ➔ Staff PCs"]},
    {"unit": "Jabatan Pengajian Luar", "floor": "3", "ip": "10.22.9.17", "gateway": "10.65.72.1", "uplink": "Gi3/0/2", "ports": ["Fa0/1 - Fa0/10 ➔ Coordinator Workstations"]},
    {"unit": "Jabatan Pengajian Luar (Bilik Komputer Abid 6)", "floor": "3", "ip": "10.22.9.18", "gateway": "10.65.72.1", "uplink": "Gi3/0/3", "ports": ["Fa0/1 - Fa0/30 ➔ Abid 6 Lab PCs"]},
    {"unit": "Perpustakaan", "floor": "3", "ip": "10.22.9.19", "gateway": "10.65.72.1", "uplink": "Gi3/0/4", "ports": ["Fa0/1 - Fa0/8 ➔ OPAC Kiosk PCs", "Fa0/12 ➔ Library Counter PC", "Fa0/24 ➔ Library AP"]},
    {"unit": "Jabatan Pengajian Luar", "floor": "3", "ip": "10.22.9.20", "gateway": "10.65.72.1", "uplink": "Gi3/0/5", "ports": ["Fa0/1 - Fa0/8 ➔ Guest Lecturer Ports"]},
    {"unit": "Jabatan Pembangunan dan Penyelidikan (R&D)", "floor": "3", "ip": "10.22.9.21", "gateway": "10.65.72.1", "uplink": "Gi3/0/6", "ports": ["Fa0/1 - Fa0/14 ➔ Researcher Workstations", "Fa0/16 ➔ R&D Printer"]},
    {"unit": "Jabatan Pengajian Luar (Bilik Komputer Abid 6)", "floor": "3", "ip": "10.22.9.22", "gateway": "10.65.72.1", "uplink": "Gi3/0/7", "ports": ["Fa0/1 - Fa0/20 ➔ Abid 6 Secondary Switch"]},
    {"unit": "Jabatan Pembangunan dan Penyelidikan (R&D)", "floor": "3", "ip": "10.22.9.23", "gateway": "10.65.72.1", "uplink": "Gi3/0/8", "ports": ["Fa0/1 - Fa0/10 ➔ Data Analysis Nodes"]},
    {"unit": "Bilik Server", "floor": "UG", "ip": "10.22.9.24", "gateway": "10.65.72.1", "uplink": "Gi0/8", "ports": ["Fa0/14 ➔ Connected PC Workstation", "Fa0/15 ➔ IP Phone / Printer", "Fa0/16 ➔ Wireless Access Point (AP)"]},
    {"unit": "Dewan Makan Abid 4 dan Abid 5", "floor": "1", "ip": "10.22.9.25", "gateway": "10.65.72.1", "uplink": "Gi1/0/4", "ports": ["Fa0/1 ➔ Dining Hall AP 1", "Fa0/2 ➔ Dining Hall AP 2"]},
    {"unit": "Bilik Server (Smart Bilik Server)", "floor": "UG", "ip": "10.22.9.26", "gateway": "10.65.72.1", "uplink": "Gi0/9", "ports": ["Fa0/1 ➔ Environmental Sensor", "Fa0/2 ➔ Smart CCTV Controller"]},
    {"unit": "Perpustakaan", "floor": "3", "ip": "10.22.9.27", "gateway": "10.65.72.1", "uplink": "Gi3/0/9", "ports": ["Fa0/1 - Fa0/12 ➔ Digital Reference Terminals"]},
    {"unit": "Dewan Tun Tan Siew Sin", "floor": "1", "ip": "10.22.9.28", "gateway": "10.65.72.1", "uplink": "Gi1/0/5", "ports": ["Fa0/1 ➔ AV Control Room PC", "Fa0/2 ➔ Stage High-Density AP"]},
    {"unit": "Bilik Server", "floor": "UG", "ip": "10.22.9.29", "gateway": "10.65.72.1", "uplink": "Gi0/10", "ports": ["Fa0/1 ➔ Backup Management Switch"]}
]

def load_devices():
    if not os.path.exists(DEVICES_FILE):
        save_devices(DEFAULT_DEVICES)
    with open(DEVICES_FILE, 'r') as f:
        return json.load(f)

def save_devices(devices):
    with open(DEVICES_FILE, 'w') as f:
        json.dump(devices, f, indent=4)

def is_admin_authenticated():
    return bool(session.get("is_admin"))

def record_audit_event(action, target, outcome="SUCCESS", detail=""):
    actor = session.get("admin_user", "guest_viewer")
    source_ip = request.remote_addr or "unknown"
    with audit_lock:
        logs = []
        if os.path.exists(AUDIT_FILE):
            with open(AUDIT_FILE, 'r') as f:
                try:
                    logs = json.load(f)
                except json.JSONDecodeError:
                    logs = []

        logs.insert(0, {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "actor": actor,
            "source_ip": source_ip,
            "action": action,
            "target": target,
            "outcome": outcome,
            "detail": detail
        })

        with open(AUDIT_FILE, 'w') as f:
            json.dump(logs[:150], f, indent=4)

def record_status_change(ip, unit, floor, current_status, current_time):
    with log_lock:
        previous_status = last_status.get(ip)
        if previous_status != current_status:
            last_status[ip] = current_status
            if previous_status is None and current_status == 'ONLINE':
                return

            logs = []
            if os.path.exists(LOG_FILE):
                with open(LOG_FILE, 'r') as f:
                    try:
                        logs = json.load(f)
                    except json.JSONDecodeError:
                        logs = []

            new_entry = {
                "timestamp": current_time,
                "ip": ip,
                "unit": unit,
                "floor": floor,
                "status": current_status,
                "event": "CRITICAL: NODE UNREACHABLE" if current_status == 'DOWN' else "RECOVERED: NODE ONLINE"
            }
            logs.insert(0, new_entry)

            with open(LOG_FILE, 'w') as f:
                json.dump(logs[:100], f, indent=4)

def check_risky_ports(ip):
    open_findings = []
    for port, info in RISKY_PORTS.items():
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.25)
        try:
            if sock.connect_ex((ip, port)) == 0:
                open_findings.append({
                    "port": port,
                    "service": info["service"],
                    "level": info["level"],
                    "reason": info["reason"]
                })
        except Exception:
            pass
        finally:
            sock.close()
    return open_findings

def ping_device(device):
    ip = device['ip']
    param = '-n' if platform.system().lower() == 'windows' else '-c'
    command = ['ping', param, '1', '-w', '1000', ip]
    try:
        result = subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        status = 'ONLINE' if result.returncode == 0 else 'DOWN'
    except Exception:
        status = 'DOWN'

    current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    record_status_change(ip, device['unit'], device['floor'], status, current_time)

    exposed_ports = check_risky_ports(ip) if status == 'ONLINE' else []
    has_high_risk = any(item["level"] == "HIGH RISK" for item in exposed_ports)

    return {
        "unit": device['unit'],
        "floor": device['floor'],
        "ip": ip,
        "gateway": device.get('gateway', '10.65.72.1'),
        "uplink": device.get('uplink', 'Gi0/1'),
        "ports": device.get('ports', ['Fa0/1 ➔ Standard Endpoint']),
        "exposed_ports": exposed_ports,
        "has_high_risk": has_high_risk,
        "status": status,
        "last_checked": current_time
    }

@app.route('/')
def index():
    devices = load_devices()
    return render_template('index.html', total=len(devices))

@app.route('/api/auth/status')
def api_auth_status():
    return jsonify({
        "authenticated": is_admin_authenticated(),
        "username": session.get("admin_user") if is_admin_authenticated() else None
    })

@app.route('/api/auth/login', methods=['POST'])
def api_auth_login():
    data = request.json or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    if username == ADMIN_USERNAME and check_password_hash(ADMIN_PASSWORD_HASH, password):
        session["is_admin"] = True
        session["admin_user"] = username
        record_audit_event("ADMIN_LOGIN", "SOC_CONSOLE", "SUCCESS", "Authenticated SOC administrator session")
        return jsonify({"success": True, "username": username})

    record_audit_event("ADMIN_LOGIN", "SOC_CONSOLE", "FAILED", f"Invalid credentials for user '{username or 'unknown'}'")
    return jsonify({"success": False, "message": "Invalid SOC administrator credentials."}), 401

@app.route('/api/auth/logout', methods=['POST'])
def api_auth_logout():
    if is_admin_authenticated():
        record_audit_event("ADMIN_LOGOUT", "SOC_CONSOLE", "SUCCESS", "Administrator session closed")
    session.clear()
    return jsonify({"success": True})

@app.route('/api/status')
def api_status():
    devices = load_devices()
    with ThreadPoolExecutor(max_workers=12) as executor:
        results = list(executor.map(ping_device, devices))

    online_count = sum(1 for r in results if r['status'] == 'ONLINE')
    offline_count = len(results) - online_count
    risk_count = sum(1 for r in results if r['has_high_risk'])

    return jsonify({
        "devices": results,
        "online": online_count,
        "offline": offline_count,
        "high_risk": risk_count
    })

@app.route('/api/logs')
def api_logs():
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, 'r') as f:
            try:
                return jsonify(json.load(f))
            except json.JSONDecodeError:
                return jsonify([])
    return jsonify([])

@app.route('/api/audit-logs')
def api_audit_logs():
    if os.path.exists(AUDIT_FILE):
        with open(AUDIT_FILE, 'r') as f:
            try:
                return jsonify(json.load(f))
            except json.JSONDecodeError:
                return jsonify([])
    return jsonify([])

@app.route('/api/update', methods=['POST'])
def api_update():
    if not is_admin_authenticated():
        record_audit_event("UPDATE_NODE", "UNKNOWN", "DENIED", "Unauthorized modification attempt")
        return jsonify({"success": False, "message": "Admin login required to modify network nodes."}), 403

    try:
        data = request.json or {}
        index = int(data.get('index'))
        devices = load_devices()

        if 0 <= index < len(devices):
            old_ip = devices[index]['ip']
            devices[index]['unit'] = data.get('unit')
            devices[index]['floor'] = data.get('floor')
            devices[index]['ip'] = data.get('ip')
            if data.get('uplink'):
                devices[index]['uplink'] = data.get('uplink')
            save_devices(devices)
            record_audit_event("UPDATE_NODE", devices[index]['ip'], "SUCCESS", f"Updated unit '{devices[index]['unit']}' (was {old_ip})")
            return jsonify({"success": True, "message": "Device updated successfully!"})
        return jsonify({"success": False, "message": "Invalid device index."}), 400
    except Exception as e:
        record_audit_event("UPDATE_NODE", "ERROR", "FAILED", str(e))
        return jsonify({"success": False, "message": str(e)}), 500

@app.route('/api/delete', methods=['POST'])
def api_delete():
    if not is_admin_authenticated():
        record_audit_event("DELETE_NODE", "UNKNOWN", "DENIED", "Unauthorized node deletion attempt")
        return jsonify({"success": False, "message": "Admin login required to remove network nodes."}), 403

    try:
        data = request.json or {}
        index = int(data.get('index'))
        devices = load_devices()

        if 0 <= index < len(devices):
            deleted = devices.pop(index)
            save_devices(devices)
            record_audit_event("DELETE_NODE", deleted['ip'], "SUCCESS", f"Removed node '{deleted['unit']}'")
            return jsonify({"success": True, "message": f"Device {deleted['ip']} removed successfully!"})
        return jsonify({"success": False, "message": "Invalid device index."}), 400
    except Exception as e:
        record_audit_event("DELETE_NODE", "ERROR", "FAILED", str(e))
        return jsonify({"success": False, "message": str(e)}), 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True, use_reloader=False)